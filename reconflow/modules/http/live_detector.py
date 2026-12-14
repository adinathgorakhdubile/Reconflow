"""ProjectDiscovery httpx integration and live HTTP endpoint classification."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from reconflow.core.config_loader import resolve_safe_path
from reconflow.core.exceptions import StopConditionError
from reconflow.core.executor import SubprocessExecutor
from reconflow.core.models import AssetClassification, ExecutionStatus, ModuleResult, utc_now
from reconflow.core.task_manager import CancellationToken, RateLimiter
from reconflow.modules.base import BaseModule
from reconflow.modules.http.models import HttpEndpointRecord, TlsInfo
from reconflow.modules.http.redirect_analyzer import REDIRECT_STATUS_CODES, RedirectAnalyzer
from reconflow.modules.http.technology_detector import TechnologyDetector
from reconflow.scope.scope_manager import ScopeManager

_DURATION_MS_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*(ms|s|us|µs)", re.IGNORECASE)


def _parse_response_time_ms(raw: Any) -> float | None:
    if isinstance(raw, (int, float)):
        return float(raw)
    if not isinstance(raw, str) or not raw.strip():
        return None
    match = _DURATION_MS_RE.search(raw.strip())
    if not match:
        return None
    val = float(match.group(1))
    unit = match.group(2).lower()
    if unit == "s":
        return round(val * 1000.0, 2)
    if unit in {"us", "µs"}:
        return round(val / 1000.0, 2)
    return round(val, 2)


def _extract_tls_info(payload: dict[str, Any]) -> TlsInfo | None:
    tls_raw = payload.get("tls")
    if not isinstance(tls_raw, dict):
        return None
    subject = tls_raw.get("subject_cn") or tls_raw.get("subject_dn")
    issuer = tls_raw.get("issuer_cn") or tls_raw.get("issuer_dn")
    san = tls_raw.get("subject_an") or tls_raw.get("san") or []
    if isinstance(san, str):
        san = [san]
    elif not isinstance(san, list):
        san = []
    return TlsInfo(
        subject_cn=str(subject) if subject else None,
        issuer=str(issuer) if issuer else None,
        san=[str(x) for x in san],
        tls_version=str(tls_raw.get("tls_version")) if tls_raw.get("tls_version") else None,
        cipher=str(tls_raw.get("cipher")) if tls_raw.get("cipher") else None,
    )


class LiveHttpDetector(BaseModule):
    """Detects live HTTP endpoints using ProjectDiscovery httpx and Python httpx."""

    name = "http_live_detector"

    def __init__(
        self,
        *,
        scope_manager: ScopeManager,
        output_dir: Path,
        executor: SubprocessExecutor,
        httpx_binary: str = "httpx",
        max_requests_per_second: float = 5.0,
        concurrency: int = 5,
        timeout_seconds: float = 10.0,
        max_retries: int = 1,
        stop_on_http_429: bool = True,
        stop_on_repeated_5xx: int = 5,
        enable_tech_fingerprinting: bool = True,
        rate_limiter: RateLimiter | None = None,
        cancellation: CancellationToken | None = None,
        redirect_analyzer: RedirectAnalyzer | None = None,
        tech_detector: TechnologyDetector | None = None,
    ) -> None:
        super().__init__(scope_manager=scope_manager, output_dir=output_dir)
        self._executor = executor
        self._httpx_binary = httpx_binary
        self._enable_tech_fingerprinting = enable_tech_fingerprinting
        effective_rps = min(
            max_requests_per_second,
            scope_manager.restrictions.max_requests_per_second,
        )
        self._rps = max(0.05, effective_rps)
        self._concurrency = max(1, concurrency)
        self._timeout_seconds = timeout_seconds
        self._max_retries = max_retries
        self._stop_on_http_429 = stop_on_http_429
        self._stop_on_repeated_5xx = stop_on_repeated_5xx
        self._rate_limiter = rate_limiter or RateLimiter(self._rps)
        self._cancellation = cancellation
        self._redirect_analyzer = redirect_analyzer or RedirectAnalyzer(
            scope_manager,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            stop_on_http_429=stop_on_http_429,
            stop_on_repeated_5xx=stop_on_repeated_5xx,
            rate_limiter=self._rate_limiter,
            cancellation=cancellation,
        )
        self._tech_detector = tech_detector or TechnologyDetector()

    def _expand_authorized_urls(
        self, targets: list[str]
    ) -> tuple[list[str], list[HttpEndpointRecord]]:
        """Normalize targets to scope-authorized URLs; record rejected ones safely."""
        authorized_urls: list[str] = []
        rejected_records: list[HttpEndpointRecord] = []
        seen_urls: set[str] = set()
        allowed_protocols = self.scope_manager.restrictions.allowed_protocols

        for raw in targets:
            item = raw.strip()
            if not item:
                continue
            candidates = (
                [item]
                if "://" in item
                else [f"{proto}://{item}" for proto in allowed_protocols]
            )
            for candidate_url in candidates:
                decision = self.scope_manager.authorize_url(candidate_url)
                if decision.allowed and decision.normalized_target:
                    if decision.normalized_target not in seen_urls:
                        seen_urls.add(decision.normalized_target)
                        authorized_urls.append(decision.normalized_target)
                else:
                    host_guess = urlsplit(candidate_url).hostname or item
                    rejected_records.append(
                        HttpEndpointRecord(
                            url=candidate_url,
                            hostname=host_guess,
                            classification=decision.classification,
                            http_available=False,
                            error=f"Scope rejected: {decision.reason}",
                        )
                    )
        return authorized_urls, rejected_records

    def _build_httpx_command(self, targets_file: Path, resolved_bin: str) -> list[str]:
        rate_flag = (
            ["-rlm", str(max(1, int(round(self._rps * 60))))]
            if self._rps < 1.0
            else ["-rl", str(max(1, int(self._rps)))]
        )
        return [
            resolved_bin,
            "-l",
            str(targets_file),
            "-json",
            "-silent",
            "-nc",
            "-status-code",
            "-title",
            "-web-server",
            "-content-type",
            "-content-length",
            "-tech-detect",
            "-tls-grab",
            "-response-time",
            *rate_flag,
            "-t",
            str(self._concurrency),
            "-timeout",
            str(max(1, int(self._timeout_seconds))),
            "-retries",
            str(self._max_retries),
        ]

    @staticmethod
    def parse_httpx_jsonl(raw_stdout: str) -> tuple[list[dict[str, Any]], list[str]]:
        """Parse ProjectDiscovery httpx JSONL output line-by-line."""
        parsed: list[dict[str, Any]] = []
        parse_errors: list[str] = []
        for idx, line in enumerate(raw_stdout.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                parse_errors.append(f"httpx line {idx}: malformed JSON ({exc})")
                continue
            if not isinstance(obj, dict):
                parse_errors.append(f"httpx line {idx}: expected JSON object")
                continue
            if not obj.get("url"):
                parse_errors.append(f"httpx line {idx}: missing 'url' field")
                continue
            parsed.append(obj)
        return parsed, parse_errors

    def _record_from_python_probe(
        self,
        url: str,
        dns_exists: bool | None,
    ) -> HttpEndpointRecord:
        outcome = self._redirect_analyzer.probe_url(url)
        host = urlsplit(outcome.initial_url).hostname or url
        techs = (
            self._tech_detector.detect(
                headers=outcome.headers,
                raw_set_cookies=outcome.raw_headers.get("set-cookie")
                or outcome.raw_headers.get("Set-Cookie"),
                body=outcome.body_snippet,
            )
            if self._enable_tech_fingerprinting
            else []
        )
        classification = outcome.classification
        if not outcome.http_available and dns_exists:
            classification = AssetClassification.DNS_RESOLVED

        return HttpEndpointRecord(
            url=outcome.initial_url,
            hostname=host,
            http_status=outcome.status_code,
            title=outcome.title,
            web_server=outcome.web_server,
            content_type=outcome.content_type,
            content_length=outcome.content_length,
            redirect_chain=outcome.redirect_chain,
            final_url=outcome.final_url,
            technologies=techs,
            response_time_ms=outcome.response_time_ms,
            dns_exists=dns_exists,
            http_available=outcome.http_available,
            classification=classification,
            headers_summary=outcome.headers,
            error=outcome.error,
        )

    def run(
        self,
        targets: list[str],
        *,
        dns_status_map: dict[str, bool] | None = None,
        use_httpx_cli: bool = True,
        validate_redirects: bool = True,
    ) -> ModuleResult:
        """Probe authorized targets via ProjectDiscovery httpx and/or Python httpx."""
        started_at = utc_now()
        errors: list[str] = []
        dns_map = {k.lower().rstrip("."): v for k, v in (dns_status_map or {}).items()}

        authorized_urls, rejected_records = self._expand_authorized_urls(targets)
        records: list[HttpEndpointRecord] = list(rejected_records)
        raw_httpx_path: Path | None = None
        stopped_reason: str | None = None
        success_count = 0
        failure_count = len(rejected_records)

        if not authorized_urls:
            out_path = self._save_endpoints(records)
            return self._build_result(
                status=ExecutionStatus.FAILED if rejected_records else ExecutionStatus.SKIPPED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=failure_count,
                errors=["No authorized URLs to probe."],
                output_location=out_path,
                metadata={"endpoints": [r.model_dump(mode="json") for r in records]},
            )

        if not use_httpx_cli:
            for url in authorized_urls:
                host = (urlsplit(url).hostname or "").lower()
                dns_exists = dns_map.get(host)
                try:
                    rec = self._record_from_python_probe(url, dns_exists)
                except StopConditionError as exc:
                    stopped_reason = str(exc)
                    errors.append(stopped_reason)
                    break
                records.append(rec)
                if rec.http_available:
                    success_count += 1
                    if rec.error:
                        errors.append(f"{url}: {rec.error}")
                else:
                    failure_count += 1
                    if rec.error:
                        errors.append(f"{url}: {rec.error}")
        else:
            check = self._executor.verify_tool(
                "httpx (ProjectDiscovery)",
                self._httpx_binary,
                ["-version"],
                expected_marker="projectdiscovery",
            )
            if not check.verified or not check.resolved_path:
                err_msg = check.error or "ProjectDiscovery httpx binary verification failed."
                out_path = self._save_endpoints(records)
                return self._build_result(
                    status=ExecutionStatus.FAILED,
                    started_at=started_at,
                    input_count=len(authorized_urls),
                    success_count=0,
                    failure_count=len(authorized_urls),
                    errors=[err_msg],
                    output_location=out_path,
                    metadata={"endpoints": [r.model_dump(mode="json") for r in records]},
                )

            raw_dir = resolve_safe_path(self.output_dir, "raw")
            raw_dir.mkdir(parents=True, exist_ok=True)
            targets_file = resolve_safe_path(raw_dir, "httpx_targets.txt")
            raw_httpx_path = resolve_safe_path(raw_dir, "httpx_results.jsonl")
            targets_file.write_text("\n".join(authorized_urls) + "\n", encoding="utf-8")

            cmd = self._build_httpx_command(targets_file, check.resolved_path)
            subproc_timeout = max(30, int(len(authorized_urls) * self._timeout_seconds) + 30)
            try:
                exec_res = self._executor.run(cmd, timeout=subproc_timeout)
            finally:
                targets_file.unlink(missing_ok=True)
            raw_httpx_path.write_text(exec_res.stdout, encoding="utf-8")
            if exec_res.stderr.strip():
                err_log = resolve_safe_path(raw_dir, "httpx.stderr.log")
                err_log.write_text(exec_res.stderr, encoding="utf-8")

            if exec_res.timed_out:
                errors.append(f"ProjectDiscovery httpx timed out after {subproc_timeout}s")
            if exec_res.exit_code != 0 and not exec_res.timed_out:
                errors.append(
                    f"ProjectDiscovery httpx exited with code {exec_res.exit_code}: "
                    f"{exec_res.stderr.strip()}"
                )

            parsed_items, parse_errors = self.parse_httpx_jsonl(exec_res.stdout)
            errors.extend(parse_errors)
            failure_count += len(parse_errors)

            if exec_res.exit_code == 0 and not parsed_items and parse_errors:
                out_path = self._save_endpoints(records)
                return self._build_result(
                    status=ExecutionStatus.FAILED,
                    started_at=started_at,
                    input_count=len(authorized_urls),
                    success_count=0,
                    failure_count=len(parse_errors),
                    errors=errors,
                    output_location=out_path,
                    metadata={
                        "raw_httpx": str(raw_httpx_path),
                        "endpoints": [r.model_dump(mode="json") for r in records],
                    },
                )

            seen_probed: set[str] = set()
            consecutive_5xx = 0
            for item in parsed_items:
                item_url = str(item.get("url"))
                host = (urlsplit(item_url).hostname or str(item.get("host") or "")).lower()
                # Re-verify parsed output URL through ScopeManager before trusting/enriching.
                url_dec = self.scope_manager.authorize_url(item_url)
                if not url_dec.allowed:
                    failure_count += 1
                    records.append(
                        HttpEndpointRecord(
                            url=item_url,
                            hostname=host,
                            classification=url_dec.classification,
                            dns_exists=dns_map.get(host),
                            http_available=False,
                            error=f"Scope rejected httpx output URL: {url_dec.reason}",
                        )
                    )
                    continue

                norm_url = url_dec.normalized_target or item_url
                seen_probed.add(norm_url)
                status_code = item.get("status_code")
                if not isinstance(status_code, int):
                    status_code = item.get("status-code") if isinstance(item.get("status-code"), int) else None

                if status_code == 429 and self._stop_on_http_429:
                    stopped_reason = f"HTTP 429 rate limit observed from {norm_url}; stopping."
                    errors.append(stopped_reason)
                    records.append(
                        HttpEndpointRecord(
                            url=norm_url,
                            hostname=host,
                            ip_address=str(item.get("host")) if item.get("host") else None,
                            http_status=429,
                            dns_exists=dns_map.get(host),
                            http_available=True,
                            classification=AssetClassification.LIVE_HTTP,
                            error=stopped_reason,
                        )
                    )
                    break

                if status_code is not None and 500 <= status_code <= 599:
                    consecutive_5xx += 1
                    if consecutive_5xx >= self._stop_on_repeated_5xx:
                        stopped_reason = (
                            f"Repeated HTTP 5xx server errors ({consecutive_5xx}); stopping."
                        )
                        errors.append(stopped_reason)
                        break
                else:
                    consecutive_5xx = 0

                # Validate redirects safely via Python httpx RedirectAnalyzer when 3xx observed
                if (
                    validate_redirects
                    and status_code in REDIRECT_STATUS_CODES
                    and item.get("location")
                ):
                    try:
                        rec = self._record_from_python_probe(norm_url, dns_map.get(host))
                    except StopConditionError as exc:
                        stopped_reason = str(exc)
                        errors.append(stopped_reason)
                        break
                    records.append(rec)
                    if rec.error:
                        errors.append(f"{norm_url}: {rec.error}")
                    if rec.http_available:
                        success_count += 1
                    else:
                        failure_count += 1
                    continue

                if self._enable_tech_fingerprinting:
                    raw_tech = item.get("tech") or item.get("technologies") or []
                    tech_list = [str(t) for t in raw_tech] if isinstance(raw_tech, list) else []
                    webserver = item.get("webserver") or item.get("web_server")
                    synth_headers: dict[str, str] = {}
                    if isinstance(webserver, str) and webserver.strip():
                        synth_headers["server"] = webserver.strip()
                    techs = self._tech_detector.detect(
                        headers=synth_headers,
                        external_techs=tech_list,
                    )
                else:
                    techs = []

                ip_val = item.get("host_ip") or item.get("a")
                if isinstance(ip_val, list):
                    ip_str = str(ip_val[0]) if ip_val else None
                else:
                    ip_str = str(ip_val) if ip_val else None

                ct_val = item.get("content_type") or item.get("content-type")
                cl_val = item.get("content_length") or item.get("content-length")
                records.append(
                    HttpEndpointRecord(
                        url=norm_url,
                        hostname=host,
                        ip_address=ip_str,
                        http_status=status_code,
                        title=str(item.get("title")) if item.get("title") else None,
                        web_server=str(webserver) if webserver else None,
                        content_type=str(ct_val) if ct_val else None,
                        content_length=int(cl_val) if isinstance(cl_val, int) else None,
                        final_url=norm_url,
                        technologies=techs,
                        response_time_ms=_parse_response_time_ms(
                            item.get("time") or item.get("response_time")
                        ),
                        tls_info=_extract_tls_info(item),
                        dns_exists=dns_map.get(host),
                        http_available=status_code is not None,
                        classification=(
                            AssetClassification.LIVE_HTTP
                            if status_code is not None
                            else (
                                AssetClassification.DNS_RESOLVED
                                if dns_map.get(host)
                                else AssetClassification.UNVERIFIED
                            )
                        ),
                    )
                )
                success_count += 1

            # Record authorized URLs that did not answer HTTP without erasing DNS existence.
            for auth_url in authorized_urls:
                if auth_url not in seen_probed:
                    host = (urlsplit(auth_url).hostname or "").lower()
                    dns_exists = dns_map.get(host)
                    records.append(
                        HttpEndpointRecord(
                            url=auth_url,
                            hostname=host,
                            dns_exists=dns_exists,
                            http_available=False,
                            classification=(
                                AssetClassification.DNS_RESOLVED
                                if dns_exists
                                else AssetClassification.UNVERIFIED
                            ),
                            error="No HTTP response received.",
                        )
                    )

        out_path = self._save_endpoints(records)

        if stopped_reason:
            status = ExecutionStatus.STOPPED
        elif failure_count > 0 and success_count == 0:
            status = ExecutionStatus.FAILED
        elif failure_count > 0 or errors:
            status = ExecutionStatus.PARTIAL
        else:
            status = ExecutionStatus.SUCCESS

        return self._build_result(
            status=status,
            started_at=started_at,
            input_count=len(targets),
            success_count=success_count,
            failure_count=failure_count,
            errors=errors,
            output_location=out_path,
            metadata={
                "raw_httpx": str(raw_httpx_path) if raw_httpx_path else None,
                "http_endpoints_path": str(out_path),
                "live_count": sum(1 for r in records if r.http_available),
                "stopped_reason": stopped_reason,
                "endpoints": [r.model_dump(mode="json") for r in records],
            },
        )

    def _save_endpoints(self, records: list[HttpEndpointRecord]) -> Path:
        out_path = resolve_safe_path(self.output_dir, "http_endpoints.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps([r.model_dump(mode="json") for r in records], indent=2),
            encoding="utf-8",
        )
        return out_path
