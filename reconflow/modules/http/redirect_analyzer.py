"""Scope-validated HTTP redirect analyzer and stop-condition controller."""

from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

import httpx

from reconflow.core.exceptions import ScopeViolationError, StopConditionError
from reconflow.core.models import AssetClassification
from reconflow.core.task_manager import CancellationToken, RateLimiter
from reconflow.core.validators import is_ip_literal
from reconflow.modules.http.metadata import (
    extract_html_title,
    parse_content_length,
    sanitize_headers,
)
from reconflow.modules.http.models import RedirectHop
from reconflow.scope.scope_manager import ScopeManager

REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})


def parse_retry_after(header_value: str | None, *, cap_seconds: float = 10.0) -> float | None:
    """Parse numeric Retry-After seconds safely, bounded by cap_seconds."""
    if not header_value:
        return None
    cleaned = header_value.strip()
    try:
        seconds = float(cleaned)
    except ValueError:
        return None
    if seconds < 0:
        return 0.0
    return min(seconds, cap_seconds)


@dataclass
class HttpProbeOutcome:
    """Result of probing one URL with hop-by-hop redirect validation."""

    initial_url: str
    final_url: str | None
    status_code: int | None
    title: str | None
    web_server: str | None
    content_type: str | None
    content_length: int | None
    headers: dict[str, str]
    raw_headers: dict[str, str]
    body_snippet: str
    redirect_chain: list[RedirectHop]
    response_time_ms: float | None
    classification: AssetClassification
    http_available: bool
    error: str | None = None


class RedirectAnalyzer:
    """Performs bounded, rate-limited HTTP requests with per-hop scope revalidation."""

    def __init__(
        self,
        scope_manager: ScopeManager,
        *,
        timeout_seconds: float = 10.0,
        max_redirects: int = 5,
        max_retries: int = 1,
        stop_on_http_429: bool = True,
        stop_on_repeated_5xx: int = 5,
        retry_after_cap_seconds: float = 5.0,
        rate_limiter: RateLimiter | None = None,
        cancellation: CancellationToken | None = None,
        client_factory: Callable[[], httpx.Client] | None = None,
    ) -> None:
        self._scope_manager = scope_manager
        self._timeout_seconds = timeout_seconds
        self._max_redirects = max_redirects
        self._max_retries = max_retries
        self._stop_on_http_429 = stop_on_http_429
        self._stop_on_repeated_5xx = stop_on_repeated_5xx
        self._retry_after_cap = retry_after_cap_seconds
        self._rate_limiter = rate_limiter
        self._cancellation = cancellation
        self._client_factory = client_factory
        self._consecutive_5xx = 0
        self._state_lock = threading.Lock()

    def _verify_resolved_destination(self, url: str) -> None:
        """Guard against DNS rebinding / SSRF TOCTOU immediately prior to socket connect."""
        parts = urlsplit(url)
        host = parts.hostname
        if not host or is_ip_literal(host):
            return
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            return
        for info in infos:
            ip_addr = str(info[4][0])
            dec = self._scope_manager.authorize_resolved_ip(host, ip_addr)
            if not dec.allowed:
                raise ScopeViolationError(dec.reason)

    def _make_client(self) -> httpx.Client:
        if self._client_factory is not None:
            return self._client_factory()
        return httpx.Client(
            follow_redirects=False,
            timeout=self._timeout_seconds,
            headers={"User-Agent": "ReconFlow/0.1 (Authorized Security Recon)"},
        )

    def _send_with_retry(self, client: httpx.Client, url: str) -> httpx.Response:
        """Send a single GET request respecting rate limits, Retry-After, and stop conditions."""
        attempts = self._max_retries + 1
        last_exc: Exception | None = None

        for attempt in range(attempts):
            if self._cancellation is not None:
                self._cancellation.raise_if_cancelled()
            if self._rate_limiter is not None:
                self._rate_limiter.acquire(self._cancellation)

            self._verify_resolved_destination(url)

            try:
                response = client.get(url)
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    time.sleep(0.25 * (attempt + 1))
                    continue
                raise

            if response.status_code == 429:
                retry_after = parse_retry_after(
                    response.headers.get("Retry-After"),
                    cap_seconds=self._retry_after_cap,
                )
                if self._stop_on_http_429:
                    detail = (
                        f" (Retry-After={retry_after}s)" if retry_after is not None else ""
                    )
                    raise StopConditionError(
                        f"HTTP 429 rate limit received from {url}{detail}; stopping HTTP probing."
                    )
                if attempt + 1 < attempts:
                    time.sleep(retry_after if retry_after is not None else 1.0)
                    continue
                return response

            if 500 <= response.status_code <= 599:
                with self._state_lock:
                    self._consecutive_5xx += 1
                    streak = self._consecutive_5xx
                if streak >= self._stop_on_repeated_5xx:
                    raise StopConditionError(
                        f"Repeated HTTP 5xx server errors ({streak}); "
                        "stopping HTTP probing."
                    )
                if attempt + 1 < attempts:
                    retry_after = parse_retry_after(
                        response.headers.get("Retry-After"),
                        cap_seconds=self._retry_after_cap,
                    )
                    time.sleep(retry_after if retry_after is not None else 0.5)
                    continue
                return response

            with self._state_lock:
                self._consecutive_5xx = 0
            return response

        if last_exc is not None:
            raise last_exc
        raise httpx.HTTPError("HTTP retry loop exhausted without response.")

    def probe_url(self, url: str) -> HttpProbeOutcome:
        """Probe a URL and validate every redirect hop through ScopeManager."""
        initial_decision = self._scope_manager.authorize_url(url)
        if not initial_decision.allowed or initial_decision.normalized_target is None:
            return HttpProbeOutcome(
                initial_url=url,
                final_url=None,
                status_code=None,
                title=None,
                web_server=None,
                content_type=None,
                content_length=None,
                headers={},
                raw_headers={},
                body_snippet="",
                redirect_chain=[],
                response_time_ms=None,
                classification=initial_decision.classification,
                http_available=False,
                error=f"Scope rejected URL: {initial_decision.reason}",
            )

        current_url = initial_decision.normalized_target
        visited: set[str] = {current_url}
        redirect_chain: list[RedirectHop] = []
        total_elapsed_ms = 0.0

        with self._make_client() as client:
            for hop_idx in range(self._max_redirects + 1):
                start = time.monotonic()
                try:
                    response = self._send_with_retry(client, current_url)
                except StopConditionError:
                    raise
                except ScopeViolationError as exc:
                    return HttpProbeOutcome(
                        initial_url=initial_decision.normalized_target,
                        final_url=current_url if redirect_chain else None,
                        status_code=None,
                        title=None,
                        web_server=None,
                        content_type=None,
                        content_length=None,
                        headers={},
                        raw_headers={},
                        body_snippet="",
                        redirect_chain=redirect_chain,
                        response_time_ms=round(total_elapsed_ms, 2) if redirect_chain else None,
                        classification=AssetClassification.OUT_OF_SCOPE,
                        http_available=False,
                        error=str(exc),
                    )
                except httpx.HTTPError as exc:
                    return HttpProbeOutcome(
                        initial_url=initial_decision.normalized_target,
                        final_url=current_url if redirect_chain else None,
                        status_code=None,
                        title=None,
                        web_server=None,
                        content_type=None,
                        content_length=None,
                        headers={},
                        raw_headers={},
                        body_snippet="",
                        redirect_chain=redirect_chain,
                        response_time_ms=round(total_elapsed_ms, 2) if redirect_chain else None,
                        classification=AssetClassification.UNVERIFIED,
                        http_available=False,
                        error=f"HTTP request error: {exc}",
                    )

                total_elapsed_ms += (time.monotonic() - start) * 1000.0
                raw_headers = {k: v for k, v in response.headers.items()}
                sanitized = sanitize_headers(raw_headers)
                location = response.headers.get("Location")

                if response.status_code in REDIRECT_STATUS_CODES and location:
                    if hop_idx >= self._max_redirects:
                        redirect_chain.append(
                            RedirectHop(
                                from_url=current_url,
                                to_url=location,
                                status_code=response.status_code,
                                allowed=False,
                                reason=f"Maximum redirect depth ({self._max_redirects}) exceeded.",
                            )
                        )
                        return HttpProbeOutcome(
                            initial_url=initial_decision.normalized_target,
                            final_url=current_url,
                            status_code=response.status_code,
                            title=extract_html_title(response.text),
                            web_server=sanitized.get("server"),
                            content_type=sanitized.get("content-type"),
                            content_length=parse_content_length(raw_headers, response.content),
                            headers=sanitized,
                            raw_headers=raw_headers,
                            body_snippet=response.text[:65536],
                            redirect_chain=redirect_chain,
                            response_time_ms=round(total_elapsed_ms, 2),
                            classification=AssetClassification.REDIRECTED,
                            http_available=True,
                            error="Maximum redirect depth exceeded.",
                        )

                    redir_decision = self._scope_manager.authorize_redirect(current_url, location)
                    dest = redir_decision.normalized_target or redir_decision.target
                    redirect_chain.append(
                        RedirectHop(
                            from_url=current_url,
                            to_url=dest,
                            status_code=response.status_code,
                            allowed=redir_decision.allowed,
                            reason=redir_decision.reason,
                        )
                    )
                    if not redir_decision.allowed or redir_decision.normalized_target is None:
                        return HttpProbeOutcome(
                            initial_url=initial_decision.normalized_target,
                            final_url=current_url,
                            status_code=response.status_code,
                            title=extract_html_title(response.text),
                            web_server=sanitized.get("server"),
                            content_type=sanitized.get("content-type"),
                            content_length=parse_content_length(raw_headers, response.content),
                            headers=sanitized,
                            raw_headers=raw_headers,
                            body_snippet=response.text[:65536],
                            redirect_chain=redirect_chain,
                            response_time_ms=round(total_elapsed_ms, 2),
                            classification=AssetClassification.REDIRECTED,
                            http_available=True,
                            error=f"Redirect stopped: {redir_decision.reason}",
                        )

                    if redir_decision.normalized_target in visited:
                        return HttpProbeOutcome(
                            initial_url=initial_decision.normalized_target,
                            final_url=current_url,
                            status_code=response.status_code,
                            title=extract_html_title(response.text),
                            web_server=sanitized.get("server"),
                            content_type=sanitized.get("content-type"),
                            content_length=parse_content_length(raw_headers, response.content),
                            headers=sanitized,
                            raw_headers=raw_headers,
                            body_snippet=response.text[:65536],
                            redirect_chain=redirect_chain,
                            response_time_ms=round(total_elapsed_ms, 2),
                            classification=AssetClassification.REDIRECTED,
                            http_available=True,
                            error="Redirect loop detected.",
                        )

                    visited.add(redir_decision.normalized_target)
                    current_url = redir_decision.normalized_target
                    continue

                body_text = response.text
                classification = (
                    AssetClassification.REDIRECTED
                    if redirect_chain
                    else AssetClassification.LIVE_HTTP
                )
                return HttpProbeOutcome(
                    initial_url=initial_decision.normalized_target,
                    final_url=current_url,
                    status_code=response.status_code,
                    title=extract_html_title(body_text),
                    web_server=sanitized.get("server"),
                    content_type=sanitized.get("content-type"),
                    content_length=parse_content_length(raw_headers, response.content),
                    headers=sanitized,
                    raw_headers=raw_headers,
                    body_snippet=body_text[:65536],
                    redirect_chain=redirect_chain,
                    response_time_ms=round(total_elapsed_ms, 2),
                    classification=classification,
                    http_available=True,
                    error=None,
                )

        # Unreachable loop guard fallback
        return HttpProbeOutcome(
            initial_url=initial_decision.normalized_target,
            final_url=current_url,
            status_code=None,
            title=None,
            web_server=None,
            content_type=None,
            content_length=None,
            headers={},
            raw_headers={},
            body_snippet="",
            redirect_chain=redirect_chain,
            response_time_ms=round(total_elapsed_ms, 2),
            classification=AssetClassification.UNVERIFIED,
            http_available=False,
            error="Redirect analysis terminated unexpectedly.",
        )

