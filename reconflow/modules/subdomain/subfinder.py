"""Subfinder passive subdomain enumeration wrapper."""

from __future__ import annotations

import json
import re
from pathlib import Path

from reconflow.core.config_loader import resolve_safe_path
from reconflow.core.exceptions import ToolMissingError, ValidationError
from reconflow.core.executor import SubprocessExecutor
from reconflow.core.models import ExecutionStatus, ModuleResult, utc_now
from reconflow.modules.base import BaseModule
from reconflow.modules.subdomain.deduplicator import DeduplicationOutcome, SubdomainDeduplicator
from reconflow.modules.subdomain.models import RawSubdomainObservation
from reconflow.scope.hostname_matcher import normalize_hostname
from reconflow.scope.scope_manager import ScopeManager

_SOURCE_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]+$")


class SubfinderModule(BaseModule):
    """Integrates ProjectDiscovery Subfinder for passive subdomain discovery."""

    name = "subfinder"

    def __init__(
        self,
        *,
        scope_manager: ScopeManager,
        output_dir: Path,
        executor: SubprocessExecutor,
        binary_path: str = "subfinder",
        timeout_seconds: int = 300,
        sources: list[str] | None = None,
        exclude_sources: list[str] | None = None,
    ) -> None:
        super().__init__(scope_manager=scope_manager, output_dir=output_dir)
        self._executor = executor
        self._binary_path = binary_path
        self._timeout_seconds = timeout_seconds
        self._sources = self._validate_source_list(sources)
        self._exclude_sources = self._validate_source_list(exclude_sources)
        self._deduplicator = SubdomainDeduplicator(scope_manager)

    @staticmethod
    def _validate_source_list(sources: list[str] | None) -> list[str]:
        if not sources:
            return []
        validated: list[str] = []
        for src in sources:
            cleaned = src.strip()
            if not _SOURCE_NAME_RE.match(cleaned):
                raise ValidationError(f"Invalid discovery source name: {src!r}")
            validated.append(cleaned)
        return validated

    def _build_command(self, root_domain: str) -> list[str]:
        cmd = [
            self._binary_path,
            "-d",
            root_domain,
            "-json",
            "-silent",
            "-nc",
        ]
        if self._sources:
            cmd.extend(["-sources", ",".join(self._sources)])
        if self._exclude_sources:
            cmd.extend(["-exclude-sources", ",".join(self._exclude_sources)])
        return cmd

    @staticmethod
    def parse_json_lines(
        raw_stdout: str,
        *,
        root_domain: str,
    ) -> tuple[list[RawSubdomainObservation], list[str]]:
        """Parse Subfinder JSONL output, recording malformed lines without silent drops."""
        observations: list[RawSubdomainObservation] = []
        parse_errors: list[str] = []
        now = utc_now()

        for line_no, raw_line in enumerate(raw_stdout.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError as exc:
                parse_errors.append(f"Line {line_no}: malformed JSON ({exc})")
                continue

            if not isinstance(payload, dict):
                parse_errors.append(f"Line {line_no}: expected JSON object")
                continue

            host = payload.get("host")
            if not isinstance(host, str) or not host.strip():
                parse_errors.append(f"Line {line_no}: missing or empty 'host' field")
                continue

            # Subfinder emits either 'source' (str) or 'sources' (list[str]) depending on version/flags
            sources_field = payload.get("sources")
            source_field = payload.get("source")
            extracted_sources: list[str] = []
            if isinstance(sources_field, list):
                extracted_sources.extend(
                    str(s).strip() for s in sources_field if isinstance(s, str) and s.strip()
                )
            if isinstance(source_field, str) and source_field.strip():
                extracted_sources.append(source_field.strip())
            if not extracted_sources:
                extracted_sources = ["subfinder"]

            for src in extracted_sources:
                observations.append(
                    RawSubdomainObservation(
                        hostname=host,
                        root_domain=root_domain,
                        source=src,
                        observed_at=now,
                    )
                )

        return observations, parse_errors

    def run(
        self,
        root_domain: str,
        *,
        extra_observations: list[RawSubdomainObservation] | None = None,
    ) -> ModuleResult:
        """Run passive Subfinder enumeration for a scope-authorized root_domain."""
        started_at = utc_now()
        errors: list[str] = []

        # Scope-first invariant: reject unauthorized root domains before executing anything.
        decision = self.scope_manager.authorize_host(root_domain)
        if not decision.allowed or decision.normalized_target is None:
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=1,
                success_count=0,
                failure_count=1,
                errors=[f"Scope validation failed for {root_domain!r}: {decision.reason}"],
            )

        norm_root = normalize_hostname(decision.normalized_target)
        raw_output_path = resolve_safe_path(
            self.output_dir, f"raw/subfinder_{norm_root}.jsonl"
        )
        raw_output_path.parent.mkdir(parents=True, exist_ok=True)

        cmd = self._build_command(norm_root)
        try:
            exec_res = self._executor.run(cmd, timeout=self._timeout_seconds)
        except ToolMissingError as exc:
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=1,
                success_count=0,
                failure_count=1,
                errors=[str(exc)],
            )
        except Exception as exc:  # ToolExecutionError / ValidationError
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=1,
                success_count=0,
                failure_count=1,
                errors=[f"Subfinder invocation error: {exc}"],
            )

        # Always preserve raw stdout/stderr artifacts for auditability.
        raw_output_path.write_text(exec_res.stdout, encoding="utf-8")
        if exec_res.stderr.strip():
            raw_err_path = resolve_safe_path(
                self.output_dir, f"raw/subfinder_{norm_root}.stderr.log"
            )
            raw_err_path.write_text(exec_res.stderr, encoding="utf-8")

        if exec_res.timed_out:
            errors.append(f"Subfinder timed out after {self._timeout_seconds}s")
        if exec_res.exit_code != 0 and not exec_res.timed_out:
            errors.append(
                f"Subfinder exited with code {exec_res.exit_code}: {exec_res.stderr.strip()}"
            )

        observations, parse_errors = self.parse_json_lines(
            exec_res.stdout, root_domain=norm_root
        )
        errors.extend(parse_errors)
        if extra_observations:
            observations.extend(extra_observations)

        # Do not silently declare exit_code 0 successful if stdout only held malformed output.
        if exec_res.exit_code == 0 and not observations and parse_errors:
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=1,
                success_count=0,
                failure_count=len(parse_errors),
                errors=errors,
                output_location=raw_output_path,
                metadata={"raw_output": str(raw_output_path)},
            )

        outcome: DeduplicationOutcome = self._deduplicator.process_and_save(
            observations,
            root_domain=norm_root,
            output_dir=self.output_dir,
        )

        if exec_res.timed_out or exec_res.exit_code != 0:
            status = (
                ExecutionStatus.PARTIAL
                if outcome.records
                else ExecutionStatus.FAILED
            )
        elif errors or outcome.rejected_invalid or outcome.rejected_cross_domain:
            status = ExecutionStatus.PARTIAL if outcome.records else ExecutionStatus.SUCCESS
        else:
            status = ExecutionStatus.SUCCESS

        return self._build_result(
            status=status,
            started_at=started_at,
            input_count=len(observations) if observations else 1,
            success_count=len(outcome.in_scope_hosts),
            failure_count=len(parse_errors) + outcome.rejected_invalid + (1 if exec_res.exit_code != 0 else 0),
            errors=errors,
            output_location=outcome.json_path,
            metadata={
                "root_domain": norm_root,
                "raw_output": str(raw_output_path),
                "subdomains_txt": str(outcome.txt_path),
                "subdomains_json": str(outcome.json_path),
                "total_unique_records": len(outcome.records),
                "in_scope_count": len(outcome.in_scope_hosts),
                "out_of_scope_count": outcome.out_of_scope_count,
                "rejected_invalid": outcome.rejected_invalid,
                "rejected_cross_domain": outcome.rejected_cross_domain,
                "records": [r.model_dump(mode="json") for r in outcome.records],
            },
        )

