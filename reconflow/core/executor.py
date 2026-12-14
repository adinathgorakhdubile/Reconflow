"""Safe subprocess execution wrapper for external security tools."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from reconflow.core.exceptions import ToolExecutionError, ToolMissingError, ValidationError

_DANGEROUS_ARG_PATTERN = re.compile(r"[\x00\r\n]")
_SHELL_INJECTION_TOKENS = ("&&", "||", ";", "|", "`", "$(", ">", "<")


@dataclass(frozen=True)
class ExecutionResult:
    """Captured result from an external tool subprocess invocation."""

    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False


@dataclass(frozen=True)
class ToolCheckResult:
    """Diagnostic status for an external tool binary."""

    name: str
    configured_path: str
    resolved_path: str | None
    available: bool
    verified: bool
    version_output: str
    error: str | None = None


class SubprocessExecutor:
    """Executes external commands strictly with argument lists and shell=False."""

    def __init__(self, default_timeout: int = 300) -> None:
        if default_timeout <= 0:
            raise ValidationError("default_timeout must be positive.")
        self._default_timeout = default_timeout

    @staticmethod
    def validate_args(args: Sequence[str], *, strict_metachar_check: bool = True) -> list[str]:
        """Validate subprocess arguments to prevent shell injection and malformed inputs."""
        if isinstance(args, (str, bytes)):
            raise ValidationError("Command must be a sequence of string arguments, never a raw string.")
        validated: list[str] = []
        for item in args:
            if not isinstance(item, str) or not item:
                raise ValidationError("Every command argument must be a non-empty string.")
            if _DANGEROUS_ARG_PATTERN.search(item):
                raise ValidationError("Command argument contains prohibited control characters.")
            if strict_metachar_check and any(tok in item for tok in _SHELL_INJECTION_TOKENS):
                raise ValidationError(
                    f"Command argument contains disallowed shell metacharacters: {item!r}"
                )
            validated.append(item)
        if not validated:
            raise ValidationError("Command argument list cannot be empty.")
        return validated

    @staticmethod
    def _is_bare_command(binary: str) -> bool:
        return "/" not in binary and "\\" not in binary

    @classmethod
    def _candidate_binaries(cls, binary: str) -> list[Path]:
        """Return ordered candidate executables, preferring non-snap paths for bare names."""
        if not binary or _DANGEROUS_ARG_PATTERN.search(binary):
            raise ValidationError(f"Invalid binary name/path: {binary!r}")

        if not cls._is_bare_command(binary):
            candidate = Path(binary)
            if candidate.is_file():
                return [Path(os.path.abspath(candidate))]
            resolved = shutil.which(binary)
            if resolved is not None:
                return [Path(os.path.abspath(resolved))]
            raise ToolMissingError(f"External tool not found on PATH or filesystem: {binary}")

        raw_candidates: list[tuple[bool, Path]] = []
        seen_paths: set[Path] = set()

        def _is_snap_path(raw_path: Path, real_path: Path) -> bool:
            raw_parts = raw_path.parts
            for idx in range(len(raw_parts) - 1):
                if raw_parts[idx] == "snap" and raw_parts[idx + 1] == "bin":
                    return True
            return (
                str(raw_path).startswith("/snap/")
                or real_path.name == "snap"
                or str(real_path).startswith("/snap/")
            )

        def _add_candidate(path: Path) -> None:
            try:
                if path.is_file() and os.access(path, os.X_OK):
                    abs_path = Path(os.path.abspath(path))
                    real_path = Path(os.path.realpath(path))
                    if abs_path not in seen_paths:
                        seen_paths.add(abs_path)
                        raw_candidates.append((_is_snap_path(abs_path, real_path), abs_path))
            except OSError:
                return

        primary = shutil.which(binary)
        if primary is not None:
            _add_candidate(Path(primary))

        search_dirs: list[Path] = []
        for entry in os.get_exec_path():
            if entry:
                search_dirs.append(Path(entry))
        search_dirs.extend(
            [
                Path.home() / "go" / "bin",
                Path("/usr/local/go/bin"),
                Path("/usr/local/bin"),
                Path("/usr/bin"),
                Path("/bin"),
            ]
        )
        for directory in search_dirs:
            _add_candidate(directory / binary)

        if not raw_candidates:
            raise ToolMissingError(f"External tool not found on PATH or filesystem: {binary}")

        # Prefer standard native installations ahead of snap wrappers (which can hang on cold start).
        non_snap = [res for is_snap, res in raw_candidates if not is_snap]
        snap_paths = [res for is_snap, res in raw_candidates if is_snap]
        return non_snap + snap_paths

    @classmethod
    def resolve_binary(cls, binary: str) -> Path:
        """Resolve an executable binary safely or raise ToolMissingError."""
        return cls._candidate_binaries(binary)[0]

    def run(
        self,
        args: Sequence[str],
        *,
        timeout: int | None = None,
        cwd: Path | None = None,
        strict_metachar_check: bool = True,
        check_exit_code: bool = False,
    ) -> ExecutionResult:
        """Run a command securely with shell=False and explicit timeout."""
        cmd = self.validate_args(args, strict_metachar_check=strict_metachar_check)
        resolved_bin = self.resolve_binary(cmd[0])
        cmd[0] = str(resolved_bin)
        effective_timeout = timeout if timeout is not None else self._default_timeout
        if effective_timeout <= 0:
            raise ValidationError("timeout must be a positive integer.")

        start = time.monotonic()
        try:
            completed = subprocess.run(
                cmd,
                shell=False,  # Mandatory security invariant
                capture_output=True,
                text=True,
                timeout=effective_timeout,
                cwd=str(cwd) if cwd else None,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            duration = time.monotonic() - start
            stdout = exc.stdout if isinstance(exc.stdout, str) else ""
            stderr = exc.stderr if isinstance(exc.stderr, str) else ""
            return ExecutionResult(
                command=cmd,
                exit_code=-1,
                stdout=stdout,
                stderr=stderr,
                duration_seconds=duration,
                timed_out=True,
            )
        except OSError as exc:
            raise ToolExecutionError(f"Failed to launch {cmd[0]}: {exc}") from exc

        duration = time.monotonic() - start
        result = ExecutionResult(
            command=cmd,
            exit_code=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            duration_seconds=duration,
            timed_out=False,
        )
        if check_exit_code and result.exit_code != 0:
            raise ToolExecutionError(
                f"Tool {cmd[0]} exited with code {result.exit_code}: {result.stderr.strip()}"
            )
        return result

    def _probe_candidate(
        self,
        name: str,
        configured_path: str,
        resolved: Path,
        version_args: Sequence[str],
        *,
        expected_marker: str | None,
        timeout: int,
    ) -> ToolCheckResult:
        try:
            res = self.run([str(resolved), *version_args], timeout=timeout)
        except (ToolExecutionError, ValidationError) as exc:
            return ToolCheckResult(
                name=name,
                configured_path=configured_path,
                resolved_path=str(resolved),
                available=True,
                verified=False,
                version_output="",
                error=str(exc),
            )

        combined = f"{res.stdout}\n{res.stderr}".strip()
        if res.timed_out:
            return ToolCheckResult(
                name=name,
                configured_path=configured_path,
                resolved_path=str(resolved),
                available=True,
                verified=False,
                version_output=combined,
                error=f"Version check timed out after {timeout}s",
            )

        verified = True
        error: str | None = None
        if expected_marker and expected_marker.lower() not in combined.lower():
            verified = False
            error = (
                f"Binary at {resolved} did not match expected identity marker {expected_marker!r}."
            )
        elif res.exit_code != 0 and not combined:
            verified = False
            error = f"Exited with code {res.exit_code} and no output."

        lines = [line.strip() for line in combined.splitlines() if line.strip()]
        version_line = ""
        for line in lines:
            low = line.lower()
            if "current version" in low or "version" in low or low.startswith("v"):
                version_line = line
                break
        if not version_line and lines:
            version_line = lines[0]

        return ToolCheckResult(
            name=name,
            configured_path=configured_path,
            resolved_path=str(resolved),
            available=True,
            verified=verified,
            version_output=version_line,
            error=error,
        )

    def verify_tool(
        self,
        name: str,
        configured_path: str,
        version_args: Sequence[str],
        *,
        expected_marker: str | None = None,
        timeout: int = 10,
    ) -> ToolCheckResult:
        """Check whether a binary exists and matches an expected version banner."""
        try:
            candidates = self._candidate_binaries(configured_path)
        except (ToolMissingError, ValidationError) as exc:
            return ToolCheckResult(
                name=name,
                configured_path=configured_path,
                resolved_path=None,
                available=False,
                verified=False,
                version_output="",
                error=str(exc),
            )

        first_failure: ToolCheckResult | None = None
        for candidate in candidates:
            probe = self._probe_candidate(
                name,
                configured_path,
                candidate,
                version_args,
                expected_marker=expected_marker,
                timeout=timeout,
            )
            if probe.verified:
                return probe
            if first_failure is None:
                first_failure = probe

        if first_failure is not None:
            return first_failure
        return ToolCheckResult(  # pragma: no cover - defensive fallback
            name=name,
            configured_path=configured_path,
            resolved_path=None,
            available=False,
            verified=False,
            version_output="",
            error=f"External tool not found: {configured_path}",
        )
