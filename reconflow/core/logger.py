"""Structured logging and scope-audit logging with secret redaction."""

from __future__ import annotations

import json
import logging
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.logging import RichHandler

from reconflow.core.models import ScopeDecision

_SENSITIVE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)\b(authorization|proxy-authorization)\s*[:=]\s*(bearer\s+|basic\s+)?[^\s,;\"']+",
        ),
        r"\1: [REDACTED]",
    ),
    (
        re.compile(
            r"(?i)\b(cookie|set-cookie|x-api-key|api[_-]?key|token|secret|password|passwd|auth_token)\s*[:=]\s*[^\s,;\"']+",
        ),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
        "Bearer [REDACTED]",
    ),
)


def redact_secrets(text: str) -> str:
    """Mask common credentials, tokens, and cookies before logging."""
    redacted = text
    for pattern, replacement in _SENSITIVE_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


class SecretRedactionFilter(logging.Filter):
    """Logging filter that redacts credentials from log messages and args."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_secrets(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: redact_secrets(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    redact_secrets(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
        return True


class JsonLineFormatter(logging.Formatter):
    """Formats log records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            payload["context"] = {
                k: redact_secrets(v) if isinstance(v, str) else v
                for k, v in extra_fields.items()
            }
        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def configure_logging(
    level: str = "INFO",
    json_log_path: Path | None = None,
    enable_redaction: bool = True,
    console: Console | None = None,
) -> logging.Logger:
    """Configure the root ReconFlow logger with Rich console and optional JSONL sink."""
    logger = logging.getLogger("reconflow")
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)
    logger.propagate = False

    # Clear existing handlers for deterministic re-configuration (e.g. CLI & tests)
    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)

    redaction_filter = SecretRedactionFilter() if enable_redaction else None

    rich_handler = RichHandler(
        console=console or Console(stderr=True),
        show_path=False,
        rich_tracebacks=False,
        markup=False,
    )
    rich_handler.setLevel(numeric_level)
    if redaction_filter:
        rich_handler.addFilter(redaction_filter)
    logger.addHandler(rich_handler)

    if json_log_path is not None:
        json_log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(json_log_path, encoding="utf-8")
        file_handler.setLevel(numeric_level)
        file_handler.setFormatter(JsonLineFormatter())
        if redaction_filter:
            file_handler.addFilter(redaction_filter)
        logger.addHandler(file_handler)

    return logger


class ScopeAuditLogger:
    """Append-only thread-safe structured audit trail for every ScopeManager decision."""

    def __init__(self, audit_file: Path | None = None) -> None:
        self._audit_file = audit_file
        self._lock = threading.Lock()
        self._logger = logging.getLogger("reconflow.scope.audit")
        if self._audit_file is not None:
            self._audit_file.parent.mkdir(parents=True, exist_ok=True)

    def record(self, decision: ScopeDecision) -> None:
        """Write an immutable ScopeDecision entry to logger and optional JSONL file."""
        payload = decision.model_dump(mode="json")
        self._logger.debug("scope_decision %s", json.dumps(payload))
        if self._audit_file is not None:
            line = json.dumps(payload, separators=(",", ":"))
            with self._lock:
                with self._audit_file.open("a", encoding="utf-8") as handle:
                    handle.write(f"{line}\n")

