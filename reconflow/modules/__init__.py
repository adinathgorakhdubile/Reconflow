"""Shared module interface enforcing telemetry and scope-first execution."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path
from typing import Any

from reconflow.core.logger import configure_logging
from reconflow.core.models import ExecutionStatus, ModuleResult, utc_now
from reconflow.scope.scope_manager import ScopeManager


class BaseModule(ABC):
    """Abstract base class for all ReconFlow reconnaissance modules."""

    name: str = "base"

    def __init__(self, scope_manager: ScopeManager, output_dir: Path) -> None:
        self.scope_manager = scope_manager
        self.output_dir = output_dir.resolve()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.logger = configure_logging() if not _has_handlers("reconflow") else _get_logger(self.name)

    def _build_result(
        self,
        *,
        status: ExecutionStatus,
        started_at: datetime,
        input_count: int,
        success_count: int,
        failure_count: int,
        errors: list[str] | None = None,
        output_location: Path | str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ModuleResult:
        return ModuleResult(
            module_name=self.name,
            status=status,
            started_at=started_at,
            completed_at=utc_now(),
            input_count=input_count,
            success_count=success_count,
            failure_count=failure_count,
            errors=errors or [],
            output_location=str(output_location) if output_location is not None else None,
            metadata=metadata or {},
        )

    @abstractmethod
    def run(self, *args: Any, **kwargs: Any) -> ModuleResult:
        """Execute the module and return structured telemetry."""


def _has_handlers(name: str) -> bool:
    import logging

    return bool(logging.getLogger(name).handlers)


def _get_logger(module_name: str):
    import logging

    return logging.getLogger(f"reconflow.modules.{module_name}")

