"""Playwright screenshot capture workflow with scope enforcement and indexing."""

from __future__ import annotations

from pathlib import Path
from typing import Sequence
from urllib.parse import urlsplit

from reconflow.core.config_loader import resolve_safe_path
from reconflow.core.exceptions import StopConditionError, ToolMissingError
from reconflow.core.models import AssetClassification, ExecutionStatus, ModuleResult, utc_now
from reconflow.core.task_manager import CancellationToken, RateLimiter
from reconflow.modules.base import BaseModule
from reconflow.modules.http.models import HttpEndpointRecord
from reconflow.modules.screenshots.browser import BrowserSession, PlaywrightBrowserManager
from reconflow.modules.screenshots.models import ScreenshotMetadata, ViewportConfig
from reconflow.modules.screenshots.screenshot_index import ScreenshotIndex
from reconflow.scope.scope_manager import ScopeManager


class ScreenshotCaptureModule(BaseModule):
    """Captures PNG screenshots for approved live HTTP endpoints using Playwright."""

    name = "screenshots"

    def __init__(
        self,
        *,
        scope_manager: ScopeManager,
        output_dir: Path,
        viewport: ViewportConfig | None = None,
        navigation_timeout_ms: int = 15000,
        full_page: bool = False,
        executable_path: str | None = None,
        rate_limiter: RateLimiter | None = None,
        cancellation: CancellationToken | None = None,
        browser_session: BrowserSession | None = None,
    ) -> None:
        super().__init__(scope_manager=scope_manager, output_dir=output_dir)
        self._viewport = viewport or ViewportConfig()
        self._navigation_timeout_ms = navigation_timeout_ms
        self._full_page = full_page
        self._executable_path = executable_path
        self._rate_limiter = rate_limiter
        self._cancellation = cancellation
        self._injected_browser = browser_session

    def _build_browser(self) -> BrowserSession:
        if self._injected_browser is not None:
            return self._injected_browser
        return PlaywrightBrowserManager(
            self.scope_manager,
            viewport=self._viewport,
            navigation_timeout_ms=self._navigation_timeout_ms,
            executable_path=self._executable_path,
        )

    @staticmethod
    def _sort_targets_https_first(targets: Sequence[tuple[str, int | None]]) -> list[tuple[str, int | None]]:
        return sorted(
            targets,
            key=lambda item: (0 if item[0].lower().startswith("https://") else 1, item[0]),
        )

    def run(
        self,
        targets: Sequence[HttpEndpointRecord | str],
    ) -> ModuleResult:
        """Capture screenshots for authorized, live targets without duplicate captures."""
        started_at = utc_now()
        errors: list[str] = []
        screenshots_dir = resolve_safe_path(self.output_dir, "screenshots")
        index = ScreenshotIndex(screenshots_dir)

        candidate_pairs: list[tuple[str, int | None]] = []
        for item in targets:
            if isinstance(item, HttpEndpointRecord):
                if not item.http_available:
                    continue
                if item.classification in {
                    AssetClassification.OUT_OF_SCOPE,
                    AssetClassification.THIRD_PARTY_DEPENDENCY,
                } and not self.scope_manager.restrictions.scan_third_party_infrastructure:
                    continue
                target_url = item.final_url or item.url
                candidate_pairs.append((target_url, item.http_status))
            else:
                candidate_pairs.append((item, None))

        ordered_targets = self._sort_targets_https_first(candidate_pairs)
        authorized_queue: list[tuple[str, str, int | None]] = []
        seen_urls: set[str] = set()

        for raw_url, known_status in ordered_targets:
            decision = self.scope_manager.authorize_url(raw_url)
            host = urlsplit(decision.normalized_target or raw_url).hostname or raw_url
            if not decision.allowed or decision.normalized_target is None:
                index.add_entry(
                    ScreenshotMetadata(
                        url=raw_url,
                        hostname=host,
                        http_status=known_status,
                        capture_status="skipped_out_of_scope",
                        full_page=self._full_page,
                        viewport=self._viewport,
                        error=decision.reason,
                    )
                )
                errors.append(f"Scope rejected screenshot target {raw_url!r}: {decision.reason}")
                continue

            if decision.normalized_target in seen_urls:
                index.add_entry(
                    ScreenshotMetadata(
                        url=decision.normalized_target,
                        hostname=host,
                        http_status=known_status,
                        capture_status="skipped_duplicate",
                        full_page=self._full_page,
                        viewport=self._viewport,
                        error="Duplicate URL skipped within same run.",
                    )
                )
                continue

            seen_urls.add(decision.normalized_target)
            authorized_queue.append((decision.normalized_target, host, known_status))

        if not authorized_queue:
            index_path = index.save()
            has_scope_rejections = any(
                e.capture_status == "skipped_out_of_scope" for e in index.entries
            )
            return self._build_result(
                status=ExecutionStatus.FAILED if has_scope_rejections else ExecutionStatus.SKIPPED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=len(errors),
                errors=errors or ["No approved live endpoints available for screenshot capture."],
                output_location=index_path,
                metadata={
                    "screenshots_dir": str(screenshots_dir),
                    "index_path": str(index_path),
                    "captured_count": 0,
                    "screenshots": [e.model_dump(mode="json") for e in index.entries],
                },
            )

        browser = self._build_browser()
        success_count = 0
        failure_count = sum(
            1 for e in index.entries if e.capture_status == "skipped_out_of_scope"
        )
        stopped_reason: str | None = None

        try:
            browser.start()
        except ToolMissingError as exc:
            index_path = index.save()
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=len(authorized_queue) + failure_count,
                errors=[str(exc)],
                output_location=index_path,
                metadata={
                    "screenshots_dir": str(screenshots_dir),
                    "index_path": str(index_path),
                    "captured_count": 0,
                    "screenshots": [e.model_dump(mode="json") for e in index.entries],
                },
            )
        except Exception as exc:
            index_path = index.save()
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=len(authorized_queue) + failure_count,
                errors=[f"Failed to launch Chromium browser: {exc}"],
                output_location=index_path,
                metadata={
                    "screenshots_dir": str(screenshots_dir),
                    "index_path": str(index_path),
                    "captured_count": 0,
                    "screenshots": [e.model_dump(mode="json") for e in index.entries],
                },
            )

        try:
            for url, host, known_status in authorized_queue:
                if index.is_duplicate(url, host):
                    index.add_entry(
                        ScreenshotMetadata(
                            url=url,
                            hostname=host,
                            http_status=known_status,
                            capture_status="skipped_duplicate",
                            full_page=self._full_page,
                            viewport=self._viewport,
                            error="Duplicate host skipped after prior scheme succeeded.",
                        )
                    )
                    continue

                try:
                    if self._cancellation is not None:
                        self._cancellation.raise_if_cancelled()
                    if self._rate_limiter is not None:
                        self._rate_limiter.acquire(self._cancellation)
                except StopConditionError as exc:
                    stopped_reason = str(exc)
                    errors.append(stopped_reason)
                    break

                filename, out_file = index.target_file_path(url, host)
                outcome = browser.capture(url, out_file, full_page=self._full_page)
                effective_status = outcome.http_status if outcome.http_status is not None else known_status

                if outcome.success:
                    index.mark_captured(url, host)
                    success_count += 1
                    index.add_entry(
                        ScreenshotMetadata(
                            url=url,
                            hostname=host,
                            screenshot_filename=filename,
                            screenshot_path=str(out_file),
                            http_status=effective_status,
                            capture_status="captured",
                            full_page=self._full_page,
                            viewport=self._viewport,
                        )
                    )
                else:
                    failure_count += 1
                    if outcome.blocked_redirect_reason:
                        cap_status = "blocked_redirect"
                    elif outcome.timed_out:
                        cap_status = "timeout"
                    else:
                        cap_status = "failed"
                    err_msg = outcome.error or "Unknown screenshot error"
                    errors.append(f"{url}: {err_msg}")
                    index.add_entry(
                        ScreenshotMetadata(
                            url=url,
                            hostname=host,
                            screenshot_filename=None,
                            screenshot_path=None,
                            http_status=effective_status,
                            capture_status=cap_status,  # type: ignore[arg-type]
                            full_page=self._full_page,
                            viewport=self._viewport,
                            error=err_msg,
                        )
                    )
        finally:
            browser.close()

        index_path = index.save()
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
            output_location=index_path,
            metadata={
                "screenshots_dir": str(screenshots_dir),
                "index_path": str(index_path),
                "captured_count": success_count,
                "stopped_reason": stopped_reason,
                "screenshots": [e.model_dump(mode="json") for e in index.entries],
            },
        )

