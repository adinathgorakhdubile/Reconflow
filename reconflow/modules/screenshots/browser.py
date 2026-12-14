"""Playwright Chromium lifecycle management and scope-guarded page capture."""

from __future__ import annotations

import logging
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from reconflow.core.exceptions import ToolMissingError
from reconflow.modules.screenshots.models import ViewportConfig
from reconflow.scope.scope_manager import ScopeManager

logger = logging.getLogger("reconflow.screenshots.browser")


@dataclass(frozen=True)
class BrowserCaptureOutcome:
    """Result of a single browser navigation and PNG capture attempt."""

    success: bool
    http_status: int | None
    timed_out: bool = False
    crashed: bool = False
    blocked_redirect_reason: str | None = None
    error: str | None = None


class BrowserSession(Protocol):
    """Protocol abstracting browser screenshot capture for Playwright and tests."""

    def start(self) -> None:
        """Launch or initialize the browser instance."""

    def capture(self, url: str, output_path: Path, *, full_page: bool) -> BrowserCaptureOutcome:
        """Navigate to url and save a PNG screenshot to output_path."""

    def close(self) -> None:
        """Shut down the browser instance cleanly."""


class PlaywrightBrowserManager:
    """Manages a single Playwright Chromium browser lifecycle with crash recovery."""

    def __init__(
        self,
        scope_manager: ScopeManager,
        *,
        viewport: ViewportConfig | None = None,
        navigation_timeout_ms: int = 15000,
        executable_path: str | None = None,
        playwright_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._scope_manager = scope_manager
        self._viewport = viewport or ViewportConfig()
        self._navigation_timeout_ms = max(1000, navigation_timeout_ms)
        self._executable_path = executable_path
        self._playwright_factory = playwright_factory
        self._pw_cm: Any = None
        self._pw: Any = None
        self._browser: Any = None

    def _resolve_playwright_factory(self) -> Callable[[], Any]:
        if self._playwright_factory is not None:
            return self._playwright_factory
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise ToolMissingError(
                "Playwright Python package is not installed. "
                "Install it with: pip install 'reconflow[visual]' && playwright install chromium"
            ) from exc
        return sync_playwright

    def _resolve_chromium_executable(self) -> str | None:
        if self._executable_path:
            return self._executable_path
        for candidate in ("chromium", "chromium-browser", "google-chrome"):
            found = shutil.which(candidate)
            if found:
                return found
        return None

    def start(self) -> None:
        """Start Playwright and launch a single headless Chromium instance."""
        if self._browser is not None:
            return
        factory = self._resolve_playwright_factory()
        self._pw_cm = factory()
        self._pw = self._pw_cm.__enter__()
        launch_kwargs: dict[str, Any] = {
            "headless": True,
            "args": [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
            ],
        }
        exec_path = self._resolve_chromium_executable()
        if exec_path:
            launch_kwargs["executable_path"] = exec_path
        self._browser = self._pw.chromium.launch(**launch_kwargs)

    def _restart_browser(self) -> None:
        self.close()
        self.start()

    def capture(
        self,
        url: str,
        output_path: Path,
        *,
        full_page: bool = False,
    ) -> BrowserCaptureOutcome:
        """Open an isolated BrowserContext, enforce navigation scope, and capture PNG."""
        # Pre-flight scope check
        decision = self._scope_manager.authorize_url(url)
        if not decision.allowed or decision.normalized_target is None:
            return BrowserCaptureOutcome(
                success=False,
                http_status=None,
                blocked_redirect_reason=decision.reason,
                error=f"Scope denied screenshot URL: {decision.reason}",
            )

        if self._browser is None:
            self.start()

        blocked_reason: str | None = None
        context: Any = None
        page: Any = None
        try:
            context = self._browser.new_context(
                viewport={
                    "width": self._viewport.width,
                    "height": self._viewport.height,
                },
                ignore_https_errors=True,
            )
            page = context.new_page()
            page.set_default_navigation_timeout(self._navigation_timeout_ms)

            def _route_guard(route: Any) -> None:
                nonlocal blocked_reason
                req = getattr(route, "request", None)
                req_url = getattr(req, "url", "") if req is not None else ""
                is_nav = getattr(req, "is_navigation_request", lambda: True)()
                if req_url:
                    if not is_nav and req_url.startswith(("data:", "blob:", "about:")):
                        route.continue_()
                        return
                    req_dec = self._scope_manager.authorize_url(req_url)
                    if not req_dec.allowed:
                        if is_nav:
                            blocked_reason = req_dec.reason
                        else:
                            logger.debug("Aborted out-of-scope subresource %s: %s", req_url, req_dec.reason)
                        route.abort()
                        return
                route.continue_()

            page.route("**/*", _route_guard)
            response = page.goto(
                decision.normalized_target,
                wait_until="domcontentloaded",
                timeout=self._navigation_timeout_ms,
            )
            if blocked_reason is not None:
                return BrowserCaptureOutcome(
                    success=False,
                    http_status=response.status if response is not None else None,
                    blocked_redirect_reason=blocked_reason,
                    error=f"Blocked out-of-scope navigation: {blocked_reason}",
                )

            output_path.parent.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(output_path), full_page=full_page)
            status = response.status if response is not None else None
            return BrowserCaptureOutcome(success=True, http_status=status)

        except Exception as exc:
            err_text = str(exc)
            low_err = err_text.lower()
            if blocked_reason is not None:
                return BrowserCaptureOutcome(
                    success=False,
                    http_status=None,
                    blocked_redirect_reason=blocked_reason,
                    error=f"Blocked out-of-scope navigation: {blocked_reason}",
                )
            if "timeout" in low_err:
                return BrowserCaptureOutcome(
                    success=False,
                    http_status=None,
                    timed_out=True,
                    error=f"Navigation timeout after {self._navigation_timeout_ms}ms: {err_text}",
                )
            crashed = any(
                tok in low_err
                for tok in ("crashed", "target closed", "browser has been closed", "disconnected")
            )
            if crashed:
                # Recover cleanly so subsequent hosts can still be captured.
                try:
                    self._restart_browser()
                except Exception as restart_exc:
                    logger.debug("Browser restart after crash failed: %s", restart_exc)
            return BrowserCaptureOutcome(
                success=False,
                http_status=None,
                crashed=crashed,
                error=f"Screenshot capture failed: {err_text}",
            )
        finally:
            if page is not None:
                try:
                    page.close()
                except Exception as close_exc:
                    logger.debug("Page close failed during cleanup: %s", close_exc)
            if context is not None:
                try:
                    context.close()
                except Exception as close_exc:
                    logger.debug("Context close failed during cleanup: %s", close_exc)

    def close(self) -> None:
        """Close browser and Playwright runtime safely."""
        if self._browser is not None:
            try:
                self._browser.close()
            except Exception as close_exc:
                logger.debug("Browser close failed during cleanup: %s", close_exc)
            self._browser = None
        if self._pw_cm is not None:
            try:
                self._pw_cm.__exit__(None, None, None)
            except Exception as exit_exc:
                logger.debug("Playwright runtime exit failed during cleanup: %s", exit_exc)
            self._pw_cm = None
            self._pw = None

    def __enter__(self) -> PlaywrightBrowserManager:
        self.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

