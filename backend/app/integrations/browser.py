"""Headless-browser page inspection for the security checklist (console output, web storage).

The browser never talks to the network itself. Every request the page makes is intercepted
and answered by the caller's `fetch`, which goes through `HttpService` (scope guard, pinned
transport, budgets). As a second line, the browser is pointed at a dead proxy (loopback
included), WebSockets are closed and service workers are blocked, so anything that escaped
interception fails instead of connecting.

Playwright is an optional dependency and drives an already-installed Edge or Chrome; nothing
is downloaded. When either is missing the report says so and nothing is inspected.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

#: `fetch(url)` -> (status, headers, body), or None when the request must not be made or failed.
Fetch = Callable[[str], tuple[int, list[tuple[str, str]], bytes] | None]

CHANNELS = ("msedge", "chrome")
MAX_REQUESTS = 80
MAX_CONSOLE_MESSAGES = 200
MAX_STORAGE_ENTRIES = 200
NAVIGATION_TIMEOUT_MS = 90_000
SETTLE_MS = 2_500
_DEAD_PROXY = {"server": "http://127.0.0.1:9", "bypass": "<-loopback>"}
_DROP_HEADERS = frozenset({"content-encoding", "content-length", "transfer-encoding", "connection"})
_STORAGE_JS = """(max) => {
  const out = [];
  const stores = [["localStorage", localStorage], ["sessionStorage", sessionStorage]];
  for (const [area, store] of stores) {
    for (let i = 0; i < store.length && out.length < max; i++) {
      const key = store.key(i);
      out.push([area, String(key).slice(0, 200), String(store.getItem(key)).slice(0, 4096)]);
    }
  }
  return out;
}"""


@dataclass
class BrowserReport:
    ok: bool
    reason: str = ""  # why nothing was inspected, when not ok
    #: (area, key, value). Values are for in-memory classification only; never persist them.
    storage: list[tuple[str, str, str]] = field(default_factory=list)
    console: list[str] = field(default_factory=list)


def inspect_page(url: str, fetch: Fetch) -> BrowserReport:
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError:
        return BrowserReport(
            False, "Playwright is not installed. Run: poetry install --extras browser"
        )

    interrupted: list[BaseException] = []
    requests = 0

    def handle(route: Any) -> None:
        nonlocal requests
        request = route.request
        if interrupted or request.method != "GET" or requests >= MAX_REQUESTS:
            route.abort()
            return
        requests += 1
        try:
            answer = fetch(request.url)
        except BaseException as exc:  # noqa: BLE001 - cancellation/kill switch: re-raised below
            interrupted.append(exc)
            route.abort()
            return
        if answer is None:
            route.abort()
            return
        status, headers, body = answer
        merged: dict[str, str] = {}
        for name, value in headers:
            key = name.lower()
            if key in _DROP_HEADERS:
                continue
            joiner = "\n" if key == "set-cookie" else ", "
            merged[key] = f"{merged[key]}{joiner}{value}" if key in merged else value
        route.fulfill(status=status, headers=merged, body=body)

    report = BrowserReport(True)

    def on_console(message: Any) -> None:
        if message.type in ("error", "warning") and len(report.console) < MAX_CONSOLE_MESSAGES:
            text = str(message.text)
            if not text.startswith("Failed to load resource"):  # includes what we blocked
                report.console.append(text[:2000])

    def on_page_error(error: Any) -> None:
        if len(report.console) < MAX_CONSOLE_MESSAGES:
            report.console.append(f"{error}\n{getattr(error, 'stack', '') or ''}"[:2000])

    failure = ""
    try:
        with sync_playwright() as p:
            browser = None
            for channel in CHANNELS:
                try:
                    browser = p.chromium.launch(
                        channel=channel,
                        headless=True,
                        proxy=_DEAD_PROXY,  # type: ignore[arg-type]
                        args=["--force-webrtc-ip-handling-policy=disable_non_proxied_udp"],
                    )
                    break
                except PlaywrightError:
                    continue
            if browser is None:
                return BrowserReport(False, "No usable Microsoft Edge or Google Chrome was found")
            try:
                context = browser.new_context(service_workers="block", accept_downloads=False)
                context.route("**/*", handle)
                context.route_web_socket("**/*", lambda ws: ws.close())
                page = context.new_page()
                page.on("console", on_console)
                page.on("pageerror", on_page_error)
                try:
                    page.goto(url, wait_until="load", timeout=NAVIGATION_TIMEOUT_MS)
                    page.wait_for_timeout(SETTLE_MS)
                    report.storage = [
                        (str(a), str(k), str(v))
                        for a, k, v in page.evaluate(_STORAGE_JS, MAX_STORAGE_ENTRIES)
                    ]
                except PlaywrightError as exc:
                    failure = f"The page could not be loaded in the browser: {str(exc)[:300]}"
            finally:
                browser.close()
    except PlaywrightError as exc:
        failure = f"The browser could not be driven: {str(exc)[:300]}"
    if interrupted:
        raise interrupted[0]
    return BrowserReport(False, failure) if failure else report
