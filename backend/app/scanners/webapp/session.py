"""Form-login session handling for authenticated crawls.

Three small pieces, all in memory only:

- `CookieJar`: remembers the cookies a host sets and sends them back to that exact host and
  port only (host-only semantics; `Domain=` is ignored on purpose, so a session cookie is
  never offered to another origin or a sibling subdomain).
- `FormSession`: performs one operator-configured form login (GET the login page, fill in
  the form it finds, POST it) and decides when the session has expired and a fresh login
  is needed. It never guesses credentials: the account comes from two environment aliases.
- `LOGOUT_URL`: links and forms that would end the session or destroy the account, which an
  authenticated crawl must not follow.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import quote, urljoin, urlsplit

from app.scanners.webapp.html import FormInfo, parse_html

if TYPE_CHECKING:
    from app.integrations.http_service import HttpExchange, HttpService

#: Paths that end the session or destroy the account.
LOGOUT_URL = re.compile(
    r"(?i)(log[-_ ]?out|sign[-_ ]?out|log[-_ ]?off|sign[-_ ]?off|/exit(?:[/?.]|$)"
    r"|delete[-_]?(?:my[-_]?)?account|close[-_]?account|deactivate)"
)
MAX_RELOGINS = 3
MAX_COOKIES_PER_HOST = 50
_TEXT_TYPES = frozenset({"", "input", "text", "email", "tel", "search"})


class LoginFailed(RuntimeError):
    """The configured login did not produce a session. Messages never contain credentials."""


def _host_key(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{(parts.hostname or '').lower()}:{parts.port or ''}"


def _parse_set_cookie(raw: str) -> tuple[str, str, bool] | None:
    """(name, value, expired) for one Set-Cookie header, or None when malformed."""
    head, *attrs = raw.split(";")
    name, sep, value = head.partition("=")
    name = name.strip()
    if not sep or not name:
        return None
    expired = False
    for attr in attrs:
        key, _, val = attr.strip().partition("=")
        if key.lower() == "max-age" and val.strip().lstrip("-").isdigit():
            expired = expired or int(val.strip()) <= 0
        elif key.lower() == "expires" and val.strip().lower().endswith(" 1970 00:00:00 gmt"):
            expired = True
    return name, value.strip(), expired or value.strip() == ""


class CookieJar:
    def __init__(self) -> None:
        self._cookies: dict[str, dict[str, str]] = {}
        self._lock = threading.Lock()

    def observe(self, url: str, set_cookie_headers: list[str]) -> None:
        if not set_cookie_headers:
            return
        key = _host_key(url)
        with self._lock:
            jar = self._cookies.setdefault(key, {})
            for raw in set_cookie_headers:
                parsed = _parse_set_cookie(raw)
                if parsed is None:
                    continue
                name, value, expired = parsed
                if expired:
                    jar.pop(name, None)
                elif name in jar or len(jar) < MAX_COOKIES_PER_HOST:
                    jar[name] = value

    def header_for(self, url: str) -> str:
        with self._lock:
            jar = dict(self._cookies.get(_host_key(url), {}))
        return "; ".join(f"{k}={v}" for k, v in jar.items())

    def names_for(self, url: str) -> list[str]:
        with self._lock:
            return sorted(self._cookies.get(_host_key(url), {}))

    def clear(self) -> None:
        with self._lock:
            self._cookies.clear()


@dataclass
class FormLoginConfig:
    login_url: str
    username: str = field(repr=False)
    password: str = field(repr=False)
    username_field: str = ""


def _login_form(forms: list[FormInfo]) -> FormInfo | None:
    return next((f for f in forms if f.has_password), None)


def _password_field(form: FormInfo) -> str | None:
    return next((n for n in form.fields if form.types.get(n) == "password"), None)


def _username_field(form: FormInfo, password_field: str, explicit: str) -> str | None:
    if explicit:
        return explicit if explicit in form.fields else None
    before = form.fields[: form.fields.index(password_field)]
    candidates = [n for n in before if form.types.get(n, "") in _TEXT_TYPES]
    return candidates[-1] if candidates else None


class FormSession:
    """One authenticated session for a scan; thread-safe enough for the crawler's use."""

    def __init__(
        self,
        config: FormLoginConfig,
        jar: CookieJar,
        emit: Callable[[str, str], None] = lambda _kind, _msg: None,
    ) -> None:
        self.config = config
        self.jar = jar
        self.emit = emit
        self.logins = 0
        self._relogins = 0
        self._busy = False
        self._service: HttpService | None = None
        self._login_path = urlsplit(config.login_url).path.rstrip("/") or "/"

    # ------------------------------------------------------------------ login

    def login(self, service: HttpService) -> None:
        self._service = service
        self._busy = True
        try:
            self._login(service)
        finally:
            self._busy = False

    def _login(self, service: HttpService) -> None:
        cfg = self.config
        self.jar.clear()
        page = service.fetch("GET", cfg.login_url)
        if page.response is None:
            raise LoginFailed(f"login page could not be fetched ({page.error_kind or 'no reply'})")
        if page.response.status >= 400:
            raise LoginFailed(f"login page answered HTTP {page.response.status}")
        text = page.response.body.decode("utf-8", "replace")
        form = _login_form(parse_html(text).forms)
        if form is None:
            raise LoginFailed("no form with a password field was found on the login page")
        password_field = _password_field(form)
        username_field = _username_field(form, password_field or "", cfg.username_field)
        if password_field is None or username_field is None:
            raise LoginFailed(
                "could not tell which form field takes the username; "
                "set auth_username_field to its name"
            )
        data = dict(form.values)
        data[username_field] = cfg.username
        data[password_field] = cfg.password
        body = "&".join(f"{quote(k, safe='')}={quote(v, safe='')}" for k, v in data.items())
        action = urljoin(page.final_url, form.action) if form.action else page.final_url
        method = form.method.upper() if form.method.upper() in ("GET", "POST") else "POST"
        if method == "GET":
            sent = service.fetch("GET", action.split("?", 1)[0] + "?" + body)
        else:
            sent = service.fetch(
                "POST",
                action,
                headers=(("Content-Type", "application/x-www-form-urlencoded"),),
                body=body.encode("ascii"),
            )
        if sent.response is None:
            raise LoginFailed(f"login request failed ({sent.error_kind or 'no reply'})")
        if sent.response.status >= 400:
            raise LoginFailed(f"login answered HTTP {sent.response.status}")
        landing = sent.response.body.decode("utf-8", "replace")
        if _login_form(parse_html(landing).forms) is not None:
            raise LoginFailed("the login form was shown again: the credentials were not accepted")
        self.logins += 1
        names = self.jar.names_for(cfg.login_url)
        if not names:
            raise LoginFailed("login produced no session cookie")
        self.emit("auth", f"form login succeeded; session cookies set: {', '.join(names)}")

    # ------------------------------------------------------------------ expiry

    def expired(self, exchange: HttpExchange) -> bool:
        """True when this response looks like 'log in again' for a non-login page."""
        if self._busy or exchange.response is None:
            return False
        requested = urlsplit(exchange.url).path.rstrip("/") or "/"
        if requested == self._login_path:
            return False
        if exchange.response.status == 401:
            return True
        landed = urlsplit(exchange.final_url).path.rstrip("/") or "/"
        redirected = any(h.status in (301, 302, 303, 307) for h in exchange.hops)
        return landed == self._login_path and redirected

    def recover(self, exchange: HttpExchange) -> bool:
        """Log in again after expiry. At most `MAX_RELOGINS` times per scan."""
        if self._service is None or not self.expired(exchange):
            return False
        if self._relogins >= MAX_RELOGINS:
            return False
        self._relogins += 1
        self.emit(
            "auth", f"session looks expired; logging in again ({self._relogins}/{MAX_RELOGINS})"
        )
        try:
            self.login(self._service)
        except LoginFailed as exc:
            self._relogins = MAX_RELOGINS
            self.emit("auth", f"re-login failed ({exc}); continuing without a session")
            return False
        return True
