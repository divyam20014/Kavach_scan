"""Unit tests for the form-login session helpers (cookie jar, login-form detection)."""

from __future__ import annotations

from app.models.project import ScanPolicy
from app.scanners.webapp.html import parse_html
from app.scanners.webapp.profile import validate_parameters
from app.scanners.webapp.session import (
    LOGOUT_URL,
    CookieJar,
    _password_field,
    _username_field,
)


def test_cookies_go_back_only_to_the_host_that_set_them() -> None:
    jar = CookieJar()
    jar.observe("http://a.test:80/x", ["sid=1; Path=/; Domain=test", "theme=dark"])
    assert jar.header_for("http://a.test:80/other") == "sid=1; theme=dark"
    assert jar.header_for("http://b.test:80/") == ""  # Domain= is deliberately ignored
    assert jar.header_for("http://a.test:81/") == ""


def test_expired_and_emptied_cookies_are_dropped() -> None:
    jar = CookieJar()
    jar.observe("http://a.test/", ["sid=1", "keep=2"])
    jar.observe("http://a.test/", ["sid=; Max-Age=0", "keep=3"])
    assert jar.header_for("http://a.test/") == "keep=3"


def test_login_form_fields_are_detected() -> None:
    html = (
        '<form action="/l" method="post"><input type="hidden" name="csrf" value="t">'
        '<input name="email" type="email"><input name="pw" type="password"></form>'
    )
    form = parse_html(html).forms[0]
    assert _password_field(form) == "pw"
    assert _username_field(form, "pw", "") == "email"
    assert _username_field(form, "pw", "csrf") == "csrf"
    assert _username_field(form, "pw", "missing") is None


def test_logout_and_account_deletion_paths_are_recognised() -> None:
    for path in ("/logout", "/users/sign_out", "/account/delete-account", "/LogOff.aspx"):
        assert LOGOUT_URL.search(path), path
    for path in ("/blog", "/catalog/outdoor", "/account/orders"):
        assert not LOGOUT_URL.search(path), path


def test_form_login_parameters_are_validated() -> None:
    policy = ScanPolicy()
    assert validate_parameters({"auth_scheme": "form"}, policy)
    ok = {
        "auth_scheme": "form",
        "auth_login_url": "/login",
        "auth_username_ref": "env:APP_USER",
        "auth_password_ref": "env:APP_PW",
    }
    assert validate_parameters(ok, policy) == []
    assert validate_parameters({**ok, "auth_password_ref": "hunter2"}, policy)
    assert validate_parameters({**ok, "auth_login_url": "javascript:x"}, policy)
