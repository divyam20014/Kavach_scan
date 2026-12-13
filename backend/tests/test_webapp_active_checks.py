"""Active web checks (WEB-SQLI-001/002, WEB-XSS-001, WEB-REDIR-001) against a fake HTTP service.

The fake plays a small application: each handler gets the parsed query/form parameters and returns
(status, headers, body). Nothing here touches the network.
"""

from __future__ import annotations

import html
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from app.integrations.http_service import HttpExchange
from app.scanners.webapp.active_checks import (
    ActiveChecks,
    _html_context,
    classify_reflections,
)
from app.scanners.webapp.crawler import FormRecord, PageRecord
from app.scanners.webapp.rules import Outcome
from app.scope.guard import TransportResponse

Handler = Callable[[str, dict[str, str]], tuple[int, list[tuple[str, str]], str]]


class FakeService:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.requests: list[tuple[str, str, bytes | None]] = []

    def fetch(
        self,
        method: str,
        url: str,
        *,
        headers: tuple[tuple[str, str], ...] = (),
        body: bytes | None = None,
        follow_redirects: bool = True,
    ) -> HttpExchange:
        self.requests.append((method, url, body))
        params = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
        if body:
            params.update(dict(parse_qsl(body.decode(), keep_blank_values=True)))
        status, hdrs, text = self.handler(method, params)
        response = TransportResponse(
            status=status,
            body=text.encode(),
            headers=tuple([("Content-Type", "text/html; charset=utf-8"), *hdrs]),
            url=url,
        )
        return HttpExchange(method=method, url=url, response=response)


class _Allow:
    allowed = True


class _Policy:
    def is_target_in_scope(self, url: str) -> _Allow:
        return _Allow()


def _page(url: str) -> PageRecord:
    return PageRecord(url=url, depth=0, status=200, content_type="text/html")


def _run(
    handler: Handler,
    *,
    pages: list[PageRecord] | None = None,
    forms: list[FormRecord] | None = None,
    max_requests: int = 50,
    **toggles: Any,
) -> tuple[ActiveChecks, FakeService]:
    service = FakeService(handler)
    options: dict[str, Any] = {
        "sqli_enabled": False,
        "xss_enabled": False,
        "boolean_enabled": False,
        "redirect_enabled": False,
        "post_forms": False,
    }
    options.update(toggles)
    active = ActiveChecks(
        service,  # type: ignore[arg-type]
        lambda: _Policy(),  # type: ignore[arg-type,return-value]
        max_requests=max_requests,
        **options,
    )
    active.run(pages or [], forms or [])
    return active, service


def _findings(active: ActiveChecks, rule: str) -> list[Any]:
    return [r for r in active.results if r.rule_id == rule and r.outcome == Outcome.FINDING]


# ---------------------------------------------------------------------------------- XSS


def test_context_classifier_tells_text_attributes_script_and_comments_apart() -> None:
    doc = (
        "<p>A</p><input value=\"B\"><input value='C'><input value=D>"
        "<script>var x = 'E';</script><!-- F --><textarea>G</textarea><div class=H>"
    )
    contexts = {ch: _html_context(doc, doc.index(ch + "<") if ch + "<" in doc else doc.index(ch)) for ch in "ABCDEFG"}
    assert contexts["A"] == "text"
    assert contexts["B"] == "attr_dq"
    assert contexts["C"] == "attr_sq"
    assert contexts["D"] == "attr_unquoted"
    assert contexts["E"] == "script"
    assert contexts["F"] == "comment"
    assert contexts["G"] == "rcdata"


def test_xss_confirms_raw_breakout_per_context_and_passes_encoded_output() -> None:
    def app(_method: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        raw = params.get("q", "")
        page = params.get("page", "")
        if page == "attr":
            return 200, [], f'<input value="{raw}">'
        if page == "text":
            return 200, [], f"<p>{raw}</p>"
        return 200, [], f"<p>{html.escape(raw, quote=True)}</p>"

    for page, context in (("attr", "attr_dq"), ("text", "text")):
        active, _ = _run(app, pages=[_page(f"http://t/x?q=hi&page={page}")], xss_enabled=True)
        found = [r for r in _findings(active, "WEB-XSS-001") if r.parameter == "q"]
        assert len(found) == 1 and context in found[0].rationale
    active, _ = _run(app, pages=[_page("http://t/x?q=hi&page=safe")], xss_enabled=True)
    assert not _findings(active, "WEB-XSS-001")
    assert any("encoded" in r.rationale for r in active.results if r.parameter == "q")


def test_xss_reflection_in_a_json_response_is_not_reported() -> None:
    def app(_m: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        return 200, [("Content-Type", "application/json")], '{"q": "' + params.get("q", "") + '"}'

    # the fake puts its own text/html first; the JSON header added after is a duplicate, so use a custom service
    class JsonService(FakeService):
        def fetch(self, method: str, url: str, **kwargs: Any) -> HttpExchange:  # type: ignore[override]
            ex = super().fetch(method, url, **kwargs)
            assert ex.response is not None
            ex.response = TransportResponse(
                status=200, body=ex.response.body, headers=(("Content-Type", "application/json"),), url=url
            )
            return ex

    service = JsonService(app)
    active = ActiveChecks(
        service,  # type: ignore[arg-type]
        lambda: _Policy(),  # type: ignore[arg-type,return-value]
        sqli_enabled=False,
        xss_enabled=True,
        max_requests=10,
    )
    active.run([_page("http://t/api?q=1")], [])
    assert not _findings(active, "WEB-XSS-001")


def test_classify_reflections_counts_and_pairs() -> None:
    pairs, count = classify_reflections('<p>kvx1<</p><input value="kvx1">', "kvx1")
    assert count == 2 and pairs[0] == ("text", "<") and pairs[1] == ("attr_dq", '"')


# ---------------------------------------------------------------------------------- SQLi


def test_sqli_error_probe_needs_an_error_the_original_response_lacks() -> None:
    def app(_m: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        if params.get("id", "").endswith("'"):
            return 500, [], "You have an error in your SQL syntax near ''' at line 1"
        return 200, [], "<p>item</p>"

    active, _ = _run(app, pages=[_page("http://t/item?id=7")], sqli_enabled=True)
    found = _findings(active, "WEB-SQLI-001")
    assert len(found) == 1 and found[0].parameter == "id" and found[0].evidence is not None

    def noisy(_m: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        return 200, [], "docs: You have an error in your SQL syntax is a MySQL message"

    active, _ = _run(noisy, pages=[_page("http://t/item?id=7")], sqli_enabled=True)
    assert not _findings(active, "WEB-SQLI-001")  # the same text is in the original response


def test_sqli_boolean_differential_is_probable_and_needs_a_stable_true_result() -> None:
    def app(_m: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        value = params.get("id", "")
        rows = "<li>row</li>" * 20
        return 200, [], f"<ul>{rows if '1=2' not in value else ''}</ul><p>shop</p>" + "x" * 400

    active, service = _run(app, pages=[_page("http://t/item?id=7")], boolean_enabled=True)
    found = _findings(active, "WEB-SQLI-002")
    assert len(found) == 1 and "1=2" in found[0].rationale
    assert len(service.requests) == 4  # baseline, true, false, true again

    calls = {"n": 0}

    def flaky(_m: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        calls["n"] += 1
        return 200, [], "<p>" + ("a" if calls["n"] % 2 else "b") * 600 + "</p>"

    active, _s = _run(flaky, pages=[_page("http://t/item?id=7")], boolean_enabled=True)
    assert not _findings(active, "WEB-SQLI-002")

    def static(_m: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        return 200, [], "<p>same</p>" * 50

    active, _s = _run(static, pages=[_page("http://t/item?id=7")], boolean_enabled=True)
    assert not _findings(active, "WEB-SQLI-002")


# ---------------------------------------------------------------------------------- redirect


def test_open_redirect_confirms_a_location_to_the_probe_host_only() -> None:
    def vulnerable(_m: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        return 302, [("Location", params.get("next", "/"))], ""

    def allow_listed(_m: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        target = params.get("next", "/")
        return 302, [("Location", target if target.startswith("/") and not target.startswith("//") else "/")], ""

    active, _ = _run(vulnerable, pages=[_page("http://t/login?next=/home")], redirect_enabled=True)
    assert len(_findings(active, "WEB-REDIR-001")) == 1
    active, _ = _run(allow_listed, pages=[_page("http://t/login?next=/home")], redirect_enabled=True)
    assert not _findings(active, "WEB-REDIR-001")

    # a parameter that does not look like a redirect target is left alone
    active, service = _run(vulnerable, pages=[_page("http://t/search?q=cats")], redirect_enabled=True)
    assert not service.requests


def test_open_redirect_through_meta_refresh_and_scheme_relative_urls() -> None:
    def app(_m: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        value = params.get("url", "")
        if value.startswith("//"):
            return 200, [], f'<meta http-equiv="refresh" content="0; url={value}">'
        return 200, [], "<p>blocked</p>"

    active, _ = _run(app, pages=[_page("http://t/go?url=/a")], redirect_enabled=True)
    found = _findings(active, "WEB-REDIR-001")
    assert len(found) == 1 and "meta refresh" in found[0].rationale


# ---------------------------------------------------------------------------------- forms


FORM = FormRecord(
    page="http://t/contact",
    action="http://t/contact/send",
    method="POST",
    fields=["name", "csrf_token", "msg", "go"],
    login_form=False,
    values={"name": "", "csrf_token": "abc", "msg": "", "go": "Send"},
    types={"name": "text", "csrf_token": "hidden", "msg": "textarea", "go": "submit"},
)


def test_post_forms_are_probed_only_when_allowed_and_tokens_and_logins_never() -> None:
    def echo(method: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        return 200, [], f"<p>{params.get('msg', '')}</p>"

    active, service = _run(echo, forms=[FORM], xss_enabled=True)
    assert not service.requests  # POST forms need active_probes.form_post_probes

    active, service = _run(echo, forms=[FORM], xss_enabled=True, post_forms=True)
    assert [r for r in _findings(active, "WEB-XSS-001") if r.parameter == "msg" and r.method == "POST"]
    probed = {r.parameter for r in active.results}
    assert "csrf_token" not in probed and "go" not in probed
    assert all(method == "POST" and body for method, _url, body in service.requests)
    # the page's own values travel with the request, including the token
    assert any(b"csrf_token=abc" in (body or b"") for _m, _u, body in service.requests)

    login = FormRecord("http://t/l", "http://t/l", "POST", ["user", "pw"], True)
    _a, service = _run(echo, forms=[login], xss_enabled=True, post_forms=True)
    assert not service.requests


def test_get_forms_are_probed_by_default_and_the_request_budget_is_respected() -> None:
    form = FormRecord(
        "http://t/s", "http://t/search", "GET", ["q", "lang"], False, {"q": "", "lang": "en"}, {}
    )

    def app(_m: str, params: dict[str, str]) -> tuple[int, list[tuple[str, str]], str]:
        return 200, [], f"<p>{params.get('q', '')}</p>"

    active, service = _run(app, forms=[form], xss_enabled=True)
    assert [r for r in _findings(active, "WEB-XSS-001") if r.parameter == "q"]
    q_probes = [url for _m, url, _b in service.requests if "kvx" in url.split("q=")[-1][:3]]
    assert q_probes and all("lang=en" in url for url in q_probes)  # the page's other values travel along

    _a, limited = _run(app, forms=[form], xss_enabled=True, sqli_enabled=True, max_requests=2)
    assert len(limited.requests) <= 2
