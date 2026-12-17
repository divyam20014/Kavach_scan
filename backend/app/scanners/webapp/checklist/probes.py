# ruff: noqa: E501 - checklist wording and tables read better unwrapped
"""Extra requests sent only by a checklist scan (`checklist: true`).

- sensitive files: one GET per origin for each path in a fixed list (TBD-118), plus one GET
  for a random path that cannot exist, to recognise sites that answer 200 to anything. A
  file counts as exposed only when its *content* matches; a status code alone never does.
  File contents are never stored: evidence is status, type, size and the signature name.
- TRACE: one request per origin, carrying a random marker header.
- CORS preflight: one OPTIONS per origin from an untrusted Origin asking for PUT.

The service passed in must carry no credentials: exposure is judged as an anonymous
visitor sees it, and TRACE echoes request headers back.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from app.integrations.http_service import HttpExchange, HttpService
from app.models.common import Severity
from app.scanners.webapp.checks import DEBUG_SIGNATURES
from app.scanners.webapp.probes import CORS_TEST_ORIGIN
from app.scanners.webapp.rules import CheckResult, EvidenceDraft, Outcome

Status = Literal["pass", "fail", "pending"]


@dataclass(frozen=True)
class ProbeFact:
    """What one probe established for one checklist row and origin."""

    row: int
    status: Status
    detail: str


@dataclass(frozen=True)
class FileProbe:
    row: int
    path: str
    signature: str  # what a match means, shown to the operator
    pattern: re.Pattern[bytes]
    html: bool = False  # the real file is itself an HTML page


def _rx(pattern: bytes) -> re.Pattern[bytes]:
    return re.compile(pattern, re.I | re.M)


_SQL = _rx(rb"CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump|^SQLite format 3")

FILE_PROBES: tuple[FileProbe, ...] = (
    FileProbe(24, "/.env", "environment variable assignments", _rx(rb"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=")),
    FileProbe(25, "/.git/config", "Git configuration", _rx(rb"^\s*\[core\]")),
    FileProbe(26, "/backup.sql", "SQL dump", _SQL),
    FileProbe(27, "/database.sql", "SQL dump", _SQL),
    FileProbe(28, "/config.bak", "configuration backup", _rx(rb"<\?php|^\s*[\w.\-]+\s*[=:]\s*\S|^\s*server\s*\{")),
    FileProbe(29, "/test.log", "log lines", _rx(rb"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}|\b(?:ERROR|WARN(?:ING)?|DEBUG|INFO)\b|\[\d{2}/\w{3}/\d{4}")),
    FileProbe(30, "/phpinfo.php", "phpinfo() output", _rx(rb"phpinfo\(\)|<title>PHP [\d.]+ - phpinfo|PHP Version\s*</"), html=True),
    FileProbe(31, "/server-status", "Apache server status", _rx(rb"Apache Server Status for"), html=True),
    FileProbe(34, "/.git/HEAD", "Git HEAD reference", _rx(rb"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)")),
    FileProbe(34, "/.htaccess", "Apache access rules", _rx(rb"^\s*(?:RewriteEngine|RewriteRule|AuthType|Deny from|Require |Options |<Files)")),
    FileProbe(34, "/.htpasswd", "password hashes", _rx(rb"^[^:\s<]+:(?:\$|\{SHA\})")),
    FileProbe(34, "/.svn/entries", "Subversion metadata", _rx(rb"\A\d+\s*\n")),
    FileProbe(34, "/.DS_Store", "macOS folder metadata", _rx(rb"\A\x00\x00\x00\x01Bud1")),
)

_ABSENT = frozenset({400, 401, 403, 404, 405, 410, 451})
_HTML_START = re.compile(rb"\A\s*(?:<!doctype html|<html|<head|<body)", re.I)


def _looks_html(exchange: HttpExchange) -> bool:
    response = exchange.response
    if response is None:
        return False
    ctype = (response.header("Content-Type") or "").lower()
    return "html" in ctype or bool(_HTML_START.match(response.body or b""))


def _no_answer(exchange: HttpExchange) -> str:
    if exchange.error_kind == "blocked":
        return f"not requested: {exchange.error}"[:300]
    return f"request failed: {exchange.error_kind} {exchange.error}"[:300]


def classify_file(
    probe: FileProbe, exchange: HttpExchange, baseline: HttpExchange
) -> tuple[Status, str]:
    response = exchange.response
    if response is None:
        return "pending", _no_answer(exchange)
    status = response.status
    if status in _ABSENT:
        return "pass", f"HTTP {status}"
    if 300 <= status < 400:
        return "pass", f"HTTP {status} redirect, the file is not served"
    if not 200 <= status < 300:
        return "pending", f"HTTP {status}: could not tell whether the file exists"
    body = response.body or b""
    if not body.strip():
        return "pass", f"HTTP {status} with an empty body"
    html = _looks_html(exchange)
    if (probe.html or not html) and probe.pattern.search(body):
        return "fail", f"HTTP {status}, {len(body)} bytes, content matches {probe.signature}"
    fallback = baseline.response
    if fallback is not None and 200 <= fallback.status < 300 and fallback.body == body:
        return "pass", f"HTTP {status}, identical to the site's answer for a path that does not exist"
    if html:
        return "pass", f"HTTP {status}, an HTML page without {probe.signature}"
    ctype = response.header("Content-Type") or "no content type"
    return "pending", f"HTTP {status}, {len(body)} bytes of {ctype[:80]} that match no known signature: open it and check"


def sensitive_file_probes(
    origin: str, service: HttpService, checkpoint: Callable[[], None]
) -> tuple[list[CheckResult], list[ProbeFact]]:
    results: list[CheckResult] = []
    facts: list[ProbeFact] = []
    baseline = service.fetch(
        "GET", f"{origin}/kavach-not-found-{secrets.token_hex(8)}", follow_redirects=False
    )
    if baseline.response is not None:
        text = baseline.response.body.decode("utf-8", "replace")
        leaked = next((label for label, rx in DEBUG_SIGNATURES if rx.search(text)), "")
        if leaked:
            facts.append(ProbeFact(72, "fail", f"{origin}: {leaked} shown for a path that does not exist"))
    for probe in FILE_PROBES:
        checkpoint()
        url = origin + probe.path
        exchange = service.fetch("GET", url, follow_redirects=False)
        status, detail = classify_file(probe, exchange, baseline)
        facts.append(ProbeFact(probe.row, status, f"{url}: {detail}"))
        if status == "fail":
            response = exchange.response
            results.append(
                CheckResult(
                    "WEB-FILE-001",
                    Outcome.FINDING,
                    url,
                    f"{probe.path} is publicly readable ({probe.signature})",
                    status=response.status if response else None,
                    evidence=EvidenceDraft(
                        request_excerpt=f"GET {probe.path} HTTP/1.1",
                        response_excerpt=f"{detail}\n[file contents deliberately not stored]",
                        bytes_observed=len(response.body) if response else None,
                    ),
                )
            )
        elif status == "pass":
            results.append(CheckResult("WEB-FILE-001", Outcome.PASS, url, detail))
        else:
            results.append(CheckResult("WEB-FILE-001", Outcome.ERROR, url, detail))
    return results, facts


def trace_probe(origin: str, service: HttpService) -> tuple[list[CheckResult], ProbeFact]:
    marker = secrets.token_hex(12)
    url = origin + "/"
    exchange = service.fetch(
        "TRACE", url, headers=(("X-Kavach-Trace-Check", marker),), follow_redirects=False
    )
    response = exchange.response
    if response is None:
        return [], ProbeFact(42, "pending", f"{url}: {_no_answer(exchange)}")
    ctype = (response.header("Content-Type") or "").lower()
    if 200 <= response.status < 300 and (
        marker.encode() in (response.body or b"") or ctype.startswith("message/http")
    ):
        finding = CheckResult(
            "WEB-METHOD-001",
            Outcome.FINDING,
            url,
            "a TRACE request was accepted and the request was echoed back",
            parameter="TRACE",
            method="TRACE",
            status=response.status,
            evidence=EvidenceDraft(
                request_excerpt="TRACE / HTTP/1.1",
                response_excerpt=f"HTTP {response.status}; the request was echoed in the response",
            ),
        )
        return [finding], ProbeFact(42, "fail", f"{url}: TRACE accepted and echoed the request")
    if 200 <= response.status < 300:
        return [], ProbeFact(42, "pass", f"{url}: TRACE is not implemented (HTTP {response.status} normal page, nothing echoed)")
    if response.status in (429, 502, 503, 504):
        return [], ProbeFact(42, "pending", f"{url}: HTTP {response.status}, the server did not give a usable answer")
    return [], ProbeFact(42, "pass", f"{url}: TRACE rejected with HTTP {response.status}")


def preflight_probe(origin: str, service: HttpService) -> tuple[list[CheckResult], ProbeFact]:
    url = origin + "/"
    exchange = service.fetch(
        "OPTIONS",
        url,
        headers=(("Origin", CORS_TEST_ORIGIN), ("Access-Control-Request-Method", "PUT")),
        follow_redirects=False,
    )
    response = exchange.response
    if response is None:
        return [], ProbeFact(43, "pending", f"{url}: {_no_answer(exchange)}")
    acao = (response.header("Access-Control-Allow-Origin") or "").strip()
    creds = (response.header("Access-Control-Allow-Credentials") or "").strip().lower() == "true"
    if acao in (CORS_TEST_ORIGIN, "null", "*"):
        detail = f"preflight from an untrusted origin was answered with Access-Control-Allow-Origin: {acao}" + (
            " and Allow-Credentials: true" if creds else ""
        )
        finding = CheckResult(
            "WEB-CORS-001",
            Outcome.FINDING,
            url,
            detail,
            parameter="preflight",
            method="OPTIONS",
            status=response.status,
            severity=Severity.MEDIUM if creds else Severity.LOW,
            evidence=EvidenceDraft(
                request_excerpt=f"OPTIONS / HTTP/1.1\nOrigin: {CORS_TEST_ORIGIN}\nAccess-Control-Request-Method: PUT",
                response_excerpt=f"HTTP {response.status}\nAccess-Control-Allow-Origin: {acao}",
            ),
        )
        return [finding], ProbeFact(43, "fail", f"{url}: {detail}")
    if response.status in (429, 500, 502, 503, 504):
        return [], ProbeFact(43, "pending", f"{url}: the preflight was answered with HTTP {response.status}")
    return [], ProbeFact(43, "pass", f"{url}: HTTP {response.status}, an untrusted origin is not allowed")
