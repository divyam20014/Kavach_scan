"""Web application scanner job runner (module `web_app`).

Stages: profile → transport (HTTPS/certificate) → crawl (+ passive checks, components)
→ CORS → TLS tool → components/CVE → skipped groups → findings → summary.

Safety properties:
- every HTTP request goes through `HttpService` → `ScopeGuard` → budgeted transport;
- the TLS tool runs only after `authorize_connect` and is given the pinned IP;
- cancellation, kill switch, authorization lapse, budget and duration limits surface as
  `JobStop` from any request or checkpoint. Partial results gathered so far are still
  written (findings + outputs; no further network activity), then the stop propagates.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from app.core.redaction import redact
from app.integrations.browser import BrowserReport, Fetch, inspect_page
from app.integrations.http_client import HttpClientConfig, default_transport_factory
from app.integrations.http_service import HttpExchange, HttpService
from app.integrations.tls_probe import (
    PROBE_LABEL,
    CipherProbeReport,
    TlsProbeReport,
    probe_protocols,
    probe_weak_ciphers,
)
from app.jobs.context import JobContext, JobStop, RunResult
from app.models.common import ScanModule, ScanState
from app.models.project import ScanPolicy
from app.scanners.webapp.active_checks import ActiveChecks
from app.scanners.webapp.checklist import activechecks, apichecks, urlchecks
from app.scanners.webapp.checklist.evaluate import Observations, build_checklist
from app.scanners.webapp.checklist.probes import (
    ProbeFact,
    preflight_probe,
    sensitive_file_probes,
    trace_probe,
)
from app.scanners.webapp.checks import PassiveChecks, origin_of
from app.scanners.webapp.components import (
    ComponentDetector,
    CveCatalog,
    NoCveCatalog,
    cve_results,
)
from app.scanners.webapp.crawler import Crawler, CrawlResult, PageRecord
from app.scanners.webapp.findings import FindingWriter, summarize_outcomes
from app.scanners.webapp.html import HtmlInfo
from app.scanners.webapp.probes import cors_check, http_methods_check, transport_checks
from app.scanners.webapp.profile import (
    WebScanProfile,
    build_profile,
    validate_parameters,
)
from app.scanners.webapp.rules import (
    CATALOG_VERSION,
    RULES,
    CheckResult,
    EvidenceDraft,
    Outcome,
)
from app.scanners.webapp.session import (
    CookieJar,
    FormLoginConfig,
    FormSession,
    LoginFailed,
)
from app.scope.guard import ScopeBlocked, Transport

TransportFactory = Callable[[HttpClientConfig], Transport]
MAX_COVERAGE_ROWS = 5000
MAX_RESOURCES_LISTED = 1000


OUTPUT_MAX_ITEMS = 20_000


def _json(data: Any) -> bytes:
    """Serialize a scan output; every string is redacted (URLs may carry tokens)."""
    safe = redact(json.loads(json.dumps(data, default=str)), max_items=OUTPUT_MAX_ITEMS)
    return json.dumps(safe, indent=2, ensure_ascii=False).encode("utf-8")


def _resolve_secret(ref: str) -> str | None:
    """Mirrors `apisec/runner.py`'s own resolver: env-alias only, never a raw secret."""
    if ref.startswith("env:"):
        return os.environ.get(ref[4:])
    return None


def _auth_headers(params: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    """Build the one configured session-credential header, resolved at run time only.

    Raises if a scheme other than "none" is configured but its secret alias does not
    resolve, rather than silently crawling unauthenticated while the operator believes
    authentication is active.
    """
    scheme = params.get("auth_scheme") or "none"
    if scheme in ("none", "form"):  # form login keeps its session in the cookie jar
        return ()
    ref = str(params.get("auth_secret_ref") or "")
    secret = _resolve_secret(ref)
    if not secret:
        raise RuntimeError(
            f"authenticated crawling is configured (auth_scheme={scheme!r}) but the "
            f"credential referenced by {ref!r} is not available; set that environment "
            "variable before starting the scan"
        )
    header_name = str(params.get("auth_header_name") or "Authorization")
    if scheme == "bearer":
        return ((header_name, f"Bearer {secret}"),)
    if scheme == "header":
        return ((header_name, secret),)
    if scheme == "cookie":
        return (("Cookie", f"{header_name}={secret}"),)
    if scheme == "basic":
        token = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        return (("Authorization", f"Basic {token}"),)
    return ()


def _form_login(params: dict[str, Any], targets: list[str]) -> FormLoginConfig | None:
    """The form-login account, resolved from environment aliases at run time only."""
    if (params.get("auth_scheme") or "none") != "form":
        return None
    values = {}
    for name in ("auth_username_ref", "auth_password_ref"):
        ref = str(params.get(name) or "")
        secret = _resolve_secret(ref)
        if not secret:
            raise RuntimeError(
                f"form login is configured but the credential referenced by {ref!r} is not "
                "available; set that environment variable before starting the scan"
            )
        values[name] = secret
    login = str(params.get("auth_login_url") or "")
    if login.startswith("/"):
        login = origin_of(targets[0]) + login
    return FormLoginConfig(
        login_url=login,
        username=values["auth_username_ref"],
        password=values["auth_password_ref"],
        username_field=str(params.get("auth_username_field") or ""),
    )


class WebAppRunner:
    name = "web_app"

    def __init__(
        self,
        *,
        transport_factory: TransportFactory = default_transport_factory,
        tls_probe: Callable[[str, int, str], TlsProbeReport] = probe_protocols,
        cve_catalog: CveCatalog | None = None,
        cipher_probe: Callable[[str, int, str], CipherProbeReport] = probe_weak_ciphers,
        browser: Callable[[str, Fetch], BrowserReport] = inspect_page,
    ) -> None:
        self.transport_factory = transport_factory
        self.tls_probe = tls_probe
        self.cipher_probe = cipher_probe
        self.browser = browser
        self.cve_catalog: CveCatalog = cve_catalog or NoCveCatalog()

    def validate_parameters(self, params: dict[str, Any], policy: ScanPolicy) -> list[str]:
        return validate_parameters(params, policy)

    # ------------------------------------------------------------------ run

    def run(self, ctx: JobContext) -> RunResult:
        profile = build_profile(dict(ctx.scan.parameters), ctx.policy)
        ctx.write_output("profile.json", _json(profile.model_dump(mode="json")))
        ctx.emit(
            "profile",
            f"web scan profile (catalog {CATALOG_VERSION}, safe mode)",
            enabled=[c.group for c in profile.checks if c.enabled],
            disabled=[c.group for c in profile.checks if not c.enabled],
        )
        state = _RunState(profile)
        stop: JobStop | None = None
        try:
            self._scan(ctx, profile, state)
        except JobStop as exc:
            stop = exc
            ctx.emit(
                "partial", f"scan stopped early ({exc}); writing partial results", level="warning"
            )
        self._finish(ctx, profile, state, stopped=str(stop) if stop else "")
        if stop is not None:
            raise stop
        return RunResult()

    # ------------------------------------------------------------------ stages

    def _services(
        self, ctx: JobContext, profile: WebScanProfile, state: _RunState
    ) -> tuple[HttpService, HttpService]:
        crawl_cfg = HttpClientConfig.from_policy(ctx.policy, verify_tls=profile.tls_verify)
        verified_cfg = HttpClientConfig.from_policy(ctx.policy, verify_tls=True)
        # The configured session credential (if any) is applied to every crawl request via
        # `default_headers`; the certificate-only `verified` service deliberately does not
        # receive it -- transport checks don't need an authenticated session.
        auth_headers = _auth_headers(dict(ctx.scan.parameters))
        login = _form_login(dict(ctx.scan.parameters), list(ctx.scan.authorized_targets))
        jar = CookieJar() if login is not None else None
        if login is not None and jar is not None:
            state.session = FormSession(login, jar, lambda _kind, msg: ctx.emit("auth", msg))
        crawl = HttpService(
            ctx,
            self.transport_factory(crawl_cfg),
            max_redirects=profile.budgets.max_redirects,
            default_headers=auth_headers,
            jar=jar,
            session=state.session,
        )
        verified = HttpService(ctx, self.transport_factory(verified_cfg), max_redirects=0)
        return crawl, verified

    def _scan(self, ctx: JobContext, profile: WebScanProfile, state: _RunState) -> None:
        crawl_service, verified_service = self._services(ctx, profile, state)
        targets = list(ctx.scan.authorized_targets)
        origins = list(dict.fromkeys(origin_of(t) for t in targets))
        hosts = list(dict.fromkeys(urlsplit(t).netloc for t in targets))

        ctx.stage("transport security", 3)
        for target in targets:
            netloc = urlsplit(target).netloc
            if netloc not in hosts:
                continue
            hosts.remove(netloc)
            state.results += transport_checks(target, verified_service, ctx.guard.policy)

        if state.session is not None:
            ctx.stage("authentication", 8)
            try:
                state.session.login(crawl_service)
            except LoginFailed as exc:
                raise RuntimeError(f"form login failed: {exc}") from exc

        ctx.stage("crawl", 10)
        passive = PassiveChecks()
        state.passive = passive

        def on_page(page: PageRecord, exchange: HttpExchange, info: HtmlInfo | None) -> None:
            passive.observe(page, exchange, info)
            if profile.checklist:
                state.observations.observe(page, exchange, info)
            if exchange.response is not None:
                state.components.observe_headers(exchange.final_url, exchange.response.headers)
            if info is not None:
                state.components.observe_generator(exchange.final_url, info.generator)
            ctx.incr("pages_fetched")

        def progress(done: int, total: int) -> None:
            ctx.set_percent(
                10 + 60 * min(1.0, done / max(1, min(total, profile.budgets.max_pages)))
            )

        crawler = Crawler(
            crawl_service,
            lambda: ctx.guard.policy,
            max_pages=profile.budgets.max_pages,
            max_depth=profile.budgets.max_depth,
            respect_robots=profile.respect_robots,
            checkpoint=ctx.checkpoint,
            progress=progress,
            on_page=on_page,
            avoid_logout=state.session is not None,
        )
        starts = [(t, "target") for t in targets]
        for origin in origins:
            starts += [(origin + p, "seed") for p in profile.seed_paths]
        state.crawl = crawler.result  # partial pages are kept if the crawl is stopped
        crawler.crawl(starts)
        for resource in sorted(state.crawl.resources)[:MAX_RESOURCES_LISTED]:
            state.components.observe_resource(resource)
        if state.crawl.limit_reached:
            ctx.warn(f"Crawl incomplete: {state.crawl.limit_reached}")

        ctx.stage("active checks", 70)
        sqli_on = profile.enabled("active_sqli")
        xss_on = profile.enabled("active_xss")
        boolean_on = profile.enabled("active_sqli_boolean")
        redirect_on = profile.enabled("active_redirect")
        if sqli_on or xss_on or boolean_on or redirect_on:
            active = ActiveChecks(
                crawl_service,
                lambda: ctx.guard.policy,
                sqli_enabled=sqli_on,
                xss_enabled=xss_on,
                max_requests=ctx.policy.max_active_probe_requests_per_target,
                boolean_enabled=boolean_on,
                redirect_enabled=redirect_on,
                post_forms=ctx.policy.active_probes.form_post_probes,
                avoid_logout=state.session is not None,
            )
            active.run(state.crawl.pages, state.crawl.forms)
            state.results += active.results

        ctx.stage("cors", 72)
        if profile.enabled("cors"):
            for origin in origins:
                html_pages = [
                    p.url
                    for p in state.crawl.pages
                    if origin_of(p.url) == origin and p.status and p.status < 300
                ]
                state.results.append(
                    cors_check(html_pages[0] if html_pages else origin + "/", crawl_service)
                )

        if profile.enabled("http_methods"):
            for origin in origins:
                html_pages = [
                    p.url
                    for p in state.crawl.pages
                    if origin_of(p.url) == origin and p.status and p.status < 300
                ]
                state.results.append(
                    http_methods_check(html_pages[0] if html_pages else origin + "/", crawl_service)
                )

        if profile.checklist:
            ctx.stage("checklist probes", 75)
            self._checklist_probes(ctx, profile, origins, state, crawl_service)

        ctx.stage("tls tool", 80)
        if profile.enabled("tls_tool"):
            self._tls_tool(ctx, origins, state)

        ctx.stage("components", 88)
        state.results += state.components.results()
        state.results += cve_results(state.components.components(), self.cve_catalog)

    def _checklist_probes(
        self,
        ctx: JobContext,
        profile: WebScanProfile,
        origins: list[str],
        state: _RunState,
        crawl_service: HttpService,
    ) -> None:
        # No session credential or cookie jar: exposure is judged as an anonymous visitor,
        # and a TRACE response would echo any credential back.
        config = HttpClientConfig.from_policy(ctx.policy, verify_tls=profile.tls_verify)
        service = HttpService(ctx, self.transport_factory(config), max_redirects=0)
        trace_service = HttpService(
            ctx, self.transport_factory(replace(config, allow_trace=True)), max_redirects=0
        )
        for origin in origins:
            results, facts = sensitive_file_probes(origin, service, ctx.checkpoint)
            state.results += results
            state.facts += facts
            for probe, via in ((trace_probe, trace_service), (preflight_probe, service)):
                ctx.checkpoint()
                results, fact = probe(origin, via)
                state.results += results
                state.facts.append(fact)
            ctx.checkpoint()
            self._add(state, urlchecks.read_methods(origin, service))
            if profile.enabled("write_methods"):
                writer = HttpService(
                    ctx,
                    self.transport_factory(replace(config, allow_write_probe=True)),
                    max_redirects=0,
                )
                self._add(state, urlchecks.write_methods(origin, writer))
            else:
                off = "Not tested. Turn on 'Also test POST, PUT and DELETE' (best against UAT)."
                state.facts += [ProbeFact(row, "pending", off) for row in (37, 38, 39)]
            ctx.checkpoint()
            self._add(
                state,
                urlchecks.waf(
                    origin, service, send_test_request=ctx.policy.active_probes.xss_reflection
                ),
            )
        self._unknown_hosts(ctx, config, origins, service, state)
        self._weak_ciphers(ctx, origins, state)

        ctx.stage("checklist: scripts", 77)
        policy = ctx.guard.policy
        big = replace(config, max_response_bytes=5 * 1024 * 1024, max_decoded_bytes=8 * 1024 * 1024)
        assets_service = HttpService(ctx, self.transport_factory(big), cache=True)
        script_urls = set(state.observations.script_urls)
        if state.crawl is not None:
            script_urls |= {
                r
                for r in state.crawl.resources
                if urlsplit(r).path.lower().endswith((".js", ".mjs"))
            }
        scripts, gaps = urlchecks.fetch_scripts(
            script_urls, assets_service, policy, ctx.checkpoint
        )
        assets = [*scripts, *state.observations.html_assets]
        self._add(state, urlchecks.javascript_secrets(assets, gaps, ctx.checkpoint))
        self._add(
            state, urlchecks.source_maps(assets, gaps, assets_service, policy, ctx.checkpoint)
        )
        self._add(state, urlchecks.api_endpoints(assets))

        ctx.stage("checklist: browser", 78)
        ctx.checkpoint()
        authenticated = profile.auth_scheme != "none"
        browser_service = crawl_service if authenticated else assets_service
        url = ctx.scan.authorized_targets[0]
        report = self.browser(url, urlchecks.browser_fetch(browser_service))
        self._add(state, urlchecks.browser_checks(url, report, authenticated=authenticated))

        ctx.stage("checklist: api and access", 79)

        def as_user(headers: apichecks.Headers) -> HttpService:
            # One client per caller: no shared cookies, no cache, no redirects to carry a login.
            return HttpService(
                ctx, self.transport_factory(config), max_redirects=0, default_headers=headers
            )

        self._add(
            state, apichecks.run(ctx.scan.parameters, os.environ, as_user, ctx.checkpoint)
        )
        burst_service = HttpService(
            ctx.unthrottled(),
            self.transport_factory(config),
            max_redirects=0,
            max_retries=0,
            backoff_base=0.0,
            max_retry_after=0.0,
        )
        self._add(
            state,
            activechecks.run(
                ctx.scan.parameters,
                os.environ,
                origins[0] + "/",
                as_user,
                burst_service,
                ctx.checkpoint,
                ctx.sleep,
            ),
        )

    @staticmethod
    def _add(state: _RunState, outcome: tuple[list[CheckResult], list[ProbeFact]]) -> None:
        state.results += outcome[0]
        state.facts += outcome[1]

    def _unknown_hosts(
        self,
        ctx: JobContext,
        config: HttpClientConfig,
        origins: list[str],
        service: HttpService,
        state: _RunState,
    ) -> None:
        candidates = list(origins)
        for origin in origins:  # plain HTTP is worth asking too when it is in scope
            host = urlsplit(origin).hostname or ""
            plain = f"http://{host}"
            in_scope = ctx.guard.policy.is_target_in_scope(plain + "/").allowed
            if origin.startswith("https://") and in_scope:
                candidates.append(plain)
        for origin in dict.fromkeys(candidates):
            ctx.checkpoint()
            name = f"kavach-{secrets.token_hex(6)}.invalid"
            wrong = HttpService(
                ctx,
                self.transport_factory(replace(config, verify_tls=False, host_override=name)),
                max_redirects=0,
                max_retries=0,
            )
            self._add(state, urlchecks.unknown_host(origin, service, wrong, name))
        for row, scheme in ((66, "http://"), (67, "https://")):
            if not any(o.startswith(scheme) for o in candidates):
                why = f"No {scheme[:-3].upper()} origin of this site is in scope."
                state.facts.append(ProbeFact(row, "pending", why))

    def _weak_ciphers(self, ctx: JobContext, origins: list[str], state: _RunState) -> None:
        for origin in origins:
            if not origin.startswith("https://"):
                continue
            ctx.checkpoint()
            parts = urlsplit(origin)
            host, port = parts.hostname or "", parts.port or 443
            try:
                authorized = ctx.guard.authorize_connect(host, port)
            except ScopeBlocked as blocked:
                why = f"blocked by scope: {blocked.decision.message}"
                state.results.append(CheckResult("WEB-TLS-007", Outcome.SKIPPED, origin, why))
                continue
            report = self.cipher_probe(authorized.pinned_ips[0], port, host)
            outcome = {"accepted": Outcome.FINDING, "refused": Outcome.PASS}.get(
                report.status, Outcome.ERROR
            )
            evidence = (
                EvidenceDraft(evidence_type="tool_output", response_excerpt=report.detail)
                if outcome == Outcome.FINDING
                else None
            )
            state.results.append(
                CheckResult("WEB-TLS-007", outcome, origin, report.detail, evidence=evidence)
            )

    def _port_snapshot(self, ctx: JobContext) -> dict[str, Any] | None:
        """The newest completed attack-surface inventory covering a scanned host, if any."""
        hosts = {urlsplit(t).hostname for t in ctx.scan.authorized_targets}
        scans = ctx.repo.list_scans(ctx.project_id, sort="created_at", descending=True, limit=200)
        for scan in scans.items:
            if scan.module != ScanModule.ATTACK_SURFACE or scan.state not in (
                ScanState.COMPLETED,
                ScanState.COMPLETED_WITH_WARNINGS,
            ):
                continue
            try:
                data = json.loads(
                    ctx.repo.read_scan_output(ctx.project_id, scan.scan_id, "inventory.json")
                )
            except Exception:  # noqa: BLE001, S112 - an unreadable snapshot leaves the row pending
                continue
            if isinstance(data, dict) and hosts & set(data.get("hosts") or {}):
                return data
        return None

    def _tls_tool(self, ctx: JobContext, origins: list[str], state: _RunState) -> None:
        https = [o for o in origins if o.startswith("https://")]
        if not https:
            for rule in ("WEB-TLS-005", "WEB-TLS-006"):
                state.results.append(
                    CheckResult(rule, Outcome.SKIPPED, "-", "no HTTPS origin in this scan")
                )
            return
        label = PROBE_LABEL
        for origin in https:
            parts = urlsplit(origin)
            host, port = parts.hostname or "", parts.port or 443
            try:
                authorized = ctx.guard.authorize_connect(host, port)
            except ScopeBlocked as blocked:
                for rule in ("WEB-TLS-005", "WEB-TLS-006"):
                    state.results.append(
                        CheckResult(
                            rule,
                            Outcome.SKIPPED,
                            origin,
                            f"blocked by scope: {blocked.decision.message}",
                        )
                    )
                continue
            ip = authorized.pinned_ips[0]
            report = self.tls_probe(ip, port, host)
            if not report.protocols:
                reason = "; ".join(report.notes) or "no protocol could be tested"
                for rule in ("WEB-TLS-005", "WEB-TLS-006"):
                    state.results.append(
                        CheckResult(rule, Outcome.ERROR, origin, f"{label}: {reason}")
                    )
                continue
            tested = ", ".join(
                f"{p}={'offered' if v else 'not offered'}" for p, v in report.protocols.items()
            )
            evidence = EvidenceDraft(
                evidence_type="tool_output",
                response_excerpt=f"{label}\n{tested}\n" + "\n".join(report.notes),
            )
            state.results.append(
                CheckResult(
                    "WEB-TLS-006",
                    Outcome.OBSERVATION,
                    origin,
                    f"{label}: {tested}",
                    evidence=evidence,
                    data={"tool": label, "protocols": dict(report.protocols)},
                )
            )
            legacy = report.legacy_offered
            if legacy:
                state.results.append(
                    CheckResult(
                        "WEB-TLS-005",
                        Outcome.FINDING,
                        origin,
                        f"{label} reports legacy protocol(s) accepted: {', '.join(legacy)}",
                        parameter=",".join(legacy),
                        evidence=evidence,
                    )
                )
            else:
                state.results.append(
                    CheckResult(
                        "WEB-TLS-005", Outcome.PASS, origin, f"{label}: no legacy protocol accepted"
                    )
                )

    # ------------------------------------------------------------------ finish

    def _finish(
        self, ctx: JobContext, profile: WebScanProfile, state: _RunState, *, stopped: str
    ) -> None:
        ctx.stage("findings", 92)
        results = list(state.results)
        if state.passive is not None:
            results += state.passive.results()
        for check in profile.checks:
            if not check.enabled:
                for rule_id in check.rule_ids:
                    results.append(
                        CheckResult(rule_id, Outcome.SKIPPED, "-", check.reason or "disabled")
                    )
        for rule_id in RULES:
            if not any(r.rule_id == rule_id for r in results):
                results.append(
                    CheckResult(
                        rule_id,
                        Outcome.SKIPPED,
                        "-",
                        "scan stopped before this check ran"
                        if stopped
                        else "no applicable response or subject was observed",
                    )
                )
        if profile.only_rule:
            # A retest answers one question; other checks' results must not touch findings.
            results = [r for r in results if r.rule_id == profile.only_rule]
        writer = FindingWriter(ctx.repo, ctx.project_id, ctx.scan_id)
        finding_ids: dict[int, str] = {}
        for index, result in enumerate(results):
            try:
                fid = writer.write(result)
            except Exception as exc:  # noqa: BLE001 - one bad record must not lose the rest
                ctx.error(f"could not store finding for {result.rule_id}: {type(exc).__name__}")
                continue
            if fid:
                finding_ids[index] = fid
        ctx.incr("findings_created", len(writer.created))
        ctx.incr("findings_reobserved", len(writer.reobserved))
        ctx.incr("checks_evaluated", len(results))
        if state.tool_versions:
            ctx.repo.update_scan(
                ctx.project_id, ctx.scan_id, {"tool_versions": dict(state.tool_versions)}
            )

        ctx.stage("summary", 98)
        crawl = state.crawl or CrawlResult()
        counters = ctx.snapshot()["progress"]["counters"]
        outcomes = summarize_outcomes(results)
        severities = Counter(
            (r.severity or r.rule.severity).value for r in results if r.outcome == Outcome.FINDING
        )
        endpoints = sorted({p.url for p in crawl.pages})
        parameters = sorted(
            {f"{urlsplit(p.url).path}?{n}" for p in crawl.pages for n in p.parameters}
        )
        summary = {
            "schema_version": 1,
            "module": "web_app",
            "catalog_version": CATALOG_VERSION,
            "safe_mode": profile.safe_mode,
            "stopped_early": stopped,
            "targets": list(ctx.scan.authorized_targets),
            "pages_fetched": len(crawl.pages),
            "endpoints_discovered": len(endpoints),
            "forms_discovered": len(crawl.forms),
            "parameters_discovered": len(parameters),
            "requests_sent": counters.get("requests_sent", 0),
            "request_errors": counters.get("request_errors", 0),
            "request_retries": counters.get("request_retries", 0),
            "rate_limited_responses": counters.get("rate_limited_responses", 0),
            "scope_blocked": counters.get("scope_blocked", 0),
            "redirects_blocked": counters.get("redirects_blocked", 0),
            "out_of_scope_links": sum(crawl.out_of_scope_links.values()),
            "out_of_scope_hosts": dict(crawl.out_of_scope_links.most_common(20)),
            "crawl_skipped": dict(crawl.skipped),
            "crawl_limit": crawl.limit_reached,
            "robots": crawl.robots,
            # A list, not a dict: a key named "pass" would be treated as secret by the redactor.
            "check_outcomes": [
                {"outcome": o.value, "count": outcomes["by_outcome"].get(o.value, 0)}
                for o in Outcome
            ],
            "findings_created": len(writer.created),
            "findings_reobserved": len(writer.reobserved),
            "findings_by_severity": dict(severities),
            "tool_versions": state.tool_versions,
            "components": [c.as_dict() for c in state.components.components()],
            "warnings": ctx.snapshot()["warnings"],
            "limitations": profile.limitations,
        }
        coverage = [
            {
                "rule_id": r.rule_id,
                "title": r.rule.title,
                "kind": r.rule.kind.value,
                "outcome": r.outcome.value,
                "subject": r.subject[:500],
                "rationale": r.rationale[:600],
                "parameter": r.parameter[:200],
                "severity": (r.severity or r.rule.severity).value
                if r.outcome == Outcome.FINDING
                else None,
                "finding_id": finding_ids.get(i),
            }
            for i, r in enumerate(results[:MAX_COVERAGE_ROWS])
        ]
        pages = {
            "pages": [p.as_dict() for p in crawl.pages],
            "forms": [f.__dict__ for f in crawl.forms[:2000]],
            "parameters": parameters[:5000],
            "resources": sorted(crawl.resources)[:MAX_RESOURCES_LISTED],
        }
        ctx.write_output("summary.json", _json(summary))
        ctx.write_output(
            "coverage.json", _json({"catalog_version": CATALOG_VERSION, "results": coverage})
        )
        ctx.write_output("pages.json", _json(pages))
        if profile.checklist:
            targets = list(ctx.scan.authorized_targets)
            checklist = build_checklist(
                results=results,
                observations=state.observations,
                facts=state.facts,
                hosts={urlsplit(t).hostname or "" for t in targets},
                targets=targets,
                port_snapshot=self._port_snapshot(ctx),
                stopped=stopped,
            )
            ctx.write_output("checklist.json", _json(checklist))
        ctx.emit(
            "summary",
            f"{len(crawl.pages)} pages, {len(writer.created)} new findings, "
            f"{len(writer.reobserved)} re-observed, checks {outcomes['by_outcome']}",
        )
        ctx.set_percent(100)


class _RunState:
    def __init__(self, profile: WebScanProfile) -> None:
        self.profile = profile
        self.results: list[CheckResult] = []
        self.passive: PassiveChecks | None = None
        self.session: FormSession | None = None
        self.crawl: CrawlResult | None = None
        self.components = ComponentDetector()
        self.observations = Observations()
        self.facts: list[ProbeFact] = []
        self.tool_versions: dict[str, str] = {}
