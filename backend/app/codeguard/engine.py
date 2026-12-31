"""CodeGuard orchestrator: runs the selected engines independently over one shared inventory.

Each engine is isolated: an exception marks *that* engine failed (with the reason) and the others
continue, so a scan can never look fully successful when a required engine did not run.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.codeguard import (
    ENGINE_VERSION,
    api_security,
    container,
    contract,
    correlate,
    drf,
    gitlog,
    hardkey,
    iac,
    jwtcheck,
    logic,
    massmodel,
    memsafety,
    nestdto,
    secrets,
    suppressions,
    taint_lexical,
    taint_python,
)
from app.codeguard import triage as triage_mod
from app.codeguard.intel import build as intel_build
from app.codeguard.intel import dataflow
from app.codeguard.intel import sbom as sbom_mod
from app.codeguard.intel.policy import Policy, build_policy
from app.codeguard.intel.symbols import clear_shared_symbols
from app.codeguard.inventory import Inventory, build_inventory
from app.codeguard.model import Endpoint, EngineFinding, EngineStatus, SourceFile
from app.codeguard.rules import CATALOG_VERSION, RULES, Rule, run_rules
from app.ruleengine import engine as ruleengine
from app.secretscan.ignore import IgnoreSet
from app.secretscan.mask import mask_secrets

log = logging.getLogger("app.codeguard")

ALL_ENGINES = ("injection", "sast", "authentication", "authorization", "api_security", "secrets",
               "configuration", "dependencies", "git_history", "sensitive_data", "iac", "container", "contract", "business_logic",
               "rules")
DEFAULT_ENGINES = ALL_ENGINES

ENGINE_DESCRIPTIONS = {
    "injection": "Source-to-sink taint analysis (Python AST + interprocedural summaries; lexical for JS/TS, Java, C#, PHP)",
    "sast": "Dangerous-API, cryptography, deserialization, file-handling and disclosure rules",
    "authentication": "JWT/session/cookie/password rules plus missing-authentication analysis on resolved routes",
    "authorization": "BOLA/IDOR, BFLA/admin-route, mass-assignment analysis with inherited-control resolution",
    "api_security": "API inventory (routes, auth, authz, uploads, outbound calls) and CORS/serializer rules",
    "secrets": "Provider patterns + entropy + context secret detection (values never stored)",
    "configuration": "Docker, compose, Kubernetes, nginx, CI, framework and environment misconfiguration rules",
    "dependencies": "Manifest/lockfile parsing matched against the locally imported advisory catalog",
    "git_history": "Credentials and removed access controls in past commits",
    "iac": "Infrastructure-as-code: Kubernetes manifests, Terraform and CloudFormation read structurally (absent settings, wildcards in policies, missing companion resources, literal credentials)",
    "container": "Dockerfile and Compose definitions read structurally: final-stage user, secrets in ENV/ARG/RUN, credential files copied, build context, end-of-life bases, host namespaces, capabilities, sensitive mounts (no image is built or scanned)",
    "contract": "OpenAPI/Swagger documents read on their own (unauthenticated operations, weak schemes, cleartext servers, privileged or sensitive properties) and compared with the routes found in code (undocumented routes, stale operations, authentication mismatches)",
    "business_logic": "Business-logic leads per function: prices and totals taken from the request, quantities and amounts with no minimum check, balance/stock checked then updated without a lock, workflow status set from the request, payments marked paid without provider verification, coupons without single-use tracking, abuse-prone flows without rate limiting, money in floating point",
    "rules": "Pattern rules written as code (metavariables, ellipsis, inside/not, taint sources and sinks) matched on tree-sitter syntax trees for Python, JavaScript and TypeScript; rule packs are data with their own fixtures",
    "sensitive_data": "Sensitive-data flow analysis: passwords, tokens, card/identity/financial/personal data and keys traced to logs, responses, storage and outbound calls (configurable classification policy)",
}
RULE_ENGINE = {"cryptography": "sast", "injection": "sast", "deserialization": "sast", "xss": "sast",
               "file_security": "sast", "information_disclosure": "sast", "authentication": "authentication",
               "authorization": "authorization", "api_security": "api_security", "configuration": "configuration"}

LIMITATIONS = [
    "Static analysis only: nothing is executed, so findings are leads with evidence, never proof of exploitability; confidence is never reported as 'confirmed'.",
    "Full interprocedural taint tracking is Python-only and resolves calls by name (unique definitions, self.method, imported names); ambiguous names are left unresolved rather than guessed.",
    "JavaScript/TypeScript, Java, Kotlin, C#, PHP, Go, Ruby, Rust, Swift, Scala, Objective-C and C/C++ use lexical analysis (no AST or call graph): within one function, plus up to four call levels into functions whose names are defined exactly once and are in the same directory or imported by the caller; findings there are capped at 'potential' confidence.",
    "Authentication/authorization verdicts only see controls expressed in the repository; gateways, proxies, ORM row-level security and runtime policy are invisible and are reported as 'none-detected', never as 'absent'.",
    "Unsupported source languages (Dart, Lua, Perl, Groovy, Elixir, Haskell, Clojure, ...) are listed in coverage and are not analysed.",
    "Dependency results depend entirely on the advisory catalog the operator imported; there is no bundled or auto-downloaded database.",
    "Dynamic features (reflection, metaprogramming, eval'd route registration, DI containers) are not modelled.",
    "Tenant isolation, session fixation and one-time-code handling are covered only by heuristic rules that point at code to review (tenant ids read from the request, unscoped object lookups, a login that does not rotate the session, a code check with no visible expiry or attempt limit); they cannot prove a flaw.",
    "Business-logic analysis reports leads, not verdicts: it recognises a fixed set of flaw shapes (client-supplied prices, missing minimum checks, check-then-act races, client-set workflow states, unverified payments, reusable coupons, unthrottled business flows, float money) one function at a time, and cannot know the application's intended rules.",
]


@dataclass
class ScanResult:
    inventory: Inventory
    findings: list[EngineFinding] = field(default_factory=list)
    suppressed: list[correlate.Suppressed] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    statuses: list[EngineStatus] = field(default_factory=list)
    secret_fingerprints: dict[str, list[str]] = field(default_factory=dict)
    versions: dict[str, Any] = field(default_factory=dict)
    duplicates_merged: int = 0
    limitations: list[str] = field(default_factory=lambda: list(LIMITATIONS))
    intel: intel_build.Intel | None = None
    intel_error: str = ""
    flows: list[dataflow.Flow] = field(default_factory=list)
    data_policy: Policy | None = None
    sbom: sbom_mod.Sbom | None = None
    sbom_error: str = ""
    iac_result: iac.IacResult | None = None
    container_result: container.ContainerResult | None = None
    contract_result: contract.ContractResult | None = None
    logic_result: logic.LogicResult | None = None
    triage_counts: dict[str, Any] = field(default_factory=dict)

    @property
    def failed_engines(self) -> list[str]:
        return [s.name for s in self.statuses if s.status == "failed"]


class _Ctx:
    def __init__(self, inv: Inventory, checkpoint: Callable[[], None], rules: tuple[Rule, ...],
                 catalog: Any, git_log: Callable[[], str | None] | None,
                 git_history_max_commits: int = gitlog.MAX_COMMITS, advisories: Any = None) -> None:
        self.inv = inv
        self.advisories = advisories
        self.git_history_max_commits = git_history_max_commits
        self.checkpoint = checkpoint
        self.rules = rules
        self.catalog = catalog
        self.git_log = git_log
        self.api: tuple[list[Endpoint], list[EngineFinding]] | None = None
        self.secret_fps: dict[str, list[str]] = {}
        self.secret_findings: list[EngineFinding] | None = None
        self.secret_notes: list[str] = []
        self.ignore: IgnoreSet | None = None
        self.policy: Policy = build_policy()
        self.data_result: dataflow.DataResult | None = None
        self.iac_result: iac.IacResult | None = None
        self.container_result: container.ContainerResult | None = None
        self.contract_result: contract.ContractResult | None = None
        self.logic_result: logic.LogicResult | None = None

    def all_files(self) -> list[SourceFile]:
        seen = {f.path for f in self.inv.files}
        return [*self.inv.files, *[c for c in self.inv.config_files if c.path not in seen]]

    def api_result(self) -> tuple[list[Endpoint], list[EngineFinding]]:
        if self.api is None:
            self.api = api_security.analyze(self.inv.files, self.checkpoint)
        return self.api

    def secrets_result(self) -> list[EngineFinding]:
        if self.secret_findings is None:
            self.ignore = IgnoreSet.load(Path(self.inv.root))
            stats: dict[str, int] = {}
            self.secret_findings, self.secret_fps = secrets.analyze(
                self.all_files(), self.checkpoint, self.ignore, stats)
            self.secret_notes = _secret_notes(self.ignore, stats)
        return self.secret_findings


def _rules_for(ctx: _Ctx, engine: str) -> list[EngineFinding]:
    chosen = tuple(r for r in ctx.rules if RULE_ENGINE.get(r.category) == engine)
    return run_rules(ctx.all_files(), chosen)[0]


def _run_injection(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    py = [f for f in ctx.inv.files if f.language == "python"]
    findings, warns, n = taint_python.analyze(py, ctx.checkpoint)
    st.warnings.extend(warns)
    st.files_analyzed = n
    lex = taint_lexical.analyze([f for f in ctx.inv.files if f.language != "python"], ctx.checkpoint)
    st.files_analyzed += sum(1 for f in ctx.inv.files if f.language in taint_lexical.SPECS)
    return massmodel.refine([*findings, *lex], [f for f in ctx.inv.files if f.language != "template"])


def _run_authentication(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    _, fs = ctx.api_result()
    st.files_analyzed = len(ctx.inv.files)
    return [f for f in fs if f.engine == "authentication"] + _rules_for(ctx, "authentication") + jwtcheck.analyze(ctx.inv.files)


def _run_authorization(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    _, fs = ctx.api_result()
    st.files_analyzed = len(ctx.inv.files)
    return [f for f in fs if f.engine == "authorization"] + _rules_for(ctx, "authorization")


def _run_api(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    endpoints, _ = ctx.api_result()
    st.files_analyzed = len(ctx.inv.files)
    return [*_rules_for(ctx, "api_security"), *drf.analyze(ctx.inv.files, endpoints),
            *nestdto.analyze(ctx.inv.files, endpoints),
            *massmodel.analyze(ctx.inv.files)]


def _run_simple(engine: str) -> Callable[[_Ctx, EngineStatus], list[EngineFinding]]:
    def run(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
        st.files_analyzed = len(ctx.all_files())
        return _rules_for(ctx, engine)
    return run


def _run_sast(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    st.files_analyzed = len(ctx.all_files())
    return [*_rules_for(ctx, "sast"), *hardkey.analyze(ctx.inv.files), *memsafety.analyze(ctx.inv.files)]


def _secret_notes(ignore: IgnoreSet, stats: dict[str, int]) -> list[str]:
    notes = [f"ignore file: {p}" for p in ignore.problems]
    if stats.get("ignored"):
        notes.append(f"{stats['ignored']} secret finding(s) were suppressed by an ignore file or an allow marker")
    if stats.get("long_lines"):
        notes.append(f"{stats['long_lines']} line(s) longer than 4000 characters were not scanned for secrets")
    if stats.get("decode_skipped"):
        notes.append(f"{stats['decode_skipped']} encoded run(s) or decoded line(s) were not examined for secrets")
    if stats.get("decode_budget"):
        notes.append(f"{stats['decode_budget']} file(s) had more encoded text than the decoding budget; the rest was not decoded")
    return notes


def _run_secrets(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    st.files_analyzed = len(ctx.all_files())
    found = ctx.secrets_result()
    st.warnings.extend(ctx.secret_notes)
    return found


def _run_rules(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    res = ruleengine.analyze(ctx.all_files(), None, ctx.checkpoint)
    st.files_analyzed = res.files_analyzed
    st.warnings.extend(res.warnings[:10])
    return res.findings


def _run_sensitive(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    endpoints, _ = ctx.api_result()
    res = dataflow.analyze(ctx.inv.files, endpoints, ctx.policy, ctx.checkpoint)
    ctx.data_result = res
    st.files_analyzed = res.files_analyzed
    st.warnings.extend(res.warnings[:10])
    st.warnings.extend(f"data policy: {e}" for e in ctx.policy.errors[:10])
    return res.findings


def _run_iac(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    res = iac.analyze(ctx.all_files(), ctx.checkpoint)
    ctx.iac_result = res
    st.files_analyzed = res.summary()["files_parsed"]
    st.warnings.extend(res.warnings[:5])
    return res.findings


def _run_container(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    res = container.analyze(ctx.all_files(), Path(ctx.inv.root), ctx.checkpoint)
    ctx.container_result = res
    st.files_analyzed = res.summary()["files_parsed"]
    st.warnings.extend(res.warnings[:5])
    return res.findings


def _run_contract(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    res = contract.analyze(ctx.all_files(), ctx.api_result()[0], ctx.checkpoint)
    ctx.contract_result = res
    st.files_analyzed = len(res.specs)
    st.warnings.extend(res.warnings[:5])
    return res.findings


def _run_logic(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    res = logic.analyze(ctx.inv.files, ctx.api_result()[0], ctx.checkpoint)
    ctx.logic_result = res
    st.files_analyzed = res.files_analysed
    st.warnings.extend(res.warnings[:5])
    return res.findings


def _vendored_packages(inv: Inventory) -> list[Any]:
    """Libraries copied into the repository (`static/js/jquery-1.12.4.min.js`), as npm packages for the advisory match."""
    from app.scanners.repo_scan.manifest_parsers import ManifestPackage

    return [ManifestPackage("npm", v.name, v.version, v.path) for v in inv.vendored]


def _run_dependencies(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    from app.scanners.repo_scan.dependency_scanner import scan as scan_deps

    cat = ctx.catalog
    snapshot = ctx.advisories is not None and ctx.advisories.status().installed
    if snapshot:
        if cat is None:
            from app.scanners.webapp.components import NoCveCatalog

            cat = NoCveCatalog()
    elif cat is None or not getattr(cat, "available", False):
        st.status = "skipped"
        st.warnings.append("No advisory catalog is imported (Settings -> CVE catalog); dependency results would be meaningless, so the engine did not run.")
        return []
    if getattr(cat, "stale", False) and not snapshot:
        st.warnings.append(f"Advisory catalog is stale (last updated {getattr(cat, 'updated_at', 'unknown')}); results may miss recent advisories.")
    fs, pkgs, warns = scan_deps(Path(ctx.inv.root), cat, checkpoint=ctx.checkpoint, extra_packages=_vendored_packages(ctx.inv),
                        advisories=ctx.advisories)
    st.warnings.extend(warns[:20])
    st.files_analyzed = len({p.source_file for p in pkgs})
    out = []
    for d in fs:
        if d.from_snapshot:
            out.append(_snapshot_engine_finding(d))
            continue
        out.append(EngineFinding(
            rule_id=d.cve_id, engine="dependencies", title=f"{d.cve_id}: {d.pkg_name} {d.pkg_version}",
            message=f"{d.cve_id} affects {d.pkg_name} {d.affected_range} ({d.match_kind} match); catalog {d.catalog_id} {d.catalog_version}, imported {d.catalog_date}.",
            severity=d.severity.value, confidence=d.confidence.value, path=d.source_file, line=0, cwe=[1395],
            owasp=["A06:2021-Vulnerable and Outdated Components"], category="dependencies",
            code=f"{d.pkg_name}=={d.pkg_version}" + (" (bundled copy)" if d.source_file.endswith((".js", ".ts")) else ""),
            remediation=f"Upgrade {d.pkg_name} beyond the affected range ({d.affected_range}).",
            impact="A known vulnerable version is declared; reachability of the vulnerable code is not assessed.",
            explanation="Exact name/version match against the imported advisory catalog. Presence of a vulnerable version, not exploitation.",
            extra={"package": d.pkg_name, "version": d.pkg_version, "ecosystem": d.ecosystem, "catalog": f"{d.catalog_id} {d.catalog_version}",
                   "catalog_date": d.catalog_date}, anchor=f"{d.cve_id}|{d.pkg_name}|{d.pkg_version}|{d.source_file}"))
    _annotate_dependency_use(ctx, st, out)
    return out


def _annotate_dependency_use(ctx: _Ctx, st: EngineStatus, findings: list[EngineFinding]) -> None:
    """Say how the scanned code uses each vulnerable dependency (annotation only; severity is untouched)."""
    from app.codeguard.intel import depuse

    if not findings:
        return
    root = Path(ctx.inv.root)
    texts: dict[str, str] = {}
    for rel in {*ctx.inv.manifests, *(f.path for f in findings)}:
        try:
            p = root / rel
            if p.is_file() and p.stat().st_size <= 2 * 1024 * 1024:
                texts[rel] = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    blind = {"vue", "svelte", "typescript-module", "astro", "jupyter"} & set(ctx.inv.unsupported)
    unread = [s for s in ctx.inv.skipped if "exceeds" in s or "unreadable" in s]
    incomplete = (
        "some source files were not indexed (" + ", ".join(sorted(blind)) + ")" if blind
        else "some source files were too large or unreadable and were not indexed" if unread
        else ""
    )  # fmt: skip
    try:
        n = depuse.annotate(findings, ctx.inv.files, texts, incomplete=incomplete)
    except Exception as exc:  # noqa: BLE001 - annotation must never cost the scan its findings
        st.warnings.append(f"dependency use was not assessed ({exc.__class__.__name__})")
        return
    st.warnings.append(
        f"dependency use: {n['imported']} imported, {n['not_imported_in_scope']} not imported, "
        f"{n['transitive']} transitive, {n['dev_only']} dev only, {n['unknown']} unknown")


def _snapshot_engine_finding(d: Any) -> EngineFinding:
    ids = ", ".join([d.advisory_id, *d.aliases])
    fixed = ", ".join(d.fixed_versions)
    notes = (" " + d.exploit_notes) if d.exploit_notes else ""
    return EngineFinding(
        rule_id=d.cve_id, engine="dependencies", title=f"{d.cve_id}: {d.pkg_name} {d.pkg_version}",
        message=f"{ids} affects {d.pkg_name} {d.pkg_version} ({d.fix_text}); advisory snapshot {d.catalog_version}.{notes}",
        severity=d.severity.value, confidence=d.confidence.value, path=d.source_file, line=0,
        cwe=d.cwe_numbers or [1395], owasp=["A06:2021-Vulnerable and Outdated Components"], category="dependencies",
        code=f"{d.pkg_name}=={d.pkg_version}" + (" (bundled copy)" if d.source_file.endswith((".js", ".ts")) else ""),
        remediation=(f"Upgrade {d.pkg_name} to a fixed version ({fixed}) or later in its release line." if fixed
                     else f"No fixed version is published for {d.pkg_name}; replace it or apply the advisory's mitigation."),
        impact="A known vulnerable version is declared; reachability of the vulnerable code is not assessed.",
        explanation="Exact version compared with the advisory's ranges using the ecosystem's own ordering. Presence of a vulnerable version, not exploitation.",
        extra={"package": d.pkg_name, "version": d.pkg_version, "ecosystem": d.ecosystem, "advisory": d.advisory_id,
               "aliases": ", ".join(d.aliases), "fixed_versions": fixed, "cvss": d.cvss, "kev": "true" if d.kev else "false",
               "epss": "" if d.epss is None else f"{d.epss:.4f}", "snapshot": d.catalog_version, "snapshot_built": d.catalog_date},
        anchor=f"{d.advisory_id}|{d.pkg_name}|{d.pkg_version}|{d.source_file}")


def _run_git(ctx: _Ctx, st: EngineStatus) -> list[EngineFinding]:
    if ctx.git_log is None:
        st.status = "skipped"
        st.warnings.append("Git history is unavailable (no .git directory in the scan root or git not usable).")
        return []
    text = ctx.git_log()
    if text is None:
        st.status = "skipped"
        st.warnings.append("git log could not be read; history analysis skipped.")
        return []
    ctx.secrets_result()
    res = gitlog.analyze(text, set(ctx.secret_fps), max_commits=ctx.git_history_max_commits, ignore=ctx.ignore)
    st.warnings.extend(res.warnings)
    if res.ignored:
        st.warnings.append(f"{res.ignored} credential(s) in history were suppressed by an ignore file or an allow marker")
    st.files_analyzed = res.commits_scanned
    return res.findings


RUNNERS: dict[str, Callable[[_Ctx, EngineStatus], list[EngineFinding]]] = {
    "injection": _run_injection, "sast": _run_sast, "authentication": _run_authentication,
    "authorization": _run_authorization, "api_security": _run_api, "secrets": _run_secrets,
    "configuration": _run_simple("configuration"), "dependencies": _run_dependencies, "git_history": _run_git,
    "sensitive_data": _run_sensitive,
    "iac": _run_iac,
    "container": _run_container,
    "contract": _run_contract,
    "business_logic": _run_logic,
    "rules": _run_rules,
}


def run_scan(root: Path, engines: tuple[str, ...] | list[str] = DEFAULT_ENGINES, *,
             checkpoint: Callable[[], None] = lambda: None, catalog: Any = None,
             git_log: Callable[[], str | None] | None = None, rules: tuple[Rule, ...] = RULES,
             on_stage: Callable[[str], None] = lambda _s: None, exclude: tuple[str, ...] = (),
             git_history_max_commits: int = gitlog.MAX_COMMITS, data_policy: Any = None,
             intelligence: bool = True, sbom: bool = True, advisories: Any = None,
             triage: bool = True) -> ScanResult:
    clear_shared_symbols()
    on_stage("inventory")
    inv = build_inventory(root, checkpoint=checkpoint, exclude=exclude)
    res = ScanResult(inventory=inv)
    ctx = _Ctx(inv, checkpoint, tuple(r for r in rules if r.enabled), catalog, git_log, git_history_max_commits,
               advisories=advisories)
    ctx.policy = build_policy(data_policy)
    res.data_policy = ctx.policy
    raw: list[EngineFinding] = []
    for name in engines:
        if name not in RUNNERS:
            res.statuses.append(EngineStatus(name, "failed", error="unknown engine"))
            continue
        on_stage(name)
        st = EngineStatus(name)
        t0 = time.monotonic()
        try:
            out = RUNNERS[name](ctx, st)
            st.findings = len(out)
            raw.extend(out)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError, RecursionError, MemoryError, IndexError) as exc:
            # JobStop (cancel/budget) derives from BaseException-level control flow and is deliberately not caught here.
            st.status = "failed"
            st.error = f"{exc.__class__.__name__}: {str(exc)[:300]}"
            log.warning("codeguard engine %s failed: %s", name, st.error)
        st.duration_ms = int((time.monotonic() - t0) * 1000)
        res.statuses.append(st)
    for f in raw:  # no engine may show a credential it saw in a snippet, whatever file type it came from
        if f.engine != "secrets":
            f.code = mask_secrets(f.code)
            f.anchor = mask_secrets(f.anchor, None)
    on_stage("correlation")
    endpoints = ctx.api[0] if ctx.api else []
    cor = correlate.correlate(raw, endpoints, ctx.all_files())
    res.findings, res.suppressed, res.duplicates_merged = cor.findings, cor.suppressed, cor.duplicates_merged
    sup = suppressions.load(root)
    res.findings, file_supp, stale = suppressions.apply(res.findings, sup)
    res.suppressed = [*res.suppressed, *file_supp]
    sup_warnings = [*sup.warnings, *stale]
    res.endpoints = endpoints
    res.secret_fingerprints = ctx.secret_fps
    res.flows = ctx.data_result.flows if ctx.data_result else []
    res.iac_result = ctx.iac_result
    res.container_result = ctx.container_result
    res.contract_result = ctx.contract_result
    res.logic_result = ctx.logic_result
    if intelligence:
        on_stage("intelligence")
        try:
            endpoints = ctx.api_result()[0]
            res.intel = intel_build.build(root.name, ctx.all_files(), endpoints, res.findings, res.flows, checkpoint)
            by_fp = {r.fingerprint: r for r in res.intel.reach}
            for f in res.findings:
                r = by_fp.get(f.fingerprint)
                if r is not None:
                    f.extra["reachability"] = r.state
                    if r.entry:
                        f.extra["reached_from"] = f"{r.entry['method']} {r.entry['path']}"
                        f.extra["entry_exposure"] = r.exposure
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError, RecursionError, MemoryError, IndexError) as exc:
            res.intel_error = f"{exc.__class__.__name__}: {str(exc)[:300]}"
            log.warning("codeguard intelligence layer failed: %s", res.intel_error)
    clear_shared_symbols()  # the table is only shared between the logic engine and the intelligence pass
    triage_warnings: list[str] = []
    if triage:
        on_stage("triage")
        files = {sf.path: sf.text[:triage_mod.HEADER_CHARS] for sf in ctx.all_files()}
        tri = triage_mod.apply(res.findings, files=files, keep=suppressions.keeper(sup))
        res.findings, res.triage_counts = tri.findings, tri.counts
        res.suppressed = [*res.suppressed, *tri.suppressed]
        c = tri.counts
        by = ", ".join(f"{k}: {v}" for k, v in c["by_rule"].items())
        triage_warnings.append(f"triage: {c['suppressed']} hidden ({by or 'none'}), act_now {c['act_now']}, "
                               f"review {c['review']}, low_priority {c['low_priority']}")
        if not c["reachability_available"]:
            triage_warnings.append("triage ran without reachability: route-reach rules were not applied")
        triage_warnings.extend(suppressions.stale_keep(sup))
    if sbom:
        on_stage("sbom")
        try:
            res.sbom = sbom_mod.collect(root, checkpoint, extra=_vendored_packages(inv))
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError, RecursionError, MemoryError, IndexError) as exc:
            res.sbom_error = f"{exc.__class__.__name__}: {str(exc)[:300]}"
            log.warning("codeguard sbom failed: %s", res.sbom_error)
    res.versions = {"engine": ENGINE_VERSION, "rule_catalog": CATALOG_VERSION,
                    "rules": {r.id: r.version for r in ctx.rules}, "engines": list(engines)}
    if inv.warnings or sup_warnings or triage_warnings:
        for st in res.statuses[:1]:
            st.warnings.extend([*inv.warnings, *sup_warnings, *triage_warnings])
    return res
