# Limitations — VAPT Workbench

> This is not a claim of comprehensive vulnerability detection, and it is not production SaaS.
> It is a local-first, single-operator assessment tool that is honest about what it does and
> does not check. Read this before relying on a report it generates.

## 1. What this tool is not

- **Not a comprehensive vulnerability scanner.** It runs a bounded set of safe, passive-by-default checks (Modules 5–7 of `MASTER_SPEC.md`). A clean report — zero findings — means "the checks that ran found nothing," never "this system is secure." Every generated report states this explicitly (`docs/REPORTS.md`).
- **Not an exploitation framework.** No active injection payloads, no credential brute-forcing, no exploitation chains, no persistence, no evasion. See §2.
- **Not multi-user or remote-access software.** One operator, one data directory, localhost-only (`127.0.0.1`). Remote binding is refused at startup (TBD-003); there is no authentication, session, or secure-cookie system because none is needed for a loopback-only single-user tool.
- **Not backed by a database.** Filesystem-only persistence (JSON documents, atomic writes, file locks). This is a deliberate architecture decision, not a missing feature — see `docs/ARCHITECTURE.md` and `docs/STORAGE_FORMATS.md`.

## 2. Deliberately unimplemented checks (owner-decided, not oversights)

| Capability | Status | Why | Reference |
|---|---|---|---|
| Active SQL injection / error-differential probes | Opt-in, disabled by default | Sending test input to a target is an active action; it is now available but only as an explicit, per-project opt-in (`ScanPolicy.active_probes.sqli_error_differential`), never on by default. One bounded confirmation request per already-crawled parameter, never fuzzing or blind/time-based injection. | TBD-049, TBD-115 |
| Active XSS reflection probes | Opt-in, disabled by default | Same reasoning and bounds as above (`active_probes.xss_reflection`); the probe marker never executes script. | TBD-049, TBD-115 |
| Sensitive-file signature probing (backup files, `.git/`, etc.) | Checklist scans only, off by default | Requests paths not discovered by crawling, so it runs only when the operator turns on the security checklist, from a fixed list of paths. | TBD-050, TBD-118 |
| POST / PUT / DELETE against the web frontend | Checklist scans with a second opt-in, off by default | One request per method, empty body, to a random path that does not exist. A 404 is reported as Pending because it does not show the method is blocked. | TBD-119 |
| Browser-based checks (storage, console) | First target only, optional dependency | Needs Playwright (`--extras browser`) and an installed Edge or Chrome. One page load; nothing is clicked or typed. | TBD-119 |
| API, IDOR and role checks in the web checklist | Only against URLs the operator enters | No endpoint or record ID is guessed. Access control is judged by comparing what two test accounts receive, so a leak that returns a *different* body is reported as Pending for manual review. | TBD-120 |
| Rate-limit, login-lockout and upload tests | Checklist scans, each separately opt-in | They can affect the target. Bursts are capped, and the per-host rate limit is skipped only for these tests. The per-IP connection limit (point 49) is not tested from outside. | TBD-120 |
| Mutating / destructive API writes | Never performed, even when "enabled" | The mass-assignment and write-safety checks always inventory the request schema; they never send a live mutating request. | Module 7.5 |
| CVE data fetched automatically | Never | Only locally-imported data is used (the product-name CVE catalog, and the signed advisory snapshot that matches by ecosystem and package); nothing is fetched from the internet. The snapshot is used by the repository scanner and CodeGuard when installed. | TBD-028, TBD-121, `docs/CVE_CATALOG.md`, `docs/ADVISORY_SNAPSHOT.md` |
| An online CVE/threat-intel lookup service | Not implemented | A settings field (`online_lookup_credential_alias`) exists for a future opt-in source but is wired to no network call today. | TBD-068 |
| ZAP / Burp Suite import formats | Not implemented | Covered instead by the generic CSV/JSON import adapters with a documented column/field map. | TBD-023 |
| Active DAST (OWASP ZAP or equivalent) | Removed, not built in | No tool-driven or in-house active DAST engine exists; injection coverage is the passive indicators plus the bounded, opt-in active confirmation checks listed above. | — |
| Container-image vulnerability scanning | Removed, not built in | No container/image scanning capability exists in this build. | — |
| Remote/multi-user secure mode | Not implemented | No authentication, CSRF, or strict-CORS layer exists; the app refuses to bind anywhere but loopback instead. | TBD-003 |

## 3. Scope of each scanning module

- **Web application scanner (Option A):** a bounded, same-origin crawl (no JavaScript execution, no authenticated/logged-in crawling), passive header/cookie/TLS/version checks, and passive injection *indicators* only (never active probes). See `docs/WEB_RULES.md`.
- **Attack surface mapper (Option B):** discovery via manual input, imports, and optional passive sources (crt.sh, off by default) plus a bounded, fully built-in TCP-connect port check (pure Python, no external tool — never SYN/stealth scans). Discovering a host is never treated as permission to scan it. See `docs/SURFACE_MAPPER.md`.
- **API security scanner (Option C):** offline OpenAPI/Swagger inventory plus bounded, read-mostly baseline checks (IDOR/BOLA requires two real test identities and an explicit ownership map the operator provides; it is never run on a guess). See `docs/API_SCANNER.md`.
- **Repository scanner:** fully built-in secret pattern matching, static-analysis/infrastructure-as-code rules, and dependency-manifest CVE matching against the locally imported CVE catalog (no external tool, no bundled vulnerability database). There is no container-image scanner in this build. Secret detection (about 100 provider and context rules, decoding of base64, hex and percent-encoded values, offline checksum checks) never tests whether a credential is still live, does not look inside archives (zip, tar, jar) and does not scan binary files; the inventory walk that precedes a CodeGuard scan costs about 15 ms per file, so very large trees are limited by it, not by the secret rules.
- **Import/dedupe/report (Option D):** normalizes external scanner output (Nmap, Nessus, Nuclei, SARIF, generic CSV/JSON, best-effort PDF text) and never claims to have run a check it did not run itself.

## 4. External tool dependence

Port scanning, TLS protocol checks, and repository scanning (secrets/SAST/dependency CVEs) are fully built in (no external tool, never an optional dependency). Git remains the one **optional and never bundled** external tool, used only for the repository scanner's clone-from-URL feature. If it is not installed, that feature is rejected with the reason — never as a false pass. The Integrations page (`docs/INTEGRATIONS.md`) shows real detection/verification status; a tool merely found on PATH is shown "detected (unverified)," never the same green state as a tool a self-test actually ran successfully.

## 5. CVE matching is a catalog match, not a confirmed vulnerability

An imported CVE catalog entry matching a passively-detected component/version is shown with its match type (`exact` version pin vs. `range`), its catalog source/version/date, and a confidence that is **never** "confirmed" — passive version detection never verifies actual exploitability. See `docs/CVE_CATALOG.md`.

## 6. Performance characteristics at scale

The findings list (`GET /api/findings`) scales linearly with the number of findings in a project, since it reads every matching finding's full record to support cross-field filtering and risk scoring (TBD-074). This is comfortably fast at the scale of a typical assessment (dozens to a few hundred findings); a project with many thousands of findings will see proportionally longer list-page load times. This is a known, accepted tradeoff of the filesystem-only architecture, not a defect — see `docs/TESTING.md`'s Phase 12 entry.

## 7. Platform notes

- Developed and tested primarily on Windows 11 with Python 3.13 and Node 22. The backend targets Python 3.12+ and is written to be POSIX-portable (see `docs/DEVELOPMENT.md`), but Linux/macOS have not been run through the full documented procedure in this environment — see `docs/RELEASE_CHECKLIST.md` for what was and was not verified.
- Port scanning and TLS protocol checks are pure Python and work identically on all three platforms, with no external tool to install at all.
- POSIX file permission enforcement (owner-only 0600/0700 on stored files) is not meaningful on Windows and is skipped there (one test, `test_posix_permissions_are_owner_only`, is explicitly skipped — not silently ignored).

## 8. Where to find more detail

Every material "we chose X over Y, here's why" decision in this project — including everything in this document — is recorded with its rationale in `TBD_DECISIONS.md`. `docs/IMPLEMENTATION_STATUS.md` has the full module-by-module implemented/partial/not-started traceability against `MASTER_SPEC.md`.

## 6. Dependency advisories: two sources, the snapshot wins

Dependency matching now has two separate data sources. The older product-name CVE catalog (section 5) still drives the web-component matching. The new signed advisory snapshot (`docs/ADVISORY_SNAPSHOT.md`) matches by ecosystem and exact package name and understands each ecosystem's version ordering, and the repository scanner and CodeGuard use it whenever one is installed (the catalog is then not consulted; `docs/DEPENDENCY_SCANNING.md`). Until an operator imports a snapshot, no package advisories exist at all, and a version that cannot be parsed is reported as unknown, never as clean or vulnerable.

## 7. Rule engine (Phase 4)

The pattern-rule engine (`docs/RULE_ENGINE.md`) covers Python, JavaScript and TypeScript only; other languages keep the older lexical engines. Taint follows calls up to four functions deep, within a file and between files that import each other (see `docs/RULE_ENGINE.md`); it does not follow callbacks, class hierarchies, `obj.method()` on unknown objects, package re-exports or functions whose name is defined twice, and calls it cannot resolve are assumed to pass taint through. Calls to unknown helpers that actually neutralise a value are false positives until a sanitizer pattern names them. Files over 1 MiB, or rules that run out of their time or size budget, are skipped and listed in the engine warnings. Taint follows a callback or nested function from the variables tainted where it is defined, but not calls to named helpers. The shipped pack has 35 rules; recall on real-world code is not measured here because no Python or JavaScript corpus is checked out (the seeded benchmark is built from the rules' own examples plus 14 hand-written cases). Inline `kavach:allow` markers do not apply to this engine; use the suppressions file.

## 8. Correlation and reachability (Phase 5)

Merged findings keep one rule id and name the others in `also_reported_as`; two engines reporting different flaws of one CWE within two lines can be joined. Dependency use (`imported`, `not_imported_in_scope`, `transitive`, `dev_only`, `unknown`) is based on import statements only: it does not say whether the vulnerable function is called, it never changes severity, imports built at run time make a project's answers `unknown`, and Python distributions missing from the alias table are `unknown` rather than `not_imported_in_scope`. See `docs/REACHABILITY.md`.

## 9. Triage (Phase 6)

Triage is rule-based: it ranks by severity, confidence, reachability, taint trace length and dependency use. It is not an exploit-likelihood estimate and uses no exploit-in-the-wild data. Path rules hide findings in folders named like tests, docs, examples or build output; secrets and findings reached from a route are never hidden. Hidden findings are listed, not deleted, and need a rescan with triage off to be restored in full. Findings imported from other tools are not triaged by this stage.

## 10. The `kavach` command (Phase 7)

Changed-file scans (`--staged`, `--changed-since`) analyse the whole repository and then limit the findings, so they are not faster than a full scan. The package still installs the web server dependencies (FastAPI, uvicorn) because the command shares the project. The offline bundle must be built from a wheelhouse that matches the target Python version and platform, and it is not signed. The CI and pre-commit templates were written, not run in a real pipeline. There is no IDE integration and no package-index publishing.
