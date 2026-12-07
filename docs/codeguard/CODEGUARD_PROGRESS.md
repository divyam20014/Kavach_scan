# CodeGuard — Progress Log

Legend: **Tested** = implemented and covered by passing automated tests. **Partial** = works but incomplete (stated).
**Not implemented** = nothing exists. **Adapted** = delivered differently because the repo's architecture forbids the brief's stack.

Last updated: 2026-12-07. Last completed milestone: **M10 (AST + taint), with M5/6/7/8/9/11/12 delivered in reduced scope** (see table).

## Architecture decision (read first)
The brief assumed PostgreSQL, Celery, Redis, MinIO, Docker and multi-user RBAC. None exist here and static-guard tests forbid DB/broker
code. CodeGuard therefore runs on the existing filesystem storage, `JobManager`, and canonical `Finding` model. See
`CODEGUARD_ARCHITECTURE_ASSESSMENT.md`. No fake RBAC/tenancy was added; the isolation unit is the project.

## Milestone status
| # | Milestone | Status |
|---|---|---|
| 1 | Discovery + assessment doc | **Tested** (doc written; baseline 758 static-guard tests green before changes) |
| 2 | DB + migrations | **Adapted**: no DB. Findings use existing storage; per-scan evidence in scan outputs. No new migrations needed (new `ScanModule` value; `allowed_modules` cap 5→8, backward compatible). |
| 3 | Repository ingestion + isolation | **Partial**: local path and https URL (reuses existing SSRF guard, shallow clone, credential alias). Safe walk (no symlink follow, size/count caps, binary skip). **Tested**: branch, tag or full 40-character commit selection for URL clones (`git_ref` scan parameter; flags checked against real git, unknown ref fails the scan, never falls back to the default branch; refused for local-path projects rather than ignored); ZIP upload (`POST /api/projects/{pid}/sources`, scan with `upload_id`): extraction is streamed to disk under the storage layer, rejects the whole archive for traversal/absolute/drive paths, symlinks or special entries, case-colliding duplicates, malformed archives and expansion beyond 400 MB (counted on actual decompressed bytes, not headers); skips and records files over 10 MB and names this OS cannot create; never extracts nested archives or sets execute bits; 100 MB archive, 20 000 entries, 20 uploads per project; audited upload/delete; the scan summary and report record what was scanned (URL and ref, or archive name and sha256). Source selector (path / URL + ref / ZIP) in the CodeGuard start form. 56 backend tests (1 skipped on Windows; incl. real-git branch/tag/commit runs) and 2 Vitest tests. **Not implemented**: provider connectors beyond plain https clone with a token alias (no GitHub/GitLab/Bitbucket API, repository listing or PR scans), scheduled/incremental scans, other archive formats (tar, 7z), project backups do not include uploaded sources. |
| 4 | Language/framework detection | **Tested**: 6 languages, framework hints, manifests, coverage %, unsupported-file reporting. |
| 5 | Rule framework | **Partial**: 70 versioned data-only rules (catalog 2026.12.1) with fixtures, validator, lab, API browse/test. The earlier docs said 38; the catalog actually held 43, and 27 were added in 2026.12.1 (`rules_extra.py`: session cookies/fixation/SameSite, one-time codes, IDOR/tenant/role-from-request, RSA size/TLS versions/static IVs, Terraform and IAM, Django transport settings, pipe-to-shell, bind-all, secrets in logs and URLs, plain-HTTP calls, GraphQL introspection, zip-slip, NoSQL operators). All pass their positive/negative fixtures through the real engine; 8 further tests cover mapping, ReDoS shape and hostile-line timing, a vulnerable tree vs its fixed twin, and regressions. Checked for false positives by running only the new rules over about 20 third-party packages (httpx, pydantic, mypy, cryptography, PIL, jsdom, vite and others): after three fixes the new rules reported nothing on them; that shows precision on that corpus, not recall. The session/OTP/tenant/IDOR rules are heuristics that infer a missing control from absent code, so they are `needs_review` and point at code to read. Persistent custom rules (backend, 2026-12-07, 27 tests): `/api/codeguard/custom-rules` save/list/detail+history/enable/disable/rollback/delete/validate/import/export, stored in `control/codeguard_rules.json` (append-only versions, last 20 kept per rule, optimistic concurrency, max 100 rules), every change audited (`codeguard_rule_changed`, failures too). A rule is saved only if it compiles, passes the ReDoS shape guard, does not match the empty string, uses the `CG-CUS-nnn` namespace and passes its own positive/negative fixtures through the real engine. Enabled custom rules run in scans; the summary records `custom_rules` (id+version); an unreadable store makes the scan partial with a warning. **Not implemented**: `absent` rule kind for custom rules. Target 100 built-in rules not met (70). |
| 6 | SAST/injection | **Tested** (Python AST taint 13 classes; lexical for JS/TS, Java, C#, PHP). |
| 7 | Authn/authz | **Tested** for fixtures in FastAPI, Flask, Django/DRF, Express, NestJS, Spring, ASP.NET, Laravel (Symfony extractor present, lightly tested). Heuristic rules only (needs_review, not proof): tenant id read from the request, unscoped object lookups, no session rotation at login, one-time code checks with no visible expiry or attempt limit. Not detected: real tenant isolation flaws, OTP replay. |
| 8 | Secrets + git history | **Tested** incl. real `git log` run through the job. |
| 9 | Dependencies + config | Config rules **Tested**. Dependencies **Partial**: reuses existing manifest parsers + local CVE catalog; skips loudly without a catalog. Manifest parsers added 2026-12-07 (`manifest_parsers_ext.py`, 12 tests): yarn.lock (v1/Berry), pnpm-lock.yaml, composer.lock, pom.xml (local `<properties>` resolved), build.gradle(.kts), *.csproj, NuGet packages.lock.json. Exact versions only; ranges, unresolved properties, BOM-managed versions and malformed files are warnings. XML with DOCTYPE/ENTITY is refused. **Limit:** CVE matching is by the catalog's product name, so Maven/NuGet/Composer advisories match only where the catalog uses the same identifier; all packages still reach the SBOM. Still not parsed: `gradle.lockfile`, `packages.config`, version catalogs (`libs.versions.toml`), parent-POM/BOM version management. |
| 10 | AST + taint | **Tested**. Interprocedural: Python only, name-based call resolution. |
| 11 | API inventory | **Tested** (inventory, auth, authz evidence, uploads, outbound calls, rate-limit hints). |
| 12 | Correlation / FP mgmt | **Tested**: stable fingerprints, dedupe, inline suppression requiring a reason, unauthenticated-reachability severity bump, reopen-on-reappearance, analyst FP/accepted-risk preserved across rescans. |
| 13 | Frontend | **Partial / Tested**: `/codeguard` (KPIs from real records, start form with engines/exclusions/history/authorization, limitations), `/codeguard/rules` (catalog, detail drawer, rule lab, snippet tester), CodeGuard tabs on the scan page (summary with partial-analysis alert and engine status, findings with source→sink trace, API inventory, coverage, compare). 4 Vitest tests. Report tab on the scan page (preview, generate, download). **Not implemented**: finding-detail highlighting beyond the flagged/trace lines. KPI finding counts cover the first 200 findings (the page says so when truncated). |
| 14 | Reporting + comparison | **Partial**: scan comparison API **Tested**; CodeGuard findings flow into existing reports. **Tested**: dedicated per-scan CodeGuard report (HTML, PDF, JSON, CSV) via `POST /api/projects/{pid}/scans/{sid}/codeguard/report` (+ `/preview`, `GET …/codeguard/reports`); downloads reuse the existing report download route. Content: executive headline, severity/status counts, findings with data-flow trace and code snippets (optional), triage status from canonical findings, API inventory, coverage, limitations, input sha256 provenance. A partial analysis (failed engine, custom-rule load error) is stated first in every format; missing optional inputs are reported as unavailable rather than empty; false positives are excluded and counted. 13 backend tests, 2 Vitest tests. Not covered: report diff between two scans, scheduled/emailed reports, branding/logo, finding cap 3000 per report (stated in the report when hit). |
| 15 | QA/security validation | **Partial**: unit/positive/negative/integration tests below. Performance measured 2026-12-07 (below); concurrency not measured. |
| 16 | Docker/deployment docs | **Not applicable / not done.** Only this doc, assessment, limitations. |

## Files added/changed
Added: `backend/app/codeguard/{__init__,model,inventory,taint_python,taint_lexical,rules,secrets,api_security,gitlog,correlate,engine,runner}.py`,
`backend/app/api/codeguard.py`, tests `backend/tests/test_codeguard_{taint,lexical,rules,secrets,api_security,engine,job,api}.py`, docs in `docs/codeguard/`.
Changed: `models/common.py` (ScanModule.CODEGUARD), `models/project.py` (allowed_modules cap 8), `jobs/manager.py` (label + runner),
`api/jobs.py` (result files), `main.py` (router), `tests/test_health.py` (route allow-list), `pyproject.toml` (E501 ignore for dense rule tables in `app/codeguard`).

## Tests (measured)
CodeGuard suites all passing locally (taint 35, lexical 33, rules 87, secrets 7, api-security 15, engine 16, job 13, api 7).
Ruff and strict mypy: clean on `app/codeguard` and `app/api/codeguard.py`.
Full backend regression (2026-12-07, at commit d4469a2 with the 2026.12.1 rules): **2677 passed, 1 failed, 2 skipped** in 15m17s. The one failure was `tests/test_locking.py::test_second_instance_refused_across_processes_and_recovers_after_crash`, a cross-process test that does not touch CodeGuard; the host was at about 83% CPU from unrelated processes. Run alone it passed 3 of 3 times (18-37 s per file), so a load-related timing failure is likely, but the cause was not diagnosed and this is **not a clean full pass**; a clean rerun on an idle machine is owed. (Skips are a POSIX-permission test and an execute-bit test, both not meaningful on Windows.) The run before that, at commit 9d56d0d with repository ingestion, had **2611 passed, 2 skipped** in 17m46s. The run at commit 016d6dd with the dedicated report, had 2541 passed, 1 skipped in 19m16s; the run at commit 12e29d7 (manifest parsers and custom rules), had 2518 passed, 1 skipped in 13m30s; the earlier run before those had 2458 passed, 1 skipped.
Frontend (2026-12-07, at commit 9d56d0d): tsc and eslint clean; full vitest run **20 files / 131 tests passed** in one pass with `--maxWorkers=3` (522 s; the previous run took 267 s for 129 tests, so the slower time likely reflects machine load, which was not measured). Before that: 20 files / 129 tests, and 19 files / 127 tests in 259 s. A run with the default worker count twice failed to start workers for two files under load while still exiting 0 and reporting only the files that ran, so check the file count, not just the pass count. Earlier full runs had timeouts in wizard and webscan tests;
those tests take 6-12 s alone (same on the pre-CodeGuard baseline, measured in a separate worktree) and exceeded the old 15 s limit under parallel load,
so `testTimeout` in `vite.config.ts` is now 30 s (wizard submission tests 40 s). The repo-mode nav assertion was updated for the two CodeGuard entries.

### Detection quality on controlled fixtures (not a benchmark)
Recall: every vulnerability planted in the vulnerable fixture repo is found (asserted by `test_vulnerable_repo_detection_recall`).
Precision: the secure-twin repo yields zero findings from every engine except dependencies/git (asserted). These are small hand-built
fixtures written by the same author as the rules; they prove regression safety, not real-world precision/recall. No external corpus
was evaluated.

## Performance (measured 2026-12-07)
Single process, Windows 11 dev machine, nothing else running, `run_scan` called directly with the default engines on generated repos
(each module = one Flask-style Python file + one Express-style JS file; synthetic, **not representative of real repositories**).
Dependencies and git-history engines were skipped (no advisory catalog, no `.git`), so they are not timed.

| Size | Files | Lines | Wall time, 2 runs | Python-heap peak* |
|---|---|---|---|---|
| small | 50 | 775 | 1.44 s (first run, includes import warm-up), 0.55 s | 10.8 MB |
| medium | 500 | 7,750 | 5.33 s, 5.74 s | 12.0 MB |
| large | 2,000 | 31,000 | 23.01 s, 25.93 s | 47.5 MB |

*`tracemalloc` peak of Python allocations only, from a separate run (`tracemalloc` slows the scan roughly 2.5x, so those runs are not the timings above); process RSS was not measured.
**Re-measurement with catalog 2026.12.1 (invalid, do not compare):** the machine was at about 83% CPU from unrelated processes, so the same generated repos took 1.5-3.6 s (small), 14.6-27.4 s (medium) and 76.7-112.1 s (large), with up to 1.9x spread between two runs of identical input, including engines whose code did not change. Those wall-clock figures cannot support any conclusion; the table above stays the last clean measurement (catalog 2026.12.0). What was measured reliably: running each rule alone over 105 pydantic files (46,617 lines), the 27 new rules cost about 3 s against about 17 s for the other 43. That run also exposed a pre-existing hot spot, CG-RAND-001 (about 9 s, roughly a third of all rule time), whose unanchored look-aheads were quadratic per line; anchoring them with `^` (same matches) removed it. The `pycall` rules each re-parse every Python file (about 1-2 s per rule here); caching the parse is a known, unimplemented improvement. A clean full re-measurement on an idle machine is still owed.

Time grows roughly linearly with file count here (about 11-13 ms per file). On the large repo the `sast` rule engine was the slowest engine (8.5-11.1 s),
then `authentication` (3.5-4.2 s) and `injection` (2.7-2.8 s); the remainder is inventory and correlation. Not measured: real-world repos, very large repos
(10k+ files), concurrent scans, the git-history engine on long histories.

## Outstanding defects / known gaps
- `/ping`-style paths are treated as intentionally public (name heuristic); a real sensitive route with such a name is not flagged.
- Lexical engines cannot link a source in one function to a sink in another.
- Ad-hoc rule tester guards ReDoS only by pattern-shape heuristics; Python `re` has no timeout.
- URL clones are shallow, so history analysis there sees only fetched commits (a warning is emitted).

## Next exact tasks
2. Custom-rule editor UI.
3. Frontend: custom-rule editor; richer finding detail.
5. Performance measurements on small/medium/large repos.
