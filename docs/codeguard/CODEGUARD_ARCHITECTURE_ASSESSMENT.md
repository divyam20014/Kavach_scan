# CodeGuard — Architecture Assessment (Milestone 1)

Date: 2026-12-07. Method: read of `docs/ARCHITECTURE.md`, `backend/app/**`, `backend/tests/test_static_guards.py`,
`pyproject.toml`, the existing `scanners/repo_scan/` module, the job system and the frontend layout. Nothing was modified
during discovery.

## 1. What the repository actually is

The implementation brief assumed PostgreSQL, Celery, Redis, MinIO, Docker Compose, multi-tenant RBAC and a reverse proxy.
**None of these exist, and the project forbids them.**

| Brief assumed | Reality (verified) |
|---|---|
| PostgreSQL + migrations | Filesystem-only persistence behind `StorageRepository` (atomic writes, record locks, JSONL audit). `tests/test_static_guards.py` fails the build on any DB/broker import or dependency. |
| Celery + Redis | In-process `JobManager` over a filesystem spool (`app/jobs/`), states, cancel, kill switch, crash recovery. `asyncio` imports are also banned outside adapters. |
| Auth / RBAC / tenants | Single local operator, loopback-only bind (`core/loopback_guard.py`). No user identity (TBD-003). Isolation unit is the *project*. |
| MinIO / object storage | Per-scan output files via `StorageRepository.write_scan_output`. |
| Docker / reverse proxy | None. `python -m app serve` serves API + built SPA. |
| Existing findings/reporting | Yes: canonical `Finding` model (severity, confidence, analyst status, CWE/OWASP mappings, fingerprint, dedup history), HTML/PDF/JSON/CSV reports, backup/restore. |
| Existing repo scanning | Yes: `scanners/repo_scan` (secrets regex, AST+regex SAST, manifest + local-CVE-catalog dependency matching, git clone with SSRF guard + credential alias). |

Other facts that shape the design:

* Static guards: no file writes outside `app/storage/`; no `subprocess`/`socket`/network outside `app/integrations/`.
* `ScanModule` enum (`models/common.py`) selects a `Runner` registered in `jobs/manager.default_runners`.
* Runners receive a `JobContext` (checkpoint = cancel/kill-switch/duration budget, `stage`, `warn`, `write_output`).
* Existing `repo_scan` is a shallow pattern scanner. It stays untouched (backward compatible).

## 2. Decision: adapt, do not import the brief's stack

Adding PostgreSQL/Celery/Redis would (a) break the project's enforced architecture and 700+ guard tests, (b) contradict the
loopback single-operator security model, and (c) replace the existing framework, which the brief itself forbids
("preserve", "do not replace", "follow existing conventions"). So:

| Brief requirement | Adapted implementation |
|---|---|
| PostgreSQL entities | Records on the existing storage layer: CodeGuard findings are canonical `Finding` records (`category="codeguard_*"`), evidence is a redacted JSON output file per scan, scan summary is a scan output. Rule store: bundled, versioned, declarative rule catalog (+ user rules in a later milestone via storage). |
| Celery/Redis async | Existing `JobManager` (`ScanModule.CODEGUARD`, new `CodeGuardRunner`). Real progress comes from `ctx.stage/set_percent`. |
| Tenant isolation + RBAC | Project scoping (existing). No fake multi-user RBAC is invented. Documented as a limitation. |
| Docker hardening | Not applicable to this deployment model; engines are read-only analysis with no subprocess and no code execution. Limits are enforced in-process (file count/size, per-file parse budgets, depth caps, wall-clock via `ctx.checkpoint`). |
| Encrypted repo credentials | Existing credential-*alias* mechanism (`env:NAME`) — the app never stores secrets. Kept. |

## 3. Reusable services

`StorageRepository`, `JobManager/JobContext`, `Finding` + `StandardMapping` + CWE catalog, `core.redaction`, `repo_scan`
git clone + SSRF guard + credential alias helpers, report builder (findings reach reports through the normal path), frontend
`api/client.ts`, `QueryState`, `KpiCard`, scan-detail pages.

## 4. New components

`backend/app/codeguard/` — pure, read-only, deterministic analysis library (no I/O except reading the target tree):

* `inventory` — safe tree walk (no symlink following, size/count caps), language + framework + manifest detection, coverage stats, unsupported-file reporting.
* `ir` — language-neutral model: `SourceFile`, `Finding` (engine-level), `Evidence`, `TracePath`.
* `ast_engine` — Python: stdlib `ast` → functions, calls, imports, routes, decorators, assignments. JS/TS/Java/C#/PHP: lexical structural extractor (tree-sitter is not a dependency; adding it was judged unnecessary at this stage and is listed in limitations).
* `taint` — source → propagation → sanitizer → sink engine. Python: AST-based, intraprocedural + interprocedural via function summaries. Other languages: line-level variable propagation (lower confidence, labelled).
* `rules` — versioned declarative rules (data only, no code execution), validator, fixtures, test lab runner.
* `engines/` — secrets, auth, authz, api_security, config, dependencies (offline advisory file), injection/SAST.
* `correlate` — fingerprints, dedupe, cross-engine correlation, confidence/severity scoring.
* `runner` — `CodeGuardRunner` (job integration) and `findings_writer`.

## 5. Security risks of the feature itself

Hostile repos (huge files, deep nesting → `ast` recursion errors, symlink escape, binary blobs, ReDoS): mitigated with caps,
no symlink follow, `RecursionError`/`SyntaxError` captured per file and reported as engine warnings (never silent), regex
patterns kept linear and tested. Secrets are never stored: only rule id, location and a masked fingerprint (existing policy).
Repository code is never imported or executed.

## 6. Technical limitations (honest baseline)

Static analysis only; no type inference; interprocedural taint is Python-only and call-graph is name-based; JS/TS/Java/C#/PHP
analysis is lexical, not full AST/CFG; no dataflow through containers/fields beyond simple cases; dependency intelligence is
only as good as the advisory file imported (no bundled advisory DB; no network fetch). Tracked in `CODEGUARD_LIMITATIONS.md`.

## 7. Strategy

Milestones are executed in the brief's order but scoped to this architecture. `CODEGUARD_PROGRESS.md` records exactly what is
implemented, tested, partial, or not done.
