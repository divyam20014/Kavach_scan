# Phase 2: Dependency Scanner on the Advisory Snapshot Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The repository scanner and CodeGuard's dependency engine report known-vulnerable dependencies by matching every pinned package against the imported advisory snapshot (ecosystem-correct version ranges, real severity from CVSS, fixed versions, EPSS and KEV), cover the lockfile formats Trivy covers for the ecosystems the snapshot supports, and say plainly which packages could not be checked.

**Architecture:** The dependency engine already exists (`app/scanners/repo_scan/dependency_scanner.py`: manifest parsers, then a name-based match against the legacy product catalog, every finding hard-coded "informational"). It stays the single seam. A new matcher (`advisory_match.py`) looks packages up in `AdvisoryStore` and produces the same `DependencyFinding` objects with extra fields; `scan()` prefers the snapshot when one is installed and falls back to the legacy catalog otherwise. Three consumers of those findings (the repo-scan finding writer, CodeGuard's `dependencies` engine, the CycloneDX export) are upgraded to show severity, fixed versions and KEV/EPSS. Five new lockfile parsers are added. The Phase 0 benchmark gets an SCA dataset that runs against a snapshot.

**Tech Stack:** Python 3.12+, stdlib, the Phase 1 `app.advisory` package, pytest, hypothesis (already a dev dependency), ruff.

**Spec:** Roadmap Phase 2 ("dependency scanner, Trivy parity") as agreed in conversation, under the standing rule that the product has no third-party service dependency and makes no network call. Phase 1 (`docs/superpowers/plans/2026-12-30-advisory-snapshot.md`, branch `phase1-advisory-snapshot`) is the base of this branch. Not to be confused with the older "Roadmap Phase 2" entries in `docs/IMPLEMENTATION_STATUS.md` (the 2026-10 Semgrep/Gitleaks/Trivy adapter work, which is a different numbering).

## Global Constraints

- No network access and no subprocess anywhere in the new code. No external scanner is invoked or required.
- A package whose ecosystem, name or version cannot be checked (unsupported ecosystem such as Composer, non-semver or `file:`/git version, unparseable version) is reported as "not checked" in the scan warnings with a count and reasons. It is never reported as clean and never matched on a guess.
- Severity comes only from advisory data: CVSS v3.0/3.1 base score computed from the vector, else the advisory's own severity label, else `informational`. Never invented.
- Confidence stays `probable` for an exact pin matching an advisory range (a passive version match is never `confirmed`), as today.
- The legacy catalog path (`app/cve/`, `StoredCveCatalog`) and its tests keep working unchanged when no snapshot is installed.
- One finding per (advisory, package, version, source file). Advisories that share a CVE/GHSA alias are one finding.
- Existing finding fingerprints for the legacy path must not change; snapshot findings use the advisory id.
- Python 3.12+, type-annotated, `ruff check .` clean at line length 100. One commit per task. Push only when asked. Run the full suite once at the end of the plan, not after every edit.

## Review Focus

- A package pinned at the fixed version, or above every range, produces no finding; one pinned just below the fix produces exactly one.
- The same vulnerability published as `GHSA-…` and `PYSEC-…`/`CVE-…` (overlapping aliases) is one finding, not two.
- Packages the scanner cannot check (Composer, `file:`/git/URL versions, a version string its ecosystem rejects) appear in a "not checked" warning with a count, and a scan with only such packages does not look clean.
- No snapshot installed, or a stale one: the scan still completes, uses the legacy catalog if present, and the warning says what to import. Stale means older than the store's threshold.
- A 50,000-package lockfile set finishes in bounded time (lookups cached per ecosystem/name; each shard read once per scan), and the finding cap (5,000) still applies with its warning.
- An advisory with only a CVSS v4 vector or no score uses its severity label; one with neither is `informational`.

---

### Task 1: Carry-over fixes in range matching

Two Phase 1 minors become correctness issues once scans depend on them.

**Files:**
- Modify: `backend/app/advisory/versions/__init__.py`
- Test: `backend/tests/test_advisory_versions_b.py` (append)

**Interfaces:**
- Consumes: `is_affected(ecosystem, version, ranges, versions=()) -> bool | None`
- Produces: same signature. New behavior: (a) a version string equal to an entry of `versions` matches even when the ecosystem cannot parse it; (b) a range with no usable events, or a `limit` of `"*"`, yields `None` for that range (unknown) instead of `False`/`None` inconsistently.

- [ ] **Step 1: Write failing tests** `test_exact_versions_entry_matches_even_if_unparseable` (PyPI `2004d` with `versions=["2004d"]` is `True`), `test_range_without_usable_events_is_unknown` (`is_affected("npm","1.0.0",[AffectedRange("SEMVER",())])` is `None`), `test_limit_star_means_no_upper_limit` (`[introduced 0, limit "*"]` with version `9.9.9` is `True`).
- [ ] **Step 2: Run** `python -I -m pytest tests/test_advisory_versions_b.py -q`. Expected: the three new tests FAIL.
- [ ] **Step 3: Implement** in `is_affected`: compare the raw string to `versions` before parsing; treat an empty event list as unknown; treat `limit` `"*"` as absent.
- [ ] **Step 4: Run** the same command plus `tests/test_advisory_versions_a.py`. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Treat exact version entries and empty ranges correctly in range matching"`.

### Task 2: CVSS severity

**Files:**
- Create: `backend/app/advisory/cvss.py`
- Test: `backend/tests/test_advisory_cvss.py`

**Interfaces:**
- Produces: `base_score(vector: str) -> float | None` (CVSS 3.0 and 3.1, `None` for anything else including v2/v4/garbage); `severity_for_score(score: float) -> str` (`critical` ≥ 9.0, `high` ≥ 7.0, `medium` ≥ 4.0, `low` ≥ 0.1, `none` for 0); `advisory_severity(adv: Advisory) -> str` returning one of `critical|high|medium|low|""`: the score-derived value if the advisory's `cvss` vector yields a score, else its `severity` label normalised (`moderate` → `medium`; unknown labels → `""`).

- [ ] **Step 1: Write failing tests** with published vectors: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` is 9.8; `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` is 6.1; `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` is 5.5; `CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` is 10.0; `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N` is 0.0; a `CVSS:4.0/…` vector, a CVSS v2 vector (`AV:N/AC:L/Au:N/C:P/I:P/A:P`), an empty string and a truncated vector are `None`. `advisory_severity` cases: vector wins over a conflicting label; v4 vector with label `HIGH` gives `high`; label `MODERATE` gives `medium`; nothing gives `""`.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_advisory_cvss.py -q`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** the CVSS 3.1 base-score equations with the spec's `Roundup` function (the 3.1 integer-based form; 3.0 uses the plain ceiling, which differs only in float edge cases, so use the 3.1 form for both and keep the 3.0 test vector in the suite); reject vectors with a missing, duplicate or unknown metric.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Compute severity from CVSS v3 vectors"`.

### Task 3: The advisory matcher

**Files:**
- Create: `backend/app/scanners/repo_scan/advisory_match.py`
- Test: `backend/tests/test_repo_scan_advisory_match.py`

**Interfaces:**
- Consumes: `ManifestPackage` (`ecosystem` is one of `pypi|npm|go|composer|maven|nuget` today; Task 6 adds `cargo|gem|hex|pub`), `AdvisoryStore.lookup(ecosystem, name, version) -> list[AdvisoryMatch] | None` and `.last_unknown`, `app.advisory.cvss.advisory_severity`.
- Produces:
  - `OSV_ECOSYSTEM: dict[str, str]` mapping `pypi→PyPI, npm→npm, go→Go, composer→Packagist, maven→Maven, nuget→NuGet, cargo→crates.io, gem→RubyGems, hex→Hex, pub→Pub`.
  - `@dataclass(frozen=True) class SnapshotHit` with `advisory_id, aliases, summary, severity, cvss, fixed_versions, epss, kev, package, version, ecosystem, source_file`.
  - `@dataclass class MatchResult` with `hits: list[SnapshotHit]`, `unchecked: dict[str, list[str]]` (reason to package labels), `packages_checked: int`.
  - `match_packages(packages: Sequence[ManifestPackage], store: AdvisoryStore, *, checkpoint: Callable[[], None] | None = None, max_hits: int = 5000) -> MatchResult`.

Behavior: look each distinct (ecosystem, name, version) up once and reuse the result for every source file listing it; one hit per (advisory, package, version, source file); advisories whose id or any alias is shared are merged into one hit (keep the entry whose id starts with `GHSA-` if present, else the lexicographically first; union the aliases); a lookup of `None` means no snapshot (caller handles); an ecosystem outside `OSV_ECOSYSTEM`, or `store.last_unknown > 0` for a package, puts the package in `unchecked` with reason `"ecosystem not supported by the snapshot"` / `"version could not be compared"` (the Packagist case is the first: `composer` maps to `Packagist`, which the comparators return unknown for, so every Composer package lands in `unchecked`, not in "clean"); hits are sorted by severity (critical first), then advisory id; stop at `max_hits` and set a `truncated` flag on the result.

- [ ] **Step 1: Write failing tests** using `tests/advisory_helpers.make_snapshot` and an installed `AdvisoryStore`: vulnerable pin matches; fixed-version pin and newer pin do not; just-below-fix matches once with `fixed_versions` populated; the same package in two lockfiles gives two hits (different `source_file`); GHSA+PYSEC aliases collapse to one; a `composer` package and an `npm` package with version `file:../x` land in `unchecked` with a reason; a package listed in `versions` only matches by exact version; severity sorting; `max_hits` truncation; the same (eco, name, version) in 100 files calls `store.lookup` once (spy).
- [ ] **Step 2: Run** `python -I -m pytest tests/test_repo_scan_advisory_match.py -q`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `match_packages` per the behavior above. Merge hits by alias union-find over `{id} ∪ aliases` within one (package, version, source_file).
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Match dependency packages against the advisory snapshot"`.

### Task 4: Use the matcher in `scan()` and in the runners

**Files:**
- Modify: `backend/app/scanners/repo_scan/dependency_scanner.py`, `backend/app/scanners/repo_scan/runner.py`, `backend/app/codeguard/runner.py`, `backend/app/codeguard/engine.py` (`run_scan` and `_Ctx` gain `advisories`), `backend/app/jobs/manager.py`
- Test: `backend/tests/test_repo_scan_dependencies.py` (append), `backend/tests/test_repo_scan_job.py` (append)

**Interfaces:**
- Consumes: `match_packages`, `MatchResult`, `AdvisoryStore.status()`.
- Produces:
  - `DependencyFinding` gains optional fields with defaults so existing constructors keep working: `advisory_id: str = ""`, `aliases: tuple[str, ...] = ()`, `fixed_versions: tuple[str, ...] = ()`, `severity_label: str = ""`, `cvss: str = ""`, `cwe_ids: tuple[str, ...] = ()`, `epss: float | None = None`, `kev: bool = False`, `from_snapshot: bool = False`. The `severity` property returns the mapped `Severity` from `severity_label` when set, else `INFORMATIONAL`; `fingerprint_key` uses `advisory_id` when `from_snapshot`.
  - `scan(repo_path, catalog, *, advisories: AdvisoryStore | None = None, ...)`: when `advisories` has an installed snapshot, matching uses the snapshot only (the legacy catalog is not consulted, so one vulnerability is never reported twice from two sources; a warning says so when a catalog is also imported). Otherwise the legacy path runs unchanged. Warnings added: snapshot stale (age in days), "N packages were not checked" with the grouped reasons from `MatchResult.unchecked`, finding cap reached, and the existing "no catalog" message extended to mention the snapshot import route.
  - `RepoScanRunner(advisories: AdvisoryStore | None = None)`, `CodeGuardRunner(advisories=...)`, and `engine.run_scan(..., advisories=None)` pass the store through; `jobs/manager.py` builds `AdvisoryStore(repo.root)` when a repository exists.

- [ ] **Step 1: Write failing tests**: `scan()` with an installed snapshot returns findings with `from_snapshot`, a non-informational severity, `fixed_versions`; with both a snapshot and a legacy catalog matching the same package only snapshot findings are returned and a warning mentions it; with no snapshot the legacy tests' outputs are byte-identical; stale snapshot warning; unchecked-packages warning text contains the count; a job test runs a repo scan job with a snapshot installed under the test data dir and asserts a finding with the advisory id exists and its severity is `high`.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_repo_scan_dependencies.py tests/test_repo_scan_job.py -q`. Expected: new tests FAIL.
- [ ] **Step 3: Implement** the fields, the precedence rule, the warnings and the plumbing. CodeGuard's `dependencies` engine keeps working with legacy catalogs; its snapshot output is finished in Task 5.
- [ ] **Step 4: Run** the same command plus `tests/test_codeguard_*dep*.py` (whatever matches `-k dependenc`). Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Prefer the advisory snapshot in the dependency engine"`.

### Task 5: Show the new data in findings, CodeGuard and the SBOM

**Files:**
- Modify: `backend/app/scanners/repo_scan/findings.py` (`write_dependency_cve`), `backend/app/codeguard/engine.py` (dependencies engine, around the `scan_deps` call), `backend/app/codeguard/intel/sbom.py` (CycloneDX `vulnerabilities`)
- Test: `backend/tests/test_repo_scan_findings.py`, `backend/tests/test_codeguard_sbom.py` (append), and the CodeGuard dependency engine tests

**Interfaces:**
- Consumes: the new `DependencyFinding` fields from Task 4.
- Produces:
  - Repo-scan writer: for snapshot findings `rule_id` is the CVE alias if there is one else the advisory id; title `"{id}: {pkg} {version}"`; summary states the fixed version(s) ("fixed in 3.2.20") or "no fixed version published", marks `Known exploited (CISA KEV)` and shows EPSS as a percentage when present; `severity=f.severity`; `cwe_ids=list(f.cwe_ids)`; references include the advisory id and aliases. Legacy findings render exactly as before.
  - CodeGuard dependencies engine: the same severity, a `fix` / `extra` carrying `fixed_versions`, `kev`, `epss`, `snapshot`, and an explanation that no snapshot-vs-catalog mixing happened; legacy output unchanged.
  - SBOM CycloneDX `vulnerabilities[]`: add `ratings` (`score`, `severity`, `method: CVSSv31`, `vector`) when the vector scores, `recommendation` with the fixed versions, `properties` for `kavach:kev` and `kavach:epss`, and `source.name = "Kavach advisory snapshot <version>"` for snapshot findings.

- [ ] **Step 1: Write failing tests** for each of the three consumers with one snapshot finding (severity `high`, fixed `3.2.20`, KEV true, EPSS 0.42): the stored finding has `severity == high`, the summary contains `3.2.20` and `Known exploited`, `cwe_ids` contains `CWE-20`; the CodeGuard result has severity `high` and `extra["fixed_versions"] == ["3.2.20"]`; the CycloneDX document has a `ratings` entry with score 7.5 and a `recommendation` containing `3.2.20`, and validates as JSON with the existing SBOM test helpers. Legacy-finding rendering tests must still pass untouched.
- [ ] **Step 2: Run** the three test files. Expected: new tests FAIL.
- [ ] **Step 3: Implement** the three consumer changes.
- [ ] **Step 4: Run** the three test files. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Report severity, fixed versions, KEV and EPSS for dependency findings"`.

### Task 6: Five more lockfile parsers

**Files:**
- Create: `backend/app/scanners/repo_scan/manifest_parsers_more.py`
- Modify: `backend/app/scanners/repo_scan/dependency_scanner.py` (register in `ALL_PARSERS`)
- Test: `backend/tests/test_manifest_parsers_more.py`

**Interfaces:**
- Consumes: `ManifestPackage`, `ParseResult`, `MAX_PACKAGES_PER_FILE` (from `manifest_parsers`).
- Produces: `parse_cargo_lock` (ecosystem `cargo`; entries `[[package]]` with `name`, `version`; skip entries with a `source` of `path+`/`git+` only when they have no registry version, and warn) , `parse_gemfile_lock` (`gem`; the `specs:` blocks under `GEM`, lines of four-space indent `name (version)`, skipping platform suffixes such as `-x86_64-linux` into the version), `parse_uv_lock` (`pypi`; `[[package]]` with `name`, `version`, skipping `source = { editable|virtual = … }`), `parse_mix_lock` (`hex`; lines `"name": {:hex, :name, "1.2.3", …`), `parse_pubspec_lock` (`pub`; the `packages:` map with `version: "1.2.3"` and `source: hosted`, skipping `sdk`/`path`/`git`). Registered by file name: `Cargo.lock`, `Gemfile.lock`, `uv.lock`, `mix.lock`, `pubspec.lock`. Each degrades a bad entry to a warning and a broken file to a warning, never to "zero dependencies" silently.

- [ ] **Step 1: Write failing tests** per parser with a realistic fixture string: expected package list; a path/git/editable entry skipped with a warning; a truncated or invalid file returns a warning and no packages; a file over `MAX_PACKAGES_PER_FILE` entries is capped with the existing warning style; `parser_for("Cargo.lock")` etc. resolve.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_manifest_parsers_more.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** the five parsers using `tomllib` for TOML files and line parsing for `Gemfile.lock`, `mix.lock` and `pubspec.lock` (no YAML library: `pubspec.lock`'s fixed two-level shape is parsed by indentation, consistent with the project's existing `lyaml` approach).
- [ ] **Step 4: Run** the same command plus `tests/test_manifest_parsers_ext.py tests/test_repo_scan_dependencies.py`. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Add Cargo, Gemfile, uv, mix and pubspec lockfile parsers"`.

### Task 7: SCA in the benchmark harness

**Files:**
- Modify: `backend/scripts/bench/runners.py`, `backend/scripts/bench_cli.py`, `backend/scripts/bench/datasets.py` (only if the dataset schema needs an `advisory_snapshot` field)
- Create: `backend/tests/bench_data/sca_snapshot/` (a tiny signed snapshot built by the test at run time, not committed as binary), `backend/tests/bench_data/sca_repo/` (lockfiles: one vulnerable and one fixed pin per ecosystem), a key file `backend/tests/bench_data/sca_expected.json`
- Test: `backend/tests/test_bench_sca.py`

**Interfaces:**
- Consumes: `_run_kavach(area, root, catalog)`, the Phase 0 `RunResult`/finding model, `AdvisoryStore`, `engine.run_scan(..., advisories=...)` from Task 4.
- Produces: `run_tool(... , advisories=None)` and a CLI flag `--advisory-data-dir DIR` (a Kavach data directory with an installed snapshot); with it, Kavach's `sca` area runs against the snapshot instead of requiring a catalog. The existing "no advisory catalog supplied" message mentions both options. Findings map to the bench model with `vuln_class` = advisory id and file = the lockfile, so Trivy's output (when an operator has it locally) is scored the same way.

- [ ] **Step 1: Write failing test** `test_bench_sca_scores_snapshot_findings`: builds a snapshot into a temp data dir (using `tests/advisory_helpers`), runs the harness on `sca_repo` with `--advisory-data-dir`, and asserts recall 100 % and precision 100 % against `sca_expected.json` (vulnerable pins found, fixed pins not), and that the scoreboard still renders.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_bench_sca.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** the flag and the runner change; keep the catalog route working.
- [ ] **Step 4: Run** the same command plus `tests/test_bench_runners.py tests/test_bench_datasets.py`. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Score dependency scanning against an advisory snapshot in the benchmark"`.

### Task 8: Performance gate, documentation and decisions

**Files:**
- Create: `backend/tests/test_dependency_perf.py` (marked `slow`), `docs/DEPENDENCY_SCANNING.md`
- Modify: `TBD_DECISIONS.md`, `docs/ADVISORY_SNAPSHOT.md` (first paragraph: now consumed), `docs/LIMITATIONS.md` (§6), `docs/IMPLEMENTATION_STATUS.md`, `docs/BENCHMARK.md` (SCA section and the new flag)

- [ ] **Step 1: Write the slow test**: a snapshot of 50,000 advisories across PyPI/npm and a synthetic repo with 50,000 pinned packages across 30 lockfiles of which 1,000 are vulnerable; `scan()` completes in under 120 s and finds exactly the 1,000 (printing the measured numbers with `-s`).
- [ ] **Step 2: Run** `python -I -m pytest tests/test_dependency_perf.py -m slow -s -q`. Expected: PASS with numbers printed; if slower than the gate, add a per-scan memo of shard reads in `matcher` before continuing.
- [ ] **Step 3: Write `docs/DEPENDENCY_SCANNING.md`**: supported lockfiles per ecosystem, which ecosystems the snapshot can check and which land in "not checked" (Composer until a Composer comparator exists; Alpine/other distro ecosystems), the snapshot-over-catalog precedence rule, how severity is derived, what "not checked" means, what is deliberately absent (no OS-package or container-image scanning, no direct/transitive or dev/prod flag, no reachability), and the measured numbers.
- [ ] **Step 4: Record decisions** in `TBD_DECISIONS.md` (next free ids): snapshot takes precedence over the legacy catalog and the two are never merged; severity only from CVSS v3 or the advisory's own label; Composer left unchecked rather than guessed; OS-package scanning deferred to its own plan (source-package mapping and Alpine/RPM comparators needed); direct/dev flags deferred.
- [ ] **Step 5: Update** `docs/LIMITATIONS.md` §6 (the snapshot is now consumed), `docs/IMPLEMENTATION_STATUS.md`, `docs/BENCHMARK.md`.
- [ ] **Step 6: Commit** `git commit -m "Document dependency scanning and record the Phase 2 decisions"`.

---

## Closing checks (run after Task 8, before the review package)

- `poetry run ruff check .` exits 0 (check the exit status directly, do not pipe it).
- Full suite once, in the background without a timeout wrapper: expected 0 failed.
- The 49-corpus check if `CODEGUARD_CORPORA` is available; otherwise say it was not run.

## Exit gate

On the benchmark SCA fixture Kavach's recall is 100 % with no false positive on fixed pins; unchecked packages are always reported; the 50,000-package scan meets the Task 8 gate; the legacy-catalog behavior is unchanged when no snapshot is installed.

## Deliberately not in this phase

OS-package and container-image scanning (needs source-package mapping and Alpine/RPM comparators), a Composer version comparator, direct/transitive and dev/prod flags, license policy, reachability (Phase 5), and any UI work.
