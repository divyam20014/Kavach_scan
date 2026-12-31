# Deterministic Triage (Phase 6) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give every CodeGuard finding a deterministic verdict (`act_now`, `review`, `low_priority`) and move findings that are certainly noise into the existing `suppressed` list, with a rule id and reason, without ever changing a severity.

**Architecture:** A new `backend/app/codeguard/triage.py` holds a table of named rules and one pure function, `apply`. `engine.run_scan` calls it after the intelligence pass (so route reachability is present) and before the SBOM step. Hidden findings reuse `correlate.Suppressed`, which already flows to the scan summary and the CodeGuard result page. `.codeguard-suppressions.json` gains a `triage_keep` list.

**Tech Stack:** Python 3.12+, existing `EngineFinding` and `Suppressed` models, pytest, ruff, the React result page (one small change).

**Spec:** `docs/superpowers/specs/2026-12-31-deterministic-triage-design.md`

## Global Constraints

- No network, no third-party service, no LLM. Rule matching is plain code and regexes with bounded quantifiers.
- Severity is never changed by triage. The existing cap in `correlate._mark_fixtures` stays as it is.
- A secret value never appears in any triage output; reasons name rule ids and paths only.
- Same input gives the same verdicts in any order (sort before deciding; no set iteration order in output).
- Run from `backend/` with `poetry run`. Tests: `poetry run python -I -m pytest ... -p no:cacheprovider`. Lint: `poetry run ruff check .` must exit 0 (line length 100 for new files).
- Existing benchmark rows are scored with triage off: `triage=False` is passed from `scripts/bench/runners.py` and `scripts/codeguard_corpus_check.py`.
- Do not commit `semgrep-results.json` or `.superpowers/`. Do not push or merge.
- Confidence values are `confirmed`, `probable`, `potential`, `needs_review`. Reachability values are `confirmed_reachable`, `potentially_reachable`, `unreachable_in_scope`, `unknown` (`extra["reachability"]`). Dependency use is `extra["dep_use"]` with `imported`, `not_imported_in_scope`, `transitive`, `dev_only`, `unknown`.

## Review Focus

Failure modes the spec implies that no single task's happy-path tests would catch:
1. A secret in a test, docs or generated path must stay visible. Pinned in Task 1.
2. A finding reached from a route (`confirmed_reachable`) in a test or docs path must stay visible. Task 1.
3. Intelligence pass off or failed: reachability-based rules must not fire, and there must be a warning. Task 3.
4. A `triage_keep` entry that matches a rule-hidden finding must keep it visible, at `review` or better. Task 2.
5. Verdicts identical under shuffled input, and triage off reproducing the pre-triage result exactly. Task 4.

---

### Task 1: The rule table and `apply`

**Files:**
- Create: `backend/app/codeguard/triage.py`
- Modify: `backend/app/codeguard/correlate.py` (export the secret-finding constants and a `is_secret_finding` helper; `_mark_fixtures` uses them)
- Test: `backend/tests/test_triage_rules.py`

**Interfaces:**
- Consumes: `EngineFinding` (`engine`, `rule_id`, `severity`, `confidence`, `path`, `trace`, `extra`, `code`), `correlate._FIXTURE_PATH`, `correlate.Suppressed`.
- Produces:
  - `correlate.SECRET_ENGINES: frozenset[str]` and `correlate.SECRET_RULES: frozenset[str]` (the existing `_FIXTURE_ENGINES`, `_FIXTURE_RULES`, renamed; `_mark_fixtures` behaviour unchanged) and `correlate.is_secret_finding(f) -> bool`.
  - `triage.VERDICTS = ("act_now", "review", "low_priority")`.
  - `@dataclass(frozen=True) triage.Rule(id: str, kind: str, summary: str)`, where kind is `"suppress"`, `"protect"` or `"rank"`; `triage.RULES: tuple[Rule, ...]` (every id used below, so docs and tests can list them).
  - `@dataclass triage.TriageResult(findings: list[EngineFinding], suppressed: list[Suppressed], counts: dict[str, Any])`; `counts` has keys `act_now`, `review`, `low_priority`, `suppressed`, `by_rule` (`dict[str, int]`, sorted by rule id), `reachability_available: bool`.
  - `triage.apply(findings: list[EngineFinding], *, files: dict[str, str] | None = None, keep: Callable[[EngineFinding], bool] | None = None) -> TriageResult`. `files` maps a path to its first 2,000 characters (for the generated-code header check; a missing path means no header check). `keep` is called for a finding that a suppression rule would hide.
  - For every kept finding: `f.extra["triage"]` is the verdict and `f.extra["triage_rules"]` is the sorted, comma-joined rule ids that decided it. A suppressed record is `Suppressed(rule_id, path, line, reason)` with `reason` starting `triage TRI-NN: `.

- [ ] **Step 1: Write the failing tests** in `test_triage_rules.py`. A helper `mk(engine="sast", rule="CG-X-1", sev="high", conf="probable", path="app/a.py", **extra)` builds an `EngineFinding`. Name and assert each:
  - `test_test_path_non_secret_is_hidden_by_tri_01`: `app/` ok; `tests/test_a.py` with a sast finding is in `suppressed` with reason starting `triage TRI-01`, and is not in `findings`.
  - `test_secret_in_test_path_is_kept_low_priority`: engine `secrets` at `tests/x.py` is kept with `extra["triage"] == "low_priority"` and rules containing `TRI-L5`; never suppressed.
  - `test_secret_anywhere_is_never_hidden`: secrets in `docs/a.md`, `dist/app.js` and `tests/x.py` all stay in `findings`.
  - `test_not_imported_dependency_is_hidden_by_tri_02`: `engine="dependencies"`, `extra={"dep_use": "not_imported_in_scope"}` is hidden; `dev_only` and `transitive` are kept as `low_priority`; `imported` with severity high and confidence confirmed is `act_now` with `TRI-R4`.
  - `test_generated_code_is_hidden_by_tri_03`: a path under `dist/`, `node_modules/` or `__generated__/` is hidden; a path whose `files[path]` starts with `// Code generated` or contains `@generated` or `DO NOT EDIT` in the first 2,000 characters is hidden; an ordinary file is kept.
  - `test_docs_and_examples_are_hidden_by_tri_04`: `docs/a.py`, `examples/b.js` and `README.md` hidden for non-secret findings.
  - `test_reached_finding_is_never_hidden`: `extra["reachability"] = "confirmed_reachable"` in `tests/x.py` and in `docs/y.py` is kept (rule `TRI-P2`); `potentially_reachable` is not protected and is hidden.
  - `test_critical_confirmed_is_never_hidden`: severity critical, confidence confirmed, in `tests/x.py` is kept (`TRI-P3`).
  - `test_act_now_rules`: high or critical, confidence confirmed or probable, with (a) `confirmed_reachable` → `TRI-R1`; (b) a trace of 3 or more steps → `TRI-R2`; (c) a secret outside test paths → `TRI-R3`; (d) `dep_use == "imported"` → `TRI-R4`. High with none of those, and medium severity with all of them, is `review`.
  - `test_low_priority_rules`: low or informational severity; `potential` or `needs_review` confidence at medium or below; `dev_only`/`transitive`; `unreachable_in_scope` → `low_priority`. High severity with `needs_review` and no other signal is `review`.
  - `test_without_reachability_the_reach_rules_do_not_fire`: with no finding carrying `reachability`, `counts["reachability_available"] is False`, a high probable finding with a 3-step trace is still `act_now` through `TRI-R2`, and none is ever given `TRI-R1` or `TRI-L4`.
  - `test_keep_callback_overrides_a_suppression`: with `keep=lambda f: True`, a test-path finding stays, with verdict `review` or higher, and rules containing `TRI-K1`.
  - `test_verdicts_do_not_depend_on_order`: shuffle a mixed list of 40 findings with `random.Random(1)`; the (fingerprint → verdict, rules) mapping and the `counts` are identical.
  - `test_severity_is_never_changed`: severities before and after are equal.
  - `test_counts_and_by_rule_add_up`: `act_now + review + low_priority == len(findings)`, `suppressed == len(suppressed)`, and `sum(by_rule.values())` counts only suppression rules.

- [ ] **Step 2: Run** `poetry run python -I -m pytest tests/test_triage_rules.py -q -p no:cacheprovider`. Expected: FAIL (module missing).

- [ ] **Step 3: Implement** `correlate.is_secret_finding` and the renamed constants (keep `_FIXTURE_PATH` as is; add `FIXTURE_PATH = _FIXTURE_PATH` alias if needed), then `triage.py`:
  - Evaluation order per finding: (1) protection (`TRI-P1` secret, `TRI-P2` `confirmed_reachable`, `TRI-P3` critical+confirmed) → never suppressed; (2) suppression rules `TRI-01` test path (non-secret; reuse `correlate._FIXTURE_PATH`), `TRI-02` `dep_use == "not_imported_in_scope"`, `TRI-03` generated code, `TRI-04` docs/examples (`^(?:docs?|examples?|samples?)/` at any depth, or `.md` suffix); if one matches and `keep(f)` is true the finding stays with `TRI-K1`; otherwise it is suppressed; (3) ranking per the spec (act_now, then low_priority, else review) with `TRI-R1..R4`, `TRI-L1..L5`.
  - `TRI-L5` is a secret in a test path. `TRI-L4` is `unreachable_in_scope`. `TRI-L1` low/info severity. `TRI-L2` weak confidence at medium or below. `TRI-L3` `dev_only` or `transitive`.
  - Generated-code path regex: `(?:^|/)(?:dist|build|out|\.next|node_modules|__generated__)(?:/|$)`; header regex searched in `files.get(path, "")[:2000]`: `@generated|Code generated|DO NOT EDIT` (case-sensitive, bounded).
  - Sort findings by `(path, line, rule_id, fingerprint)` before deciding; return `findings` in that same order.

- [ ] **Step 4: Run the test file again.** Expected: PASS. Run `poetry run ruff check app/codeguard tests/test_triage_rules.py`; expected: no output errors.

- [ ] **Step 5: Run** `poetry run python -I -m pytest tests/test_codeguard_correlate*.py tests/test_correlate_merge.py -q -p no:cacheprovider`. Expected: PASS (the rename changed nothing).

- [ ] **Step 6: Commit** `git add backend/app/codeguard/triage.py backend/app/codeguard/correlate.py backend/tests/test_triage_rules.py` with message "Add the deterministic triage rule table".

---

### Task 2: `triage_keep` and richer `Suppressed`

**Files:**
- Modify: `backend/app/codeguard/correlate.py` (`Suppressed` gains `source: str = "ignore"`, `rule: str = ""`, `fingerprint: str = ""`)
- Modify: `backend/app/codeguard/suppressions.py` (`Loaded.keep: list[Entry]`; `load` reads `triage_keep`; `keeper(loaded) -> Callable[[EngineFinding], bool]`)
- Modify: `backend/app/codeguard/triage.py` (hidden records carry `source="triage"`, `rule="TRI-NN"`, `fingerprint`)
- Test: `backend/tests/test_triage_keep.py`

**Interfaces:**
- Consumes: Task 1's `apply(..., keep=...)`.
- Produces: `suppressions.keeper(loaded: Loaded) -> Callable[[EngineFinding], bool]` (true when any `keep` entry `matches`); the file format `{"suppressions": [...], "triage_keep": [{"fingerprint": "…"} | {"rule_id": "…", "paths": ["…"]}]}`. A `triage_keep` entry needs no reason, may carry one, and follows the same blanket-entry rule (no `*`/`**` paths, fingerprint prefix at least 12 hex characters). Existing suppression JSON without the key loads exactly as before. Unknown top-level keys are ignored with no error (as today).

- [ ] **Step 1: Write the failing tests**:
  - `test_triage_keep_by_fingerprint_and_by_rule_paths`: both forms parse and match.
  - `test_blanket_triage_keep_is_refused`: `{"rule_id": "X", "paths": ["*"]}` and a short fingerprint are ignored with a warning.
  - `test_old_files_load_unchanged`: a file with only `suppressions` gives the same `entries` and `warnings` as before and an empty `keep`.
  - `test_keep_entry_is_not_reported_stale_when_unused`: no stale warning for an unused `triage_keep` entry unless it matches nothing in a scan (a `keep` entry that matched nothing gives the same stale-style warning wording as suppressions: `triage_keep ... matched no finding`).
  - `test_triage_records_carry_source_rule_and_fingerprint`: a hidden finding's `Suppressed` has `source == "triage"`, `rule == "TRI-01"` and the finding's fingerprint; `Suppressed.__dict__` still contains `rule_id`, `path`, `line`, `reason` (the summary serialises it).
  - `test_keep_entry_keeps_a_rule_hidden_finding_visible`: end to end through `triage.apply(findings, keep=suppressions.keeper(loaded))`.

- [ ] **Step 2: Run** `poetry run python -I -m pytest tests/test_triage_keep.py -q -p no:cacheprovider`. Expected: FAIL.

- [ ] **Step 3: Implement** the three changes. `Suppressed` keeps its first four positional fields; the new fields have defaults so `Suppressed(rule_id, path, line, reason)` call sites stay valid. `load` parses `triage_keep` with the same validation helpers as `suppressions` entries (reason optional). Add `used` counting so unused keep entries produce `…triage_keep … matched no finding` from a new `suppressions.stale_keep(loaded) -> list[str]` (the engine reports them in Task 3).

- [ ] **Step 4: Run** the new file, then `poetry run python -I -m pytest tests/test_codeguard_suppress*.py -q -p no:cacheprovider`. Expected: PASS for both.

- [ ] **Step 5: Commit** "Let the suppression file keep findings that triage would hide".

---

### Task 3: Wire triage into the scan

**Files:**
- Modify: `backend/app/codeguard/engine.py` (`run_scan(..., triage: bool = True)`; `ScanResult.triage_counts`)
- Modify: `backend/app/codeguard/runner.py` (`PARAMETERS["triage"]`, `CodeGuardProfile.triage`, pass to `run_scan`; summary gets `"triage": result.triage_counts` and the engine warning)
- Modify: `backend/scripts/bench/runners.py`, `backend/scripts/codeguard_corpus_check.py` (pass `triage=False`)
- Modify: `frontend/src/api/types.ts` (suppressed items gain optional `source`, `rule`), `frontend/src/pages/CodeGuardResult.tsx` (the "Suppressed in source" heading becomes "Hidden or suppressed"; each triage item shows its rule id; a short note says a rescan with triage off restores the list)
- Test: `backend/tests/test_triage_wiring.py`; extend `frontend/src/test/codeguard.test.tsx` with one case

**Interfaces:**
- Consumes: `triage.apply`, `suppressions.load/keeper/stale_keep`, `intel_build` results (`extra["reachability"]`).
- Produces: `ScanResult.triage_counts: dict[str, Any]` (empty when triage is off); with triage on, `res.findings` excludes hidden findings and `res.suppressed` includes them after the inline and file suppressions; an engine warning line `triage: N hidden (TRI-01: a, TRI-02: b), act_now x, review y, low_priority z`, and when `intelligence` is false or `intel_error` is set, an extra line `triage ran without reachability`.

- [ ] **Step 1: Write the failing tests** (`test_triage_wiring.py`, tmp_path repos written with a small `write` helper like `test_codeguard_engine.py`):
  - `test_scan_hides_test_path_findings_and_counts_them`: a repo with the same `eval(request.args["x"])` bug in `app/v.py` and `tests/test_v.py`: the first is kept, the second is in `res.suppressed` with `source == "triage"`, and `res.triage_counts["suppressed"] >= 1`.
  - `test_triage_false_reproduces_the_old_result`: `run_scan(..., triage=False)` gives findings equal (fingerprints, in order) to the findings plus triage-hidden ones from the triage-on scan, no `triage` key in any `extra`, and `triage_counts == {}`.
  - `test_secret_in_tests_stays_visible_through_a_real_scan`: a `tests/conf.py` with a realistic AWS-style key (use the secret-pattern fixture already used in `tests/test_codeguard_secrets*.py`) is in `res.findings` with `extra["triage"] == "low_priority"`.
  - `test_without_intelligence_a_warning_says_reachability_was_missing`: `run_scan(..., intelligence=False)` → some status warning contains `triage ran without reachability`.
  - `test_suppression_file_keep_entry_restores_a_finding`: write `.codeguard-suppressions.json` with a `triage_keep` fingerprint taken from a first scan; the second scan keeps the finding.
  - `test_runner_parameter_triage`: `validate_parameters({"triage": False}, policy)` gives no error; `CodeGuardProfile(triage=False).triage is False`; a non-bool is rejected like the other bool parameters.
  - `test_ci_gate_ignores_hidden_findings`: `ci.run(...)`'s findings list contains no triage-hidden fingerprint (use the existing CI entry point in `app/codeguard/ci/__init__.py`).
  - Frontend: render the result page with `suppressed: [{rule_id:"CG-X", path:"tests/a.py", line:3, reason:"triage TRI-01: test path", source:"triage", rule:"TRI-01"}]` and assert the text `TRI-01` and the heading `Hidden or suppressed (1)` are present.

- [ ] **Step 2: Run** the backend file and `cd ../frontend && npx vitest run src/test/codeguard.test.tsx`. Expected: FAIL.

- [ ] **Step 3: Implement.** In `run_scan`, after the intelligence block and before the SBOM block: build `files = {sf.path: sf.text[:2000] for sf in ctx.all_files()}`, call `triage.apply(res.findings, files=files, keep=suppressions.keeper(sup))` (reuse the `sup` loaded earlier), set `res.findings`, extend `res.suppressed`, set `res.triage_counts`, append the warning lines (and `suppressions.stale_keep` lines) to the first status. Triage is skipped when the `triage` argument is false. In the runner add the parameter next to `intelligence`; put `result.triage_counts` in the summary dict. Bench runner and corpus script pass `triage=False`.

- [ ] **Step 4: Run** the backend tests, the frontend test, then `poetry run python -I -m pytest tests/test_codeguard_engine.py tests/test_codeguard_runner*.py tests/test_codeguard_ci*.py -q -p no:cacheprovider` (existing tests that assumed a finding in a `tests/` or `docs/` path now see triage; where a test truly needs the old behaviour, pass `triage=False` in that test and say so in the commit message). Expected: PASS. `poetry run ruff check .` exits 0.

- [ ] **Step 5: Commit** "Run triage in the scan and show hidden findings on the result page".

---

### Task 4: Benchmark dataset, gates and docs

**Files:**
- Modify: `backend/scripts/bench/datasets.py` (`seed_triage_repo(dest, seed=1) -> tuple[list[tuple[str, int]], list[tuple[str, int]]]`, returns `(true_findings, noise)` as `(path, line)` lists; constants `TRIAGE_TRUE = 24`, `TRIAGE_NOISE = 20`)
- Create: `backend/tests/test_phase6_gates.py`
- Create: `docs/TRIAGE.md`; Modify: `docs/LIMITATIONS.md` (new section), `docs/IMPLEMENTATION_STATUS.md`, `docs/BENCHMARK.md`, `docs/REACHABILITY.md` (triage now exists), `TBD_DECISIONS.md` (TBD-143 to TBD-145: verdict model and rule table; hidden findings reuse the suppressed list and do not fail the CI gate; secrets are never hidden)
- Test: `backend/tests/test_phase6_docs.py` (asserts `docs/TRIAGE.md` names every `triage.RULES` id, and the three TBD ids exist)

**Interfaces:**
- Consumes: `engine.run_scan(root, [...], triage=...)`, `triage.RULES`.
- Produces: the dataset, seeded and deterministic for a seed (`random.Random(seed)` varies names and line positions only; the set of cases is fixed). True findings cover every protection and ranking branch (secrets in tests/docs/dist, a `confirmed_reachable` route finding inside `tests/`, critical confirmed in `docs/`, imported dependency, multi-step taint, plain app-code findings). Noise covers each suppression rule (test-path finding, not-imported dependency, generated file with a header, `dist/` bundle, `docs/` and `examples/` sources) with several files each.

- [ ] **Step 1: Write the failing gate tests** in `test_phase6_gates.py` (not slow unless the run exceeds 60 s; mark slow if it does):
  - `test_no_true_finding_is_hidden[seed 1,2]`: scan with `triage=True`; every `(path, line)` of the true list is matched by a finding in `res.findings` (match by path and `abs(line - k) <= 2`, as the bench scorer does).
  - `test_most_noise_is_hidden[seed 1,2]`: at least 90% of the noise list is absent from `res.findings` and present in `res.suppressed`.
  - `test_act_now_precision_and_recall`: of the true findings planted to be `act_now`, recall is at least 0.9; of the findings with verdict `act_now`, at least 0.9 are in that planted set.
  - `test_verdicts_are_the_same_for_shuffled_input`: call `triage.apply` on the scan's findings and on a shuffled copy (`random.Random(3)`); mappings equal.
  - `test_triage_off_is_the_pre_triage_result`: `triage=False` findings equal triage-on findings plus triage-hidden findings (fingerprint sets), for the seeded repo and for `seed_rules_repo`'s output.
  - `test_no_network_during_a_triage_run`: patch `socket.socket.connect` to raise (same pattern as `test_ruleengine_gates.py`) and scan.
  - `test_recorded_baseline_rows_are_untouched`: the rows of `tests/bench_baseline.json` before this phase (read the file, assert the same keys and the values recorded for `seeded-rules`, `seeded-crossfn`, `seeded-deps`) are unchanged; no new baseline row is added (the triage gates are asserted here, not recorded).

- [ ] **Step 2: Run** `poetry run python -I -m pytest tests/test_phase6_gates.py tests/test_phase6_docs.py -q -p no:cacheprovider`. Expected: FAIL.

- [ ] **Step 3: Implement** `seed_triage_repo`, `docs/TRIAGE.md` (the rule table with ids, the precedence order, the overrides, how to turn triage off, limits: hidden findings need a rescan to be restored in full, ranks are rule-based not exploit-likelihood), and the other doc edits. Tune only the dataset and the documentation if a gate fails because of the dataset; if a rule hides a true finding, fix the rule (and add its case to `test_triage_rules.py`) rather than the dataset.

- [ ] **Step 4: Run** the new tests, then the whole suite once in the background: `poetry run python -I -m pytest -m "not slow" -q -p no:cacheprovider` (about 15 to 30 minutes), and `poetry run ruff check .`. Expected: all pass. Also run `cd ../frontend && npx vitest run` and `npx tsc --noEmit`; expected: pass.

- [ ] **Step 5: Commit** "Add the Phase 6 triage benchmark, gates and documentation".

---

## Closing checks

- `docs/TRIAGE.md` lists every rule in `triage.RULES` (Task 4's docs test).
- The 49-corpus check is not runnable locally (`CODEGUARD_CORPORA` absent); say so in the final message.
- The final message lists every ledger `Ruling:` and every deferred minor, names the branch, and presents the three-option menu from `superpowers:finishing-a-development-branch`.
