# Phase 0: Head-to-Head Benchmark Harness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One command that scans the same datasets with Kavach and, when installed, with Semgrep, Trivy and Gitleaks, and prints a scoreboard of recall, precision, noise and time per area (SAST, SCA, secrets).

**Architecture:** A standalone package `backend/scripts/bench/` (not imported by the app). Every tool's output is normalised into one `BenchFinding`. Scoring compares findings with a hand-written answer key (`must_find` style, as the existing corpus check does) and, separately, tools with each other. Reference tools are optional subprocesses: a missing tool shows `n/a`, never a failure. They run only inside the benchmark, never in the product.

**Tech Stack:** Python 3.12+, stdlib only (dataclasses, json, subprocess, argparse), pytest, ruff (line length 100, see `backend/pyproject.toml`).

**Spec:** The roadmap agreed in conversation, Phase 0: "Extend `codeguard_corpus_check.py` into a head-to-head harness; datasets for SAST, SCA, secrets; scoreboard with recall, precision, findings per KLOC, scan time, and a 'findings you have that they don't' list. Exit gate: a one-command scoreboard, baseline numbers recorded."

## Global Constraints

- No third-party services: the harness makes no network calls at all. Reference tools are dev-time comparison aids, optional, run with telemetry and registry access off, and use only rule packs and databases the operator has already placed on disk (`--rules-dir`, `--trivy-cache`). Nothing is downloaded by the harness.
- Reference tools (`semgrep`, `trivy`, `gitleaks`) are invoked only from `scripts/bench/runners.py`, as argv lists with `shell=False`. Nothing under `backend/app/` may import or call them.
- A missing reference tool is `available() == False` and renders as `n/a`. It is never an error and never scored as zero.
- Scanned corpora are data: never built or executed (same rule as `codeguard_corpus_check.py`).
- Existing `scripts/codeguard_corpus_check.py` and its tests must keep passing unchanged.
- Python 3.12+, type-annotated, `ruff check` clean at line length 100.
- Match tolerance for a line number is 3 lines, same as the existing `must_find` check.
- Secret values in reports are redacted to the first 4 characters plus `…`.
- One commit per task. Push only when asked.

## Review Focus

- Empty tool output (`""`, `[]`, `{"results": []}`) loads as zero findings, never an exception.
- Malformed or truncated JSON from a tool raises `BenchInputError` naming the tool, and the harness continues with that tool marked `failed`.
- A tool that exits non-zero but wrote valid findings (Gitleaks exits 1 when it finds leaks) still counts as a successful run.
- Windows paths (`a\b.py`) and POSIX paths compare equal after normalisation, and `./` prefixes and absolute prefixes under the scan root are stripped.
- Division by zero: precision with zero reported findings and recall with an empty answer key both report `None`, rendered `n/a`, not `0%` or a crash.
- A secret finding's raw value never appears in the JSON or Markdown scoreboard.

---

## File Structure

- Create `backend/scripts/bench/__init__.py` — package marker.
- Create `backend/scripts/bench/model.py` — `BenchFinding`, `AnswerItem`, `BenchInputError`, `normalize_path`.
- Create `backend/scripts/bench/loaders.py` — one loader per tool output format.
- Create `backend/scripts/bench/score.py` — matching, recall/precision, head-to-head overlap.
- Create `backend/scripts/bench/datasets.py` — dataset manifest, answer-key loading, seeded-secrets generator.
- Create `backend/scripts/bench/runners.py` — run Kavach and the reference tools on a root.
- Create `backend/scripts/bench/report.py` — scoreboard to Markdown and JSON.
- Create `backend/scripts/bench.py` — CLI entry point.
- Create `backend/tests/bench_data/` — tiny fixtures: sample outputs of each tool and a mini answer key.
- Create `backend/tests/test_bench_*.py` — one test file per module.
- Create `docs/BENCHMARK.md` — how to run it, how to add a dataset.

---

### Task 1: Normalised model and tool-output loaders

**Files:**
- Create: `backend/scripts/bench/__init__.py`, `model.py`, `loaders.py`
- Create: `backend/tests/bench_data/semgrep.json`, `trivy.json`, `gitleaks.json`, `kavach.json` (each a 2–3 finding sample; include one `{}`-style empty sample inline in tests)
- Test: `backend/tests/test_bench_loaders.py`

**Interfaces:**
- Produces (`model.py`):
  - `Area = Literal["sast", "sca", "secrets"]`
  - `@dataclass(frozen=True) class BenchFinding: tool: str; area: Area; path: str; line: int; rule: str; vuln_class: str; package: str = ""; version: str = ""; advisory: str = ""; secret_preview: str = ""`
  - `@dataclass(frozen=True) class AnswerItem: area: Area; path: str; line: int; vuln_class: str; package: str = ""; advisory: str = ""`
  - `class BenchInputError(ValueError)`
  - `normalize_path(path: str, root: str = "") -> str` — backslashes to `/`, strips `root` prefix and leading `./`, lower-case not applied.
  - `redact(secret: str) -> str` — first 4 chars + `…`; empty string stays empty.
- Produces (`loaders.py`): `load_semgrep(text: str, root: str = "") -> list[BenchFinding]`, `load_trivy(text, root="")`, `load_gitleaks(text, root="")`, `load_kavach(text, root="")`; each takes raw JSON text. `vuln_class` is a lower-case CWE id such as `"cwe-89"` when the source gives one, else the tool's rule family.

- [ ] **Step 1: Write failing tests** in `test_bench_loaders.py`:
  - `test_semgrep_maps_path_line_rule_and_cwe`: loading `semgrep.json` yields a finding with `area == "sast"`, `path == "app/db.py"`, `line == 12`, `vuln_class == "cwe-89"`.
  - `test_trivy_maps_package_version_and_advisory`: `area == "sca"`, `package`, `version`, `advisory == "CVE-…"` from the fixture, `path` is the lockfile.
  - `test_gitleaks_redacts_secret`: `secret_preview` has length 5 and ends with `…`; `"AKIA" in preview` only if the fixture secret starts that way; the full secret string is nowhere in `repr(finding)`.
  - `test_empty_outputs_load_as_no_findings`: parametrised over each loader with `""`, `"[]"`, `"{}"`, `'{"results": []}'`, `'{"Results": []}'`; all return `[]`.
  - `test_malformed_json_raises_named_error`: `pytest.raises(BenchInputError, match="semgrep")` for `'{"results": ['`.
  - `test_normalize_path_handles_windows_and_root`: `normalize_path("C:\\r\\src\\a.py", "C:\\r") == "src/a.py"`; `normalize_path("./src/a.py") == "src/a.py"`.
- [ ] **Step 2: Run** `cd backend && python -I -m pytest tests/test_bench_loaders.py -q`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `model.py` and the four loaders. Semgrep: `results[].check_id, path, start.line, extra.metadata.cwe` (a list of strings like `"CWE-89: …"`, take the first number). Trivy: `Results[].Vulnerabilities[]` with `PkgName, InstalledVersion, VulnerabilityID`, path from `Results[].Target`. Gitleaks: top-level list, fields `File, StartLine, RuleID, Secret`. Kavach: the existing finding JSON (`rule_id, path, line`, `vuln_class` from the finding's extra data when present, else the rule id).
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git add backend/scripts/bench backend/tests/bench_data backend/tests/test_bench_loaders.py && git commit -m "Add benchmark finding model and tool-output loaders"`.

---

### Task 2: Matching and scoring

**Files:**
- Create: `backend/scripts/bench/score.py`
- Test: `backend/tests/test_bench_score.py`

**Interfaces:**
- Consumes: `BenchFinding`, `AnswerItem` from Task 1.
- Produces:
  - `matches(f: BenchFinding, a: AnswerItem, tolerance: int = 3) -> bool` — same `area`, same normalised `path` (an answer path matches when it is a suffix of the finding path), `abs(line diff) <= tolerance` (answer `line == 0` means any line), same `vuln_class` (for `sca`: same `package` and, when the answer has one, same `advisory`).
  - `@dataclass(frozen=True) class Score: tool: str; area: Area; true_positives: int; answer_total: int; reported: int; recall: float | None; precision: float | None; per_kloc: float | None`
  - `score(tool: str, area: Area, found: list[BenchFinding], key: list[AnswerItem], kloc: float) -> Score` — `reported` counts findings of that area only; `precision = tp / reported` where `tp` counts findings that match any key item; each key item counts once toward `true_positives` (recall numerator).
  - `head_to_head(ours: list[BenchFinding], theirs: list[BenchFinding]) -> tuple[list[BenchFinding], list[BenchFinding]]` — `(only_ours, only_theirs)` using `matches`-style location equality (same path, line within 3, same area) without needing an answer key.

- [ ] **Step 1: Write failing tests** in `test_bench_score.py`:
  - `test_recall_and_precision_basic`: key of 4 items, tool reports 5 findings, 3 match distinct items → `recall == 0.75`, `precision == 0.6`.
  - `test_duplicate_findings_count_key_item_once`: two findings on the same key item → `true_positives == 1`.
  - `test_line_tolerance_boundary`: line diff 3 matches, diff 4 does not.
  - `test_zero_reported_gives_none_precision` and `test_empty_key_gives_none_recall`: values are `None`.
  - `test_sca_requires_same_package_and_advisory`.
  - `test_path_suffix_match_with_windows_separators`.
  - `test_head_to_head_lists_unique_findings`: `only_ours` contains the finding the other tool lacks.
  - `test_per_kloc`: 10 findings, `kloc=2.0` → `5.0`; `kloc=0` → `None`.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_bench_score.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** the four names above. Keep matching in one function so `score` and `head_to_head` share it.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Add benchmark matching and scoring"` (with the two files).

---

### Task 3: Datasets and answer keys

**Files:**
- Create: `backend/scripts/bench/datasets.py`
- Create: `backend/tests/bench_data/mini_key.json`, `backend/tests/bench_data/datasets.json` (manifest with one tiny entry per area)
- Create: `backend/tests/codeguard_corpus/bench_keys/` (empty dir with `.gitkeep`; real keys are added per dataset later)
- Test: `backend/tests/test_bench_datasets.py`

**Interfaces:**
- Consumes: `AnswerItem`, `Area`.
- Produces:
  - `@dataclass(frozen=True) class Dataset: name: str; area: Area; root: Path; key: list[AnswerItem]; kloc: float`
  - `load_datasets(manifest: Path, corpora_dir: Path) -> list[Dataset]` — manifest entries: `{"name", "area", "path" (relative to corpora_dir), "key" (relative to the manifest)}`; an entry whose `path` does not exist is skipped and reported by name through the returned second value: `tuple[list[Dataset], list[str]]`.
  - `count_kloc(root: Path) -> float` — non-blank lines in source files (by extension list) divided by 1000, skipping `node_modules`, `.git`, `vendor`.
  - `seed_secrets_repo(dest: Path, seed: int = 1) -> list[AnswerItem]` — writes a deterministic repo with planted fake secrets (at least 10 providers: AWS, GitHub, Slack, Stripe, Google API key, JWT, private key block, generic password, Twilio, SendGrid) and decoys (placeholder strings like `AKIAXXXXXXXXXXXXXXXX`, `example`, hashes, UUIDs), and returns the answer key for the planted ones only. All secrets are synthetic and syntactically valid-looking, never real.

- [ ] **Step 1: Write failing tests** in `test_bench_datasets.py`:
  - `test_missing_dataset_path_is_skipped_and_named`.
  - `test_key_file_loads_into_answer_items`.
  - `test_count_kloc_skips_vendored_dirs`: create `node_modules/x.js` with 1000 lines and `a.py` with 100 → `0.1`.
  - `test_seeded_repo_is_deterministic`: two runs with the same seed produce identical file contents and keys.
  - `test_seeded_repo_has_planted_and_decoys`: key length ≥ 10; every key item's file contains a line at `line ± 0`; at least 5 decoy lines exist that are not in the key.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_bench_datasets.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** the three functions. Generate planted secrets from a seeded `random.Random(seed)` using provider-shaped templates; write them to varied file types (`.env`, `.py`, `.yml`, `.js`) so path handling is exercised.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Add benchmark datasets, answer keys and seeded secrets repo"`.

---

### Task 4: Runners for Kavach and the reference tools

**Files:**
- Create: `backend/scripts/bench/runners.py`
- Test: `backend/tests/test_bench_runners.py`

**Interfaces:**
- Consumes: loaders from Task 1.
- Produces:
  - `@dataclass(frozen=True) class RunResult: tool: str; status: Literal["ok", "unavailable", "failed", "timeout"]; findings: list[BenchFinding]; seconds: float; version: str = ""; detail: str = ""`
  - `available(tool: str) -> bool` — `shutil.which` for the three references; always `True` for `"kavach"`.
  - `run_tool(tool: str, area: Area, root: Path, timeout: int = 900) -> RunResult` — builds the argv, runs it with `subprocess.run(argv, capture_output=True, text=True, timeout=timeout, shell=False)`, loads the output with the Task 1 loader, records `seconds`, and the tool's `--version` output.
  - `build_argv(tool: str, area: Area, root: Path, out_file: Path | None) -> list[str] | None` — `None` when the tool does not cover that area (Gitleaks only `secrets`, Trivy only `sca`, Semgrep only `sast`). Semgrep: `["semgrep", "scan", "--config", str(rules_dir), "--json", "--metrics=off", "--disable-version-check", str(root)]` (local rule files only; `p/...` registry names are rejected because they fetch from the network). Trivy: `["trivy", "fs", "--scanners", "vuln", "--format", "json", "--skip-db-update", "--offline-scan", "--cache-dir", str(cache), str(root)]`; with no local database present the run is `unavailable`, never a download. `build_argv` therefore takes `rules_dir: Path | None` and `cache_dir: Path | None`, and returns `None` when the tool needs one and it is missing. Gitleaks: `["gitleaks", "detect", "--source", str(root), "--no-git", "--report-format", "json", "--report-path", str(out_file), "--exit-code", "0"]`. Kavach: run the existing engine in-process via `app.codeguard.engine.run_scan` (as `scan_corpus` does) and map results to `BenchFinding`.

- [ ] **Step 1: Write failing tests** in `test_bench_runners.py`, using `monkeypatch` on `shutil.which` and `subprocess.run` (no real tool needed):
  - `test_unavailable_tool_is_not_an_error`: `which` returns `None` → `status == "unavailable"`, `findings == []`.
  - `test_nonzero_exit_with_valid_json_is_ok`: fake run returns `returncode=1` and the gitleaks fixture text → `status == "ok"`, 2+ findings.
  - `test_nonzero_exit_without_output_is_failed`: `returncode=2`, empty stdout, stderr `"boom"` → `status == "failed"`, `"boom" in detail`.
  - `test_timeout_is_reported`: fake run raises `subprocess.TimeoutExpired` → `status == "timeout"`.
  - `test_malformed_output_marks_failed`: invalid JSON → `status == "failed"`, no exception escapes.
  - `test_build_argv_never_uses_shell_strings`: every returned argv is a `list[str]` and contains no element with a space-joined command.
  - `test_tool_area_coverage`: `build_argv("gitleaks", "sast", Path("."), None) is None`.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_bench_runners.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `available`, `build_argv`, `run_tool`. Gitleaks writes its report to a temp file, so read it from `out_file`; Semgrep and Trivy write JSON to stdout. Treat "returncode != 0 and the output parses and is non-empty" as success.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Add benchmark runners for Kavach, Semgrep, Trivy and Gitleaks"`.

---

### Task 5: Scoreboard, CLI and baseline

**Files:**
- Create: `backend/scripts/bench/report.py`, `backend/scripts/bench.py`, `docs/BENCHMARK.md`
- Create: `backend/tests/bench_data/expected_scoreboard.md` (golden file)
- Test: `backend/tests/test_bench_report.py`

**Interfaces:**
- Consumes: `Score`, `RunResult`, `Dataset`, `head_to_head`.
- Produces:
  - `render_markdown(rows: list[Score], unavailable: list[str], unique: dict[str, tuple[int, int]]) -> str` — one table per area: columns `Tool | Recall | Precision | Findings/KLOC | Seconds`; `None` renders `n/a`; percentages with one decimal; below each table a line `Only Kavach: N · Only <tool>: M`; tools in `unavailable` listed as `not installed: trivy, gitleaks`.
  - `render_json(rows, runs) -> dict` — stable key order, contains no `secret_preview` field values beyond the redacted form.
  - CLI `python -I scripts/bench.py --corpora DIR [--areas sast,sca,secrets] [--tools kavach,semgrep,trivy,gitleaks] [--seed-secrets] [--out DIR] [--update-baseline]`. Writes `scoreboard.md` and `scoreboard.json` into `--out` (default `backend/tests/bench_data/out`, git-ignored). `--update-baseline` writes `backend/tests/bench_baseline.json` (Kavach rows only). Exit code 0 always when the harness itself ran; 2 for a usage error.

- [ ] **Step 1: Write failing tests** in `test_bench_report.py`:
  - `test_markdown_matches_golden_file`: fixed `Score` rows → output equals `expected_scoreboard.md`.
  - `test_none_metrics_render_na`.
  - `test_unavailable_tools_are_listed_not_scored`.
  - `test_json_never_contains_raw_secret`: build a finding whose secret is `"sk_live_ABCDEFGH12345678"`, render JSON, assert the string does not occur.
  - `test_cli_runs_end_to_end_on_mini_dataset`: call `main(["--corpora", tmp, "--tools", "kavach", "--areas", "secrets", "--seed-secrets", "--out", out])`; both output files exist and the Markdown contains a `Recall` header.
  - `test_cli_rejects_unknown_tool`: exit code 2.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_bench_report.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `report.py` and `bench.py`. The CLI flow: load datasets, run each requested tool per area and dataset, score each against that dataset's key, compute `head_to_head` between Kavach and each other available tool, render and write the files.
- [ ] **Step 4: Run** the new tests, then once at the end of the task the whole suite and the existing corpus check: `python -I -m pytest -q` and `ruff check .`. Expected: all PASS, no ruff errors.
- [ ] **Step 5: Record the baseline.** Run `python -I scripts/bench.py --corpora <corpora dir> --seed-secrets --update-baseline`. Paste the resulting Kavach numbers and the date into `docs/BENCHMARK.md` under "Baseline". If Trivy or Gitleaks are not installed, the file says so; do not invent their numbers.
- [ ] **Step 6: Commit** `git commit -m "Add benchmark scoreboard, CLI and recorded baseline"`.

---

## Exit gate (Phase 0)

`python -I scripts/bench.py --corpora <dir> --seed-secrets` prints a scoreboard for all three areas on one machine, Kavach baseline numbers are recorded in `docs/BENCHMARK.md` and `tests/bench_baseline.json`, and the full test suite plus `ruff check` pass.

## Out of scope (later phases)

Building the SCA and SAST answer keys for the real corpora is incremental work started here and finished in Phases 1–4. This phase delivers the harness, the seeded secrets dataset and the tiny fixtures, so every later phase has a number to improve.

## Self-review notes

- Spec coverage: model and loaders (T1), recall/precision/KLOC/unique-findings (T2), SAST/SCA/secrets datasets (T3; the SCA and SAST keys start as manifest entries plus the loader), reference-tool runs (T4), scoreboard, one command and baseline (T5).
- Names are consistent across tasks: `BenchFinding`, `AnswerItem`, `Score`, `RunResult`, `Dataset`, `head_to_head`, `run_tool`.
- Review Focus lines each have a test: empty output (T1), malformed JSON (T1, T4), non-zero exit with output (T4), path forms (T1, T2), `None` metrics (T2, T5), secret redaction (T1, T5).
