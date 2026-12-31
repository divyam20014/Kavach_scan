# Adoption Kit (Phase 7) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A `kavach` command (`scan`, `init`, `rules`, `doctor`) with a repo config file, offline dependency scanning, changed-file scanning for hooks, CI and pre-commit templates, and a build script for an offline install bundle.

**Architecture:** `kavach scan` is a thin front end on `codeguard.ci.run`; `ci.run` gains `advisories` and `only_paths`. Config parsing, changed-file discovery, templates and the bundle builder are small modules under `backend/app/kavach/` and `backend/scripts/`. `python -m app codeguard-ci` keeps working and shares the same `ci.run`.

**Tech Stack:** Python 3.12+ stdlib (`argparse`, `json`, `subprocess` for git and pip only, `zipfile`, `hashlib`), existing `AdvisoryStore`, pytest, ruff.

**Spec:** `docs/superpowers/specs/2027-01-01-adoption-kit-design.md`

## Global Constraints

- No network anywhere in the command or the build script, no telemetry, no update check. The bundle script never downloads.
- No change to any finding, fingerprint, rule or engine behaviour. Same options give the same findings as `codeguard-ci`.
- Exit codes are those of `codeguard-ci`: 0 gate passed, 1 gate failed, 2 usage or config error, 3 scan incomplete. `doctor`: 0 good, 1 problem.
- Config is read with `json.loads` only; at most 64 KiB; unknown keys, wrong types, malformed JSON are exit 2.
- A secret value never appears in any output; the summary prints counts and rule ids.
- Run from `backend/` with `poetry run`. Tests: `poetry run python -I -m pytest ... -p no:cacheprovider`. `poetry run ruff check .` must exit 0 (line length 100 for new files).
- Do not commit `semgrep-results.json` or `.superpowers/`. Do not push or merge.
- Many repo files use CRLF; edit with exact-once replacement and keep each file's line endings.

## Review Focus

1. A filtered run (`--staged`, `--changed-since`) must never write or compare a baseline built from a subset. Pinned in Task 2.
2. A config that weakens the gate must say so; a weaker flag beats config silently otherwise. Task 1.
3. A config path that escapes the scan root through `..` or a symlink must be refused. Task 1.
4. `init` must never overwrite an existing file, and the files it writes must load or parse cleanly. Task 3.
5. The bundle must fail at build time, not on the target machine, when a wheel is missing. Task 4.

---

### Task 1: Config module and the `ci.run` extensions

**Files:**
- Create: `backend/app/kavach/__init__.py` (empty docstring module), `backend/app/kavach/config.py`
- Modify: `backend/app/codeguard/ci/__init__.py` (`run(..., advisories: Any = None, only_paths: frozenset[str] | None = None)`)
- Test: `backend/tests/test_kavach_config.py`, `backend/tests/test_kavach_ci_params.py`

**Interfaces:**
- Produces:
  - `config.FILE_NAME = ".kavach.json"`, `config.MAX_BYTES = 65536`, `config.KEYS` (the allowed keys and their types: `fail_on` str, `min_confidence` str, `engines` list[str], `exclude` list[str], `allow_incomplete` bool, `triage` bool, `baseline` str, `advisory_data_dir` str, `sarif` str, `markdown` str, `json` str).
  - `class ConfigError(Exception)`.
  - `config.load(root: Path, explicit: Path | None = None) -> dict[str, Any]`: returns `{}` when no file; raises `ConfigError` (message names the key or reason) for: oversize, malformed JSON, not an object, unknown key, wrong type, a `fail_on` or `min_confidence` that is not a known level, a relative path value that resolves (symlinks included) outside `root`. Absolute paths are accepted.
  - `config.weakening(opts: dict[str, Any]) -> list[str]`: notices, against built-in defaults, for: `fail_on` above `high` (i.e. `critical`), an `engines` list that is a proper subset of `engine.DEFAULT_ENGINES`, `allow_incomplete` true, and a non-empty `exclude` (`"N path prefix(es) excluded"`). Nothing for `min_confidence`, `triage: false` or a missing baseline.
  - `ci.run(..., advisories=None, only_paths=None)`: `advisories` is passed to `engine.run_scan(advisories=...)`; when it is `None` the caveat for the skipped dependency engine is unchanged. When `only_paths` is given, `result.findings` is replaced by the findings whose `path` is in the set (before evidence, gate, SARIF, markdown, baseline) and a caveat `limited to N changed file(s)` is added; `completeness` is unaffected. `ci.run` raises `CiError` when `only_paths` is given together with a baseline write is not its concern (the CLI refuses that, Task 2). The skipped-dependency caveat text becomes `... (pass --advisory-data-dir to scan dependencies)` only for the CLI: add a keyword `dependency_hint: str = ""` appended to the caveat when non-empty.

- [ ] **Step 1: Write the failing tests.**
  `test_kavach_config.py`: `test_missing_file_gives_empty_config`; `test_valid_config_loads` (all keys); `test_unknown_key_is_an_error`; `test_wrong_type_is_an_error` (`fail_on: 3`, `engines: "sast"`, `triage: "no"`); `test_unknown_level_is_an_error` (`fail_on: "urgent"`); `test_oversize_and_malformed_and_non_object_are_errors`; `test_relative_path_escaping_the_root_is_refused` (`"baseline": "../b.json"` and a symlink inside the root pointing outside; skip the symlink case with `pytest.skip` when `os.symlink` raises `OSError`); `test_absolute_paths_are_accepted`; `test_explicit_config_file_is_used`; `test_weakening_notices` (each listed case, and the cases that give none).
  `test_kavach_ci_params.py` (tmp repo with an injection bug in `app/a.py` and another in `app/b.py`, engines `("injection",)`, `context={}`): `test_only_paths_limits_findings_and_says_so` (`only_paths=frozenset({"app/a.py"})` gives findings only from `a.py` and a caveat containing `limited to 1 changed file`); `test_only_paths_leaves_completeness_alone`; `test_default_behaviour_is_unchanged` (no new params, same findings as before); `test_advisories_none_keeps_the_caveat` and `test_dependency_hint_is_appended` (use `engines=("dependencies",)` on a repo with a `requirements.txt`; the status is `skipped` and the caveat ends with the hint).

- [ ] **Step 2: Run** `poetry run python -I -m pytest tests/test_kavach_config.py tests/test_kavach_ci_params.py -q -p no:cacheprovider`. Expected: FAIL.

- [ ] **Step 3: Implement** `config.py` and the `ci.run` parameters as specified. Path containment: `Path(value)` relative, `(root / value).resolve()` must be `root.resolve()` or inside it (`relative_to`), else `ConfigError`.

- [ ] **Step 4: Run** the two test files and `poetry run python -I -m pytest tests/test_codeguard_ci.py -q -p no:cacheprovider`; expected: PASS. `poetry run ruff check .`; expected exit 0.

- [ ] **Step 5: Commit** "Add the kavach config module and the ci.run extensions".

---

### Task 2: `kavach scan` and changed-file discovery

**Files:**
- Create: `backend/app/kavach/changed.py`, `backend/app/kavach_cli.py`
- Modify: `backend/pyproject.toml` (`[project.scripts] kavach = "app.kavach_cli:main"`)
- Test: `backend/tests/test_kavach_scan.py`, `backend/tests/test_kavach_changed.py`

**Interfaces:**
- Consumes: Task 1's `config.load/weakening`, `ci.run(advisories=, only_paths=, dependency_hint=)`, `AdvisoryStore`.
- Produces:
  - `changed.GitError(Exception)`; `changed.staged(root: Path) -> frozenset[str]` (`git diff --cached --name-only --diff-filter=ACMR`); `changed.since(root: Path, ref: str) -> frozenset[str]` (committed changes since the merge base with `ref`, `git diff --name-only --diff-filter=ACMR <merge-base>`, which includes unstaged tracked changes, plus `git ls-files --others --exclude-standard`). Paths are POSIX, relative to `root`, and only files that exist. Git runs with `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`, `core.hooksPath=/nonexistent` and `core.fsmonitor=false` via `-c`, cwd `root`, timeout 30 s, no shell. Missing git, not a repository, a bad `ref` (must match `^[A-Za-z0-9._/~^@{}-]{1,200}$` and not start with `-`) all raise `GitError`.
  - `kavach_cli.main(argv: list[str] | None = None) -> int`; `kavach_cli.build_parser() -> argparse.ArgumentParser`; subcommands `scan`, `init`, `rules`, `doctor` (the last three arrive in Task 3; `main` returns 2 with `error: not implemented` for them until then, so Task 2 tests only touch `scan` and `--version`).
  - `kavach scan [PATH]` options: those of `codeguard-ci` plus `--config`, `--advisory-data-dir`, `--staged`, `--changed-since REF`, `--quiet`. Precedence flag > config > default. Output paths (`--sarif` etc.) from config are resolved against the root when relative.
  - `kavach --version` prints `kavach <app.__version__> (rule catalog <CATALOG_VERSION>)`.

- [ ] **Step 1: Write the failing tests.**
  `test_kavach_changed.py` (tmp git repo created with `subprocess` and `git init`, `-c user.email=t@t -c user.name=t commit`; skip the module when `shutil.which("git")` is None): `test_staged_lists_added_and_modified_not_deleted`; `test_since_includes_committed_unstaged_and_untracked`; `test_gitignored_files_are_left_out`; `test_not_a_repository_raises`; `test_bad_ref_raises` (`"--output=x"`, `"a b"`, empty); `test_missing_git_raises` (monkeypatch `shutil.which`/`subprocess` so git is absent).
  `test_kavach_scan.py` (tmp repos, `main([...])` returning ints, capture with `capsys`): 
  - `test_scan_matches_codeguard_ci` (same repo, `main(["scan", path, "--engines", "injection", "--json", a])` and `app.__main__.main(["codeguard-ci", path, "--engines", "injection", "--json", b])`: same exit code, same list of finding fingerprints).
  - `test_config_supplies_defaults_and_flag_overrides_it` (config `fail_on: "critical"` so a high finding passes; `--fail-on high` fails it).
  - `test_bad_config_exits_2_with_message`.
  - `test_weakening_notice_is_printed` (config `exclude: ["x/"]` and `fail_on: "critical"` print two notices; defaults print none).
  - `test_summary_has_counts_gate_and_hidden_by_triage` (a repo with a test-path bug: output mentions `hidden by triage`).
  - `test_quiet_prints_only_the_verdict_line`.
  - `test_advisory_data_dir_scans_dependencies` (reuse `seed_dependency_use_repo` and the snapshot helper pattern from `tests/test_phase5_gates.py::_snapshot_store`; with `--advisory-data-dir <data dir>` and `--engines dependencies` the JSON output contains dependency findings; without it the caveat contains `--advisory-data-dir`).
  - `test_staged_limits_findings_to_staged_files` (git repo, two buggy files, only one staged: findings only from it; summary says `limited to 1 changed file`).
  - `test_write_baseline_with_staged_is_refused` (exit 2, message names both flags, no baseline file written); same for `--changed-since`.
  - `test_staged_without_git_repository_exits_2`.
  - `test_version_flag`.
  - `test_no_network` (patch `socket.socket.connect` to raise; a scan completes).
  - `test_console_script_is_declared`: `tomllib` reads `pyproject.toml` and `project.scripts["kavach"] == "app.kavach_cli:main"`.

- [ ] **Step 2: Run** both files. Expected: FAIL.

- [ ] **Step 3: Implement.** Reuse `ci_cli.add_arguments` for the shared options and add the new ones; build the option set as `{flag, then config, then default}` in one function `resolve(args, cfg) -> dict`; open `AdvisoryStore(Path(dir))` only when a directory is given (a missing directory or `store.status().installed` false is exit 2 with a message); call `ci.run(..., advisories=store, only_paths=..., dependency_hint="pass --advisory-data-dir to scan dependencies")`. Write outputs with `write_bytes_to_external_path`. Human summary lines: `kavach: PASSED|FAILED|INCOMPLETE`, counts by severity, `N hidden by triage`, `limited to N changed file(s)`, the gate reasons, then the weakening notices prefixed `note:`. `--quiet` prints the first line only.

- [ ] **Step 4: Run** both files, then `poetry run python -I -m pytest tests/test_kavach_config.py tests/test_codeguard_ci.py -q -p no:cacheprovider`; expected PASS. `poetry run ruff check .` exit 0.

- [ ] **Step 5: Commit** "Add the kavach scan command".

---

### Task 3: `init`, `rules`, `doctor`

**Files:**
- Create: `backend/app/kavach/templates.py`, `backend/app/kavach/doctor.py`
- Modify: `backend/app/kavach_cli.py`, `backend/app/codeguard/rules.py` (add `catalog() -> list[dict[str, Any]]`), `backend/app/ruleengine/engine.py` (add `catalog() -> list[dict[str, Any]]`)
- Test: `backend/tests/test_kavach_init.py`, `backend/tests/test_kavach_rules_doctor.py`

**Interfaces:**
- Produces:
  - `rules.catalog()` and `ruleengine.engine.catalog()`: each returns dicts with keys `id`, `title` (CodeGuard `name`; rule-engine `message`), `severity`, `confidence`, `languages` (list), `source` (`"codeguard"` or `"rule-engine"`), sorted by id.
  - `templates.CONFIG` (the default config as a dict with every key at its default; `baseline`, `sarif`, `markdown`, `json`, `advisory_data_dir` omitted), `templates.FILES: dict[str, tuple[str, str]]` mapping the `--with` name (`ci-github`, `ci-gitlab`, `pre-commit`) to `(relative path, text)`: `.github/workflows/kavach.yml`, `.gitlab-ci.kavach.yml`, `.kavach/pre-commit-config.yaml`. Templates call only `kavach scan ...` (GitHub: checkout, set up Python, install `kavach` from the operator's package source line left as a clearly marked placeholder comment, run `kavach scan . --sarif kavach.sarif --markdown kavach.md`, upload SARIF with the standard action named in `CODEGUARD_CI.md`; GitLab: one job running the same command; pre-commit: a `repo: local` hook with `entry: kavach scan --staged --quiet`, `language: system`, `pass_filenames: false`).
  - `doctor.run(root: Path, advisory_dir: Path | None) -> tuple[int, list[str]]` (exit code, report lines). Checks: config parses (`config.load`), tree-sitter grammars `python`, `javascript`, `typescript` load (`app.ruleengine.grammar`), git present (informational), snapshot: installed and verifies via `AdvisoryStore.status()`, stale shown as `warning` (exit unaffected); versions line. Exit 1 only for a bad config, an uninstalled or unreadable snapshot when a directory was given, or a grammar failure.
  - CLI: `kavach init [PATH] [--with NAME]... [--force]`; `kavach rules [--json]`; `kavach doctor [PATH] [--advisory-data-dir DIR]`.

- [ ] **Step 1: Write the failing tests.**
  `test_kavach_init.py`: `test_init_writes_a_config_that_loads` (`main(["init", str(tmp)])` returns 0; `config.load(tmp)` returns the template dict); `test_init_refuses_to_overwrite` (second run exits 2, file unchanged; `--force` overwrites); `test_init_with_templates_writes_each_file` (all three names; parents created); `test_templates_use_only_kavach_and_hold_no_secrets` (no `AKIA`, no `password`, `token:` not followed by a value; every `run`/`entry` line that mentions a scanner mentions `kavach`); `test_pre_commit_template_is_valid_yaml_and_has_the_hook` (parse with `yaml.safe_load`; `repos[0].hooks[0].entry` contains `kavach scan --staged`); `test_github_template_is_valid_yaml` (`yaml.safe_load`); `test_init_unknown_template_name_exits_2`.
  `test_kavach_rules_doctor.py`: `test_rules_lists_every_rule` (ids from `app.codeguard.rules.RULES` and `ruleengine.default_rules()` all appear in `rules --json`, sorted, each with the five keys); `test_rules_text_output_has_one_line_per_rule`; `test_doctor_passes_on_a_clean_directory`; `test_doctor_reports_a_bad_config` (exit 1, line names the key); `test_doctor_with_missing_snapshot_dir_exits_1`; `test_doctor_with_a_good_snapshot_exits_0` (snapshot built as in Task 2's test); `test_doctor_stale_snapshot_is_a_warning` (store constructed with `stale_after_days=-1` via monkeypatching the default; exit 0, a `warning` line); `test_doctor_does_not_touch_the_network`.

- [ ] **Step 2: Run** both files. Expected: FAIL.

- [ ] **Step 3: Implement** the catalogs, templates, doctor and the three subcommands. `init` writes with exclusive creation (`open(path, "x")`) unless `--force`, creating parents; it prints each written path.

- [ ] **Step 4: Run** both files plus `tests/test_kavach_scan.py`; expected PASS. `poetry run ruff check .` exit 0.

- [ ] **Step 5: Commit** "Add kavach init, rules and doctor".

---

### Task 4: Offline bundle, gates and documentation

**Files:**
- Create: `backend/scripts/build_offline_bundle.py`, `docs/CLI.md`
- Modify: `docs/codeguard/CODEGUARD_CI.md` (pointer at the top), `README.md` (quick start), `docs/IMPLEMENTATION_STATUS.md`, `docs/LIMITATIONS.md` (new section), `TBD_DECISIONS.md` (TBD-146 to TBD-148: the `kavach` command and config; changed-file scans filter after a whole-repo scan and never write a baseline; the offline bundle is built from an operator-supplied wheelhouse and verified with an offline pip dry run)
- Test: `backend/tests/test_kavach_bundle.py`, `backend/tests/test_phase7_gates.py`, `backend/tests/test_phase7_docs.py`

**Interfaces:**
- Produces: `build_offline_bundle.build(wheel: Path, wheelhouse: Path, out: Path, *, verify: Callable[[Path, Path], None] | None = None) -> list[str]` returning the bundle's member names. Members: `wheel/<wheel name>`, `wheelhouse/<every wheel in the wheelhouse>`, `SHA256SUMS` (lines `<sha256>  <member>` for every wheel), `install.sh`, `install.ps1` (each runs `pip install --no-index --find-links wheelhouse wheel/<wheel name>`), `README.txt` (Python version and platform of the build machine, the sentence that the wheelhouse must match the target machine). `verify` defaults to running `python -m pip install --dry-run --no-index --find-links <wheelhouse> <wheel>` (`subprocess.run`, no shell, timeout 300 s) and raising `BundleError` with pip's last output lines on a non-zero exit. CLI: `--wheel`, `--wheelhouse`, `--out`.

- [ ] **Step 1: Write the failing tests.**
  `test_kavach_bundle.py`: `test_bundle_contains_wheels_sums_and_scripts` (fake wheel files made of small zips named `x-1-py3-none-any.whl`; pass `verify=lambda w, h: None`; the member list and every `SHA256SUMS` line verify against the zip's bytes; `install.sh` and `install.ps1` contain `--no-index`); `test_missing_wheel_fails_the_build_with_pip_output` (a `verify` that raises `BundleError`, and the real default verify against an empty wheelhouse and a wheel with a `Requires-Dist: nosuchpackage-zzz` in its METADATA exits non-zero naming `nosuchpackage-zzz`; skip when `python -m pip --version` fails); `test_bundle_readme_names_python_and_platform`; `test_output_is_not_written_when_verification_fails` (no partial zip left); `test_script_never_opens_a_socket` (patch `socket.socket.connect` to raise, build with the fake verify).
  `test_phase7_gates.py`: `test_kavach_scan_and_codeguard_ci_agree_on_the_seeded_repos` (the Phase 6 `seed_triage_repo` and the `seed_rules_repo` output; same fingerprints and exit code with `--no-triage` on both); `test_dependency_findings_from_a_snapshot_in_the_cli` (the Phase 5 dependency repo with a snapshot: `not_imported_in_scope` findings are hidden by triage, `imported` ones present, severity unchanged); `test_init_then_scan_round_trip` (init in a temp repo then scan it: exit 0 or 1 but never 2); `test_no_network_in_any_command` (patch `socket.socket.connect`; run `scan`, `init`, `rules`, `doctor`); `test_old_command_still_works` (`app.__main__.main(["codeguard-ci", ...])`).
  `test_phase7_docs.py`: `docs/CLI.md` names every subcommand and every flag defined by `build_parser()` (walk the parser's actions); the TBD ids 146, 147, 148 exist; the README quick start mentions `kavach scan`.

- [ ] **Step 2: Run** `poetry run python -I -m pytest tests/test_kavach_bundle.py tests/test_phase7_gates.py tests/test_phase7_docs.py -q -p no:cacheprovider`. Expected: FAIL.

- [ ] **Step 3: Implement** the script and write the documentation: `docs/CLI.md` (commands, flags, config keys and defaults, precedence, exit codes, the changed-file limits, the offline bundle steps, a statement that nothing is fetched), a short pointer in `CODEGUARD_CI.md`, the README quick start (install from a built wheel or bundle, `kavach init`, `kavach scan`), the status entry, the limitations section (changed-file scans are not faster; install still includes the web server dependencies; the bundle must match the target Python and platform; templates are written, not executed in a real pipeline).

- [ ] **Step 4: Run** the three files, then the whole suite once in the background (`poetry run python -I -m pytest -m "not slow" -q -p no:cacheprovider`, about 15 to 20 minutes) and `poetry run ruff check .`. Expected: all pass. (Frontend is untouched; no vitest run needed.)

- [ ] **Step 5: Commit** "Add the offline bundle, Phase 7 gates and documentation".

---

## Closing checks

- The 49-corpus check is not runnable locally (`CODEGUARD_CORPORA` absent); say so in the final message.
- The final message lists every ledger `Ruling:` and every deferred minor, names the branch, and presents the three-option menu from `superpowers:finishing-a-development-branch`.
