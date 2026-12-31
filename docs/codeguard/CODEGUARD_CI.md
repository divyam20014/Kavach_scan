# CodeGuard in CI/CD (`python -m app codeguard-ci`)

> Since Phase 7 the shorter `kavach scan` command (see `docs/CLI.md`) runs this same gate, reads a `.kavach.json`, and can scan dependencies from an offline advisory snapshot (`--advisory-data-dir`).

A headless run of the CodeGuard engines for pipelines and pull requests. It needs no server, no data directory and no
network access, reads no tokens, and does **not** call GitHub, GitLab or any other Git host. It scans a checkout,
optionally compares the result with a baseline file, and produces:

| Output | Flag | Use |
|---|---|---|
| Exit code | (always) | fail the job |
| SARIF 2.1.0 | `--sarif FILE` | code-scanning upload (GitHub, GitLab, Azure DevOps viewers) |
| Markdown | `--markdown FILE` | job summary or a PR comment body that your pipeline posts |
| JSON | `--json FILE` | full result, including the comparison |
| Baseline | `--write-baseline FILE` | the next run's reference (written only when asked) |

```
python -m app codeguard-ci [PATH] [--baseline FILE] [--write-baseline FILE] [--fail-on SEVERITY]
                           [--min-confidence LEVEL] [--engines a,b] [--exclude PREFIX]... [--allow-incomplete]
                           [--sarif FILE] [--markdown FILE] [--json FILE] [--commit SHA] [--branch NAME]
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Gate passed |
| 1 | Gate failed |
| 2 | Usage or configuration error (bad option, missing path, unreadable or malformed baseline, unwritable output) |
| 3 | Scan incomplete: an engine failed, so findings may be missing. Not a pass. `--allow-incomplete` turns it into 0 when the gate itself passed |

A failed gate (1) takes precedence over incomplete (3). An engine that is *skipped* (for example `dependencies` when no
advisory catalog exists, which is always the case in CI) is listed as a caveat and does not make the run incomplete,
but baseline findings it would have produced are `not assessed`, never `fixed`.

## The gate

* **With a baseline**: fails on findings that are new (not in the baseline) at or above `--fail-on` (default `high`) and
  at or above `--min-confidence` (default `potential`, so `needs_review` findings never fail the gate), on
  authentication/authorization regressions on routes that exist in both, and on new routes with no authentication
  detected. Existing findings do not fail it.
* **Without a baseline**: every finding at or above the threshold counts as new, and the output says so.
* Findings are matched by their stable fingerprint (rule + file + anchor, not line number), so moving code does not make
  an old finding new.

## Baseline workflow

1. On the default branch, run with `--write-baseline baseline.json` and store the file (commit it, or keep it as a
   pipeline artifact/cache).
2. On pull requests, run with `--baseline baseline.json`.
3. Refresh the baseline deliberately, from the default branch. A run never changes the baseline it reads. A new baseline
   written after a run that could not assess some baseline findings **carries those forward** (marked
   `carried_forward`) instead of dropping them.

There is no scan history in CI, so a finding that disappeared and came back is reported as new, not `reopened`.

## Example workflows (written, not executed)

These were not run in a real pipeline from this repository; check them in your own environment first.

GitHub Actions, writing the summary to the job and uploading SARIF (no token is needed by Kavach itself; the upload
action uses the workflow's own permissions):

```yaml
- uses: actions/checkout@v4
- run: pip install poetry && poetry install --no-root   # or however you install this backend
  working-directory: backend
- run: |
    python -m app codeguard-ci "$GITHUB_WORKSPACE" --baseline baseline.json \
      --sarif kavach.sarif --markdown kavach.md --fail-on high
  working-directory: backend
- if: always()
  run: cat backend/kavach.md >> "$GITHUB_STEP_SUMMARY"
- if: always()
  uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: backend/kavach.sarif }
```

GitLab CI: run the same command in a job and keep `kavach.md`, `kavach.sarif` and `kavach.json` as `artifacts`; the exit
code fails the job. Posting the Markdown as a merge-request note needs a token and is done by your pipeline, not here.

## What this does not do

* No Git-host integration: Kavach does not post comments, set commit statuses, open or update checks, or read pull-request
  metadata. The commit and branch recorded come from `--commit/--branch` or well-known CI variables (GitHub, GitLab,
  Azure DevOps, Jenkins) after format validation, and are labels only.
* No changed-files scoping: the whole checkout is scanned (cross-file analysis needs it) and the baseline decides what is new.
* The `dependencies` engine needs an advisory snapshot: it is skipped here, and `kavach scan --advisory-data-dir` runs it.
* Custom rules saved in the workbench and the project's disabled-rule list are not applied; CI uses the built-in rule set.
* Scan time is that of the engines (about two minutes measured on this backend's `app` directory with `app/scanners` excluded); there is no incremental mode.
* SARIF omits code snippets by design; `baselineState` is `new` or `unchanged`, fixed findings are not emitted as `absent`.
