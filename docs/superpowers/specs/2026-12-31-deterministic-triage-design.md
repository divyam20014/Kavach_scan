# Phase 6: Deterministic triage — design

## Intent
After Phases 1–5 a scan returns many findings of mixed value. Triage ranks them and hides the ones that
are noise, using fixed, documented, individually testable rules. No LLM, no network, no live feeds. The
goal is that the findings a person sees first are the ones worth fixing, and that nothing hidden is hidden
without a stated reason they can inspect and reverse.

## Goals
1. Every CodeGuard finding gets a verdict: `act_now`, `review` or `low_priority`, plus the list of rule ids
   (`TRI-NN`) that decided it.
2. Findings judged noise by an automatic rule are moved out of the main list into the existing
   `suppressed` list, with source `triage`, the rule id and a reason. They are counted, listed in reports
   and can be shown again (`triage=off` scan parameter, and a switch in the findings view).
3. Severity is never changed by triage. (The existing fixture cap in `correlate._mark_fixtures` stays as
   is; Phase 6 does not add another one.)
4. Same input gives the same verdicts, in any order.
5. A benchmark gate proves triage hides noise without hiding true findings.

## Non-goals and anti-goals
- No change of severity, no scoring model, no learned weights, no exploit-likelihood data (no KEV/EPSS in
  the product; if added later it plugs in as one more signal).
- Anti-goal: hiding a real vulnerability. When in doubt a finding stays visible as `review`.
- No triage of findings imported from other tools (the workbench `risk.py` score stays as it is); the rule
  table is written so a later step can reuse it.
- No per-user rule editing UI. Operators override through `.codeguard-suppressions.json` (below).

## Approach (picked: A)
A new `backend/app/codeguard/triage.py`, run from `engine.py` after the intelligence pass (so route
reachability is available) and before the SBOM step. It reads the annotations already on each finding
(`extra`: `reachability`, `dependency_use`, `context`; `trace`; `severity`; `confidence`; `engine`; `path`).
Rejected: per-engine triage (rules scattered, no cross-engine signals); workbench-only triage at read time
(scan-time evidence such as the import index and traces would have to be stored on every finding).

## Rules (the table; each has an id, a test and a documented reason)
Suppression rules (any one hides the finding), applied only when no protection rule applies:
- TRI-01 test or fixture path, for non-secret findings. Secret findings in test paths are not hidden
  (a real secret can be pasted into a test); they are `low_priority`.
- TRI-02 dependency finding where `dependency_use` is `not_imported_in_scope` (a certain import name, no
  computed imports, a direct dependency).
- TRI-03 generated code: first lines carry `@generated`, `Code generated`, `DO NOT EDIT`, or the path is a
  build output folder (`dist/`, `build/`, `out/`, `.next/`, `node_modules/`, `__generated__/`).
- TRI-04 documentation and example sources (`docs/`, `examples/`, `samples/`, `*.md`) for non-secret findings.
Protection rules (never auto-suppress; checked first):
- TRI-P1 any secret finding.
- TRI-P2 any finding with `reachability` of "reached" from a route.
- TRI-P3 a finding at critical severity with confirmed confidence.
Ranking rules (after suppression), first match wins:
- `act_now`: severity critical or high, confidence confirmed or probable, and at least one of:
  reached from a route (TRI-R1); a multi-step taint trace (TRI-R2); a secret outside test paths (TRI-R3);
  a dependency that is `imported` (TRI-R4).
- `low_priority`: severity low or informational; or confidence needs-review/potential at severity medium or
  below; or dependency use `dev_only` or `transitive`; or reachability "unreachable"; or a secret in a test
  path (TRI-L1…L5).
- `review`: everything else.

## Overrides and precedence
Existing mechanisms win over triage: an inline `codeguard: ignore` or a `.codeguard-suppressions.json`
entry is applied first and its finding never reaches triage. A new optional field in
`.codeguard-suppressions.json`, `"triage_keep": ["<fingerprint or rule_id+paths>"]`, forces a finding to
stay visible and sets it to `review` at least (an operator's answer to a wrong automatic suppression).

## Interfaces
- `triage.apply(findings, *, enabled=True, keep=...) -> TriageResult(findings, suppressed, counts)`.
- `Suppressed` gets an optional `source: str = "ignore"` (existing records unchanged; triage sets "triage"
  and `rule`).
- Finding `extra`: `triage` (verdict) and `triage_rules` (comma list of rule ids). Existing keys untouched.
- Scan parameter `triage` (default on) and result field `triage_counts`
  (`{"act_now": n, "review": n, "low_priority": n, "suppressed": n, "by_rule": {...}}`).
- A warning line in the engine status: `triage: N hidden (TRI-01: a, TRI-02: b, ...)`.

## Benchmark and gates
A new seeded dataset (`--seed-triage`): planted true findings across every protection rule and ranking
branch, and planted noise for each suppression rule. Gates: none of the planted true findings is hidden
(100%); at least 90% of the planted noise is hidden; the verdict for `act_now` plants has precision and
recall at least 0.9; same verdicts under shuffled input; no network; no change of any recorded baseline row
(triage off must reproduce every earlier result byte for byte). Existing benchmark rows are scored with
triage off.

## Constraints
No third-party service; no network. Rule matching is plain code and regexes bounded against ReDoS. A secret
value never appears in any triage output (reasons name rules and paths only).

## Vocabulary and definitions (settled after the builder check)
- Reachability uses the code's states: "reached" below means `confirmed_reachable` only; `potentially_reachable`
  and `unknown` count as neither reached nor unreachable; "unreachable" means `unreachable_in_scope`.
  Confidence values are written as in code (`confirmed`, `probable`, `potential`, `needs_review`).
- A "secret finding" is one from engines `secrets`, `git_history` or `sensitive_data`, or rule `CG-CRYPTO-010`:
  the same sets `correlate._mark_fixtures` uses, imported from one shared constant, not copied. TRI-01 and
  TRI-L5 reuse `correlate._FIXTURE_PATH`. TRI-L5 does not duplicate `_mark_fixtures`: it only sets the verdict.
- A "multi-step taint trace" (TRI-R2) is a `trace` of at least 3 steps (source, at least one hop, sink); a hop
  through a function summary counts.
- When the intelligence pass did not run or failed (no `reachability` on a finding), triage still runs but
  TRI-R1 and TRI-L4 do not fire, and the engine warning says "triage ran without reachability".
- `triage_keep` entries use the same shape as a suppression entry (`fingerprint`, or `rule_id` plus `paths`,
  no reason needed); the file loader accepts the new key and still rejects unknown ones.
- CI and storage: a triage-hidden finding does not count towards `fail_on`, and is not part of baselines or
  diffs; it is kept in the stored `suppressed` list with its rule and fingerprint (added to `Suppressed`).
  "Show hidden" in the UI lists those records; getting the full finding back means a rescan with `triage=off`.

## What is left to the builder
Exact regexes for the path rules (tested against the repo's own layout and the benchmark corpora), the
wording of the reasons, where the findings view's "show hidden" switch lives (frontend), and the docs
(`docs/TRIAGE.md`, `LIMITATIONS.md`, `IMPLEMENTATION_STATUS.md`, TBD decisions).

## Calls I made (for you to check)
- Triage-hidden findings reuse the existing `suppressed` list and its report plumbing, instead of a new store.
- `dev_only` and `transitive` dependency findings are `low_priority`, not hidden (build tools can still
  process hostile input).
- Secrets are never hidden by triage, in any path.
- Run after the intelligence pass, so triage sees reachability.
- Hidden findings do not fail the CI gate; a rescan with `triage=off` restores the full list.
