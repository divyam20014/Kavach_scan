# Deterministic triage (Phase 6)

Triage ranks every CodeGuard finding and sets aside the ones that are certainly noise. It is plain code
(`backend/app/codeguard/triage.py`): no model, no score, no network. **Severity is never changed.**

It runs after the intelligence pass (so route reachability is known) and before the SBOM step. Turn it off
with the scan parameter `triage: false`; the full list comes back.

## What a finding gets

`extra["triage"]` is one of `act_now`, `review`, `low_priority`. `extra["triage_rules"]` lists the rule ids that
decided it. The scan summary has `triage` counts (`act_now`, `review`, `low_priority`, `suppressed`, `by_rule`,
`reachability_available`) and the first engine status carries a line such as
`triage: 12 hidden (TRI-01: 8, TRI-03: 4), act_now 12, review 0, low_priority 9`.

## Order of decisions

1. Inline `codeguard: ignore` comments and `.codeguard-suppressions.json` entries apply first. Those findings never reach triage.
2. Protection: a finding that matches a `TRI-P*` rule is never hidden.
3. Suppression: a finding that matches `TRI-01`..`TRI-04` is moved to the `suppressed` list (source `triage`, with the rule id and a reason) unless a `triage_keep` entry names it (`TRI-K1`).
4. Ranking: `act_now`, then `low_priority`, otherwise `review`.

## Rules

| Id | Kind | Meaning |
|---|---|---|
| `TRI-01` | hide | finding in a test or fixture path (not for secrets) |
| `TRI-02` | hide | vulnerable dependency whose use state is `not_imported_in_scope` |
| `TRI-03` | hide | generated code or build output: root-level `dist/`, `build/`, `out/`, or `.next/`, `node_modules/`, `__generated__/` anywhere, or a comment line with `@generated`, `Code generated` or `DO NOT EDIT` in the first 2,000 characters |
| `TRI-04` | hide | documentation or example source: root-level `docs/`, `examples/`, `samples/`, and `*.md` (not for secrets). Nested folders such as `app/docs/` or Java's `com/example/` are source and are not hidden |
| `TRI-P1` | protect | any secret finding: engines `secrets`, `git_history`, `sensitive_data`, rule `CG-CRYPTO-010`, a finding merged with one of those engines, or a credential CWE (256, 259, 312, 321, 798) |
| `TRI-P2` | protect | reachability `confirmed_reachable` |
| `TRI-P3` | protect | severity critical with confirmed or probable confidence |
| `TRI-K1` | protect | kept by a `triage_keep` entry |
| `TRI-R1` | act_now | high or critical, confirmed or probable, reached from a route |
| `TRI-R2` | act_now | same severity and confidence, taint trace of 3 or more steps |
| `TRI-R3` | act_now | same severity and confidence, a secret outside test paths |
| `TRI-R4` | act_now | same severity and confidence, dependency use `imported` |
| `TRI-L1` | low_priority | low or informational severity |
| `TRI-L2` | low_priority | potential or needs_review confidence at medium severity or below |
| `TRI-L3` | low_priority | dependency use `dev_only` or `transitive` |
| `TRI-L4` | low_priority | reachability `unreachable_in_scope` |
| `TRI-L5` | low_priority | secret in a test path |

## Keeping a finding visible

In `.codeguard-suppressions.json`:

```json
{"triage_keep": [{"fingerprint": "69b8596baf487d2f"}, {"rule_id": "CG-SAST-001", "paths": ["tests/security/*.py"]}]}
```

A fingerprint needs at least 12 hex characters; a rule needs specific paths (no `*`). A kept finding is at least
`review`. An entry that matches nothing is reported as stale.

## What hidden means

Hidden findings are not deleted. They are in the scan summary's `suppressed` list and on the result page under
"Hidden or suppressed". They do not count towards the CI `fail_on` gate, diffs or baselines; the CI summary says how many were hidden (`--no-triage` turns triage off), and the scan comparison reports them as `hidden_by_triage`, not as fixed. Getting one back
in full means scanning again with `triage: false`.

## Limits

- Ranks come from rules over signals the scan already has. They are not an exploit-likelihood estimate.
- Without the intelligence pass there is no reachability: `TRI-R1`, `TRI-L4` and `TRI-P2` do not apply, and the scan says so.
- A path rule can hide a real finding in a folder that is named like a test or an example. Secrets and routed findings are exempt; use `triage_keep` for the rest.
- A `triage_keep` entry also lifts a visible `low_priority` finding to `review`.
- Findings imported from other tools are not triaged here (the workbench risk score still applies to them).
