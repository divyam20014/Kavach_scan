// CodeGuard fixes tab: validated diffs come from the backend with their validation scope and behaviour warning,
// findings without a patch show the reason, and the "suggestions only" statement is always visible.
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { ScanJob } from "../api/types";
import { mockApi, PID, renderAt, VERSION } from "./utils";

const SID = "scn_" + "d".repeat(32);
const base = {
  "GET /api/version": { body: VERSION },
  "GET /api/kill-switch": { body: { engaged: false, changed_at: null, reason: "", actor: "local-operator" } },
  "GET /api/audit": { body: { items: [], offset: 0, limit: 10, has_more: false, corrupt_lines: 0 } },
};
const done = {
  scan_id: SID, project_id: PID, module: "codeguard", profile: "default", state: "completed",
  revision: 1, created_at: "2026-12-01T00:00:00Z", updated_at: "", queued_at: "2026-12-01T00:00:00Z",
  started_at: null, finished_at: null, targets: ["codeguard"], authorized_targets: [], parameters: {},
  progress: { stage: "done", percent: null, counters: {} }, cancel_requested: false, warnings: [], errors: [],
  output_refs: ["work/codeguard_summary.json", "work/codeguard_findings.json"], correlation_id: null,
  retry_of: null, final_reason: "", scope_hash: null,
} as unknown as ScanJob;
const scanBase = `/api/projects/${PID}/scans/${SID}`;
const body = {
  scan_id: SID,
  summary: { findings: 9, with_automatic_fix_rule: 2, suggestions: 1, not_available: 1, truncated: false },
  suggestions: [{
    fingerprint: "a".repeat(64), rule_id: "CG-TLS-001", title: "TLS certificate verification disabled", severity: "high", confidence: "probable",
    path: "app.py", line: 4, summary: "Enable TLS certificate verification (`verify=False` becomes `verify=True`).",
    behaviour_change: "Requests to servers whose certificate does not validate will start failing.",
    edits: [{ line: 4, old: "False", new: "True" }],
    diff: "--- a/app.py\n+++ b/app.py\n@@ -4 +4 @@\n-    return requests.get(url, verify=False).text\n+    return requests.get(url, verify=True).text\n",
    diff_redacted: false, caveats: [],
    validation: { syntax: "ok", target_finding_resolved: true, new_findings_introduced: [], scope: "Validated by re-running the built-in rule set on this one file in memory." },
  }],
  unavailable: [{ fingerprint: "b".repeat(64), rule_id: "CG-CFG-005", title: "Container configured with excessive privileges", severity: "high", path: "docker-compose.yml", line: 3,
    reason: "socket mounts, network_mode: host and runAsUser: 0 need a design decision" }],
  limitations: ["Suggestions only: nothing is written to the scanned source."],
};

describe("CodeGuard fixes tab", () => {
  it("shows the validated diff, the behaviour warning, the reasons for missing patches and the limitation", async () => {
    mockApi({
      ...base,
      [`GET ${scanBase}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET ${scanBase}/codeguard/remediation`]: { body },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    await userEvent.setup().click(await screen.findByRole("tab", { name: "Fixes" }));
    expect(await screen.findByText("TLS certificate verification disabled")).toBeInTheDocument();
    expect(screen.getByLabelText("Diff for app.py")).toHaveTextContent("+ return requests.get(url, verify=True).text");
    expect(screen.getByText(/May change behaviour/)).toBeInTheDocument();
    expect(screen.getByText(/need a design decision/)).toBeInTheDocument();
    expect(screen.getByText(/nothing is written to the scanned source/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Download patch" })).toHaveAttribute("download", "CG-TLS-001-app.py.patch");
  });

  it("says plainly when no finding has an automatic fix", async () => {
    mockApi({
      ...base,
      [`GET ${scanBase}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET ${scanBase}/codeguard/remediation`]: { body: { ...body, summary: { ...body.summary, with_automatic_fix_rule: 0, suggestions: 0, not_available: 0 }, suggestions: [], unavailable: [] } },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    await userEvent.setup().click(await screen.findByRole("tab", { name: "Fixes" }));
    expect(await screen.findByText("No automatic fixes apply")).toBeInTheDocument();
  });
});
