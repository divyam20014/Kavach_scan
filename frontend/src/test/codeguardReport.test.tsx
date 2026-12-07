// CodeGuard report tab: the preview and generate requests carry the chosen options, a partial
// analysis is surfaced before generating, and earlier reports link to the shared download route.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { CodeGuardReportPreview, ReportSummary, ScanJob } from "../api/types";
import { mockApi, PID, renderAt, VERSION } from "./utils";

const SID = "scn_" + "e".repeat(32);
const RID = "rpt_" + "f".repeat(32);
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
const summary = {
  engine_version: "1.0.0", rule_catalog: "x", engines: [], failed_engines: [], findings_total: 3,
  findings_by_severity: {}, findings_created: 3, findings_reobserved: 0, duplicates_merged: 0, suppressed: [],
  endpoints: 0, rules_enabled: 1, exclusions: [], disabled_rules: [], history_note: "", limitations: [],
  completeness: "complete",
};
const preview: CodeGuardReportPreview = {
  complete: false, headline: "Partial analysis: secrets did not complete.", notes: ["API inventory missing"],
  findings_in_scan: 3, findings_in_report: 2, excluded: { false_positive_or_status: 1, below_severity: 0 },
  by_severity: { high: 2 }, by_status: { new: 2 }, endpoints: null,
};
const report = {
  report_id: RID, project_id: PID, title: "Earlier report", classification_label: "CONFIDENTIAL",
  formats: ["html", "json"], finding_count: 2, asset_count: 0, evidence_included: true,
  created_at: "2026-12-02T00:00:00Z", kind: "codeguard", scan_id: SID,
} as ReportSummary;

const scanBase = `/api/projects/${PID}/scans/${SID}`;

describe("CodeGuard report tab", () => {
  it("previews with the chosen options, flags partial analysis, and lists downloads", async () => {
    const { calls } = mockApi({
      ...base,
      [`GET ${scanBase}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET ${scanBase}/results/codeguard_summary`]: { body: summary },
      [`GET ${scanBase}/codeguard/reports`]: { body: [report] },
      [`POST ${scanBase}/codeguard/report/preview`]: { body: preview },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    const u = userEvent.setup();
    await u.click(await screen.findByRole("tab", { name: "Report" }));
    const html = await screen.findByRole("link", { name: "HTML" });
    expect(html).toHaveAttribute("href", `/api/projects/${PID}/reports/${RID}/download/html`);

    await u.click(screen.getByRole("checkbox", { name: "Include code snippets" }));
    await u.click(screen.getByRole("button", { name: "Preview" }));
    expect(await screen.findByText(/Partial analysis: secrets did not complete/)).toBeInTheDocument();
    expect(screen.getByText(/2 of 3 findings will be included/)).toBeInTheDocument();
    expect(screen.getByText(/API inventory unavailable/)).toBeInTheDocument();
    const sent = calls.find((c) => c.path.endsWith("/report/preview"))!.body as Record<string, unknown>;
    expect(sent.include_code).toBe(false);
    expect(sent.statuses).toBeNull();
    expect(sent.min_severity).toBe("informational");
  });

  it("generates a report and refuses an empty title", async () => {
    const { calls } = mockApi({
      ...base,
      [`GET ${scanBase}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET ${scanBase}/results/codeguard_summary`]: { body: summary },
      [`GET ${scanBase}/codeguard/reports`]: { body: [] },
      [`POST ${scanBase}/codeguard/report`]: { status: 201, body: report },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    const u = userEvent.setup();
    await u.click(await screen.findByRole("tab", { name: "Report" }));
    expect(await screen.findByText("No reports yet")).toBeInTheDocument();
    const title = screen.getByLabelText("Title");
    await u.clear(title);
    expect(screen.getByRole("button", { name: "Generate report" })).toBeDisabled();
    await u.type(title, "Q4 review");
    await u.click(screen.getByRole("button", { name: "Generate report" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/codeguard/report"))).toBe(true));
    const sent = calls.find((c) => c.method === "POST")!.body as { title: string; formats: string[] };
    expect(sent.title).toBe("Q4 review");
    expect(sent.formats).toEqual(["html", "pdf", "json", "csv"]);
  });
});
