// CodeGuard infrastructure tab: resources and finding counts come from the backend, and files that could not be
// analysed are called out rather than shown as covered.
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { ScanJob } from "../api/types";
import { mockApi, PID, renderAt, VERSION, openResultSection } from "./utils";

const SID = "scn_" + "c".repeat(32);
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
const iac = {
  scan_id: SID, total: 2, truncated: false,
  summary: { files_recognised: 3, files_parsed: 2, resources: { kubernetes: 1, terraform: 1 }, findings: 4, rules: 16 },
  resources: [
    { kind: "kubernetes", type: "Deployment", name: "prod/web", file: "k8s/web.yaml", line: 1, findings: 3 },
    { kind: "terraform", type: "aws_s3_bucket", name: "logs", file: "main.tf", line: 4, findings: 0 },
  ],
  files: [{ path: "chart/templates/d.yaml", kind: "kubernetes", parsed: false, note: "contains template syntax (Helm/Jinja); render it first", resources: 0, findings: 0 }],
  limitations: ["Nothing is planned, rendered or applied."],
};

describe("CodeGuard infrastructure tab", () => {
  it("lists resources and calls out files that were not analysed", async () => {
    mockApi({
      ...base,
      [`GET ${scanBase}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET ${scanBase}/codeguard/iac`]: { body: iac },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    await openResultSection(userEvent.setup(), "Code insights", "Infrastructure");
    expect(await screen.findByText("prod/web")).toBeInTheDocument();
    expect(screen.getByText("aws_s3_bucket")).toBeInTheDocument();
    expect(screen.getByText("1 infrastructure file(s) were not analysed")).toBeInTheDocument();
    expect(screen.getByText(/contains template syntax/)).toBeInTheDocument();
    expect(screen.getByText("Nothing is planned, rendered or applied.")).toBeInTheDocument();
  });
});
