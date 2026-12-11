// CodeGuard API contract tab: documents, operations and the code comparison come from the backend, routes missing from
// the contract are listed, and the "a contract is a claim" caveat is always visible.
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { ScanJob } from "../api/types";
import { mockApi, PID, renderAt, VERSION } from "./utils";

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
const body = {
  scan_id: SID,
  summary: { spec_files: 1, operations: 2, matched: 1, documented_not_found: 1, undocumented_routes: 1, drift_assessed: true },
  specs: [{ file: "openapi.yaml", kind: "openapi3", version: "3.0.3", title: "Pets", operations: 2, servers: ["https://api.example.com"], security_schemes: ["bearer"] }],
  total: 2, truncated: false,
  operations: [
    { spec: "openapi.yaml", method: "GET", path: "/v1/pets", line: 8, operation_id: "", deprecated: false, security: "required", state: "matched", code: { file: "app.py", line: 7, handler: "list_pets", auth: "required", authz: "none-detected" } },
    { spec: "openapi.yaml", method: "GET", path: "/v1/gone", line: 20, operation_id: "", deprecated: false, security: "required", state: "not_found_in_code", code: null },
  ],
  undocumented: [{ method: "GET", path: "/v1/secret-admin", file: "app.py", line: 15, handler: "secret", auth: "none-detected", path_documented_for: [] }],
  files: [{ path: "old/v1.yaml", parsed: false, note: "not analysed: unsupported OpenAPI version '2.5.0' (need 3.0 or 3.1)", findings: 0 }],
  limitations: ["The contract is a claim about the API, not evidence of how it behaves."],
};

describe("CodeGuard API contract tab", () => {
  it("shows documents, code matches, undocumented routes, unreadable files and the caveat", async () => {
    mockApi({
      ...base,
      [`GET ${scanBase}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET ${scanBase}/codeguard/contract`]: { body },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    await userEvent.setup().click(await screen.findByRole("tab", { name: "API contract" }));
    expect(await screen.findByText("openapi.yaml")).toBeInTheDocument();
    expect(screen.getByText("/v1/secret-admin")).toBeInTheDocument();
    expect(screen.getByText("matched in code")).toBeInTheDocument();
    expect(screen.getByText("not found in code")).toBeInTheDocument();
    expect(screen.getByText(/not evidence of how it behaves/)).toBeInTheDocument();
    expect(screen.getByText("1 API document(s) were not analysed")).toBeInTheDocument();
  });

  it("says when documents were not compared with code", async () => {
    mockApi({
      ...base,
      [`GET ${scanBase}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET ${scanBase}/codeguard/contract`]: { body: { ...body, summary: { ...body.summary, drift_assessed: false }, undocumented: [], files: [] } },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    await userEvent.setup().click(await screen.findByRole("tab", { name: "API contract" }));
    expect(await screen.findByText("Not compared with code")).toBeInTheDocument();
  });
});
