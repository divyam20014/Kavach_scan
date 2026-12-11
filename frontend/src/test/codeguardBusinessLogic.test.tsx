// CodeGuard business-logic tab: flows, the controls seen in each, the "leads, not verdicts" caveat, and the findings filter.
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
  summary: { functions_analysed: 40, flows: 2, flows_with_findings: 1, findings: 2, routes: 5, routes_joined_to_handler: 4, repository_rate_limiting: true },
  total: 2, truncated: false,
  flows: [
    { function: "transfer", file: "wallet.py", line: 12, routes: ["POST /wallet/transfer"], categories: ["wallet"], request_input: true, controls: ["balance/stock check"], findings: 2 },
    { function: "checkout", file: "shop.py", line: 30, routes: ["POST /checkout"], categories: ["order", "payment"], request_input: true, controls: ["lock", "server-side price"], findings: 0 },
  ],
  limitations: ["Business-logic analysis is lexical and runs one function at a time."],
};

function setup(b: typeof body) {
  mockApi({
    ...base,
    [`GET ${scanBase}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
    [`GET ${scanBase}/codeguard/business-logic`]: { body: b },
  });
  renderAt(`/projects/${PID}/scans/${SID}`);
}

describe("CodeGuard business-logic tab", () => {
  it("lists flows with their controls, shows the caveat and filters to flows with findings", async () => {
    setup(body);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("tab", { name: "Business logic" }));
    expect(await screen.findByText("transfer")).toBeInTheDocument();
    expect(screen.getByText("checkout")).toBeInTheDocument();
    expect(screen.getByText("lock, server-side price")).toBeInTheDocument();
    expect(screen.getByText(/one function at a time/)).toBeInTheDocument();
    expect(screen.getByText("4 / 5")).toBeInTheDocument();
    expect(screen.getByText(/could not be joined to a handler/)).toBeInTheDocument();
    await user.click(screen.getByText("With findings"));
    expect(screen.queryByText("checkout")).not.toBeInTheDocument();
    expect(screen.getByText("transfer")).toBeInTheDocument();
  });

  it("says when no business flow was found", async () => {
    setup({ ...body, flows: [], total: 0, summary: { ...body.summary, flows: 0, routes: 4, routes_joined_to_handler: 4 } });
    await userEvent.setup().click(await screen.findByRole("tab", { name: "Business logic" }));
    expect(await screen.findByText("No business flow found")).toBeInTheDocument();
  });
});
