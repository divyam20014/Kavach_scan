// CodeGuard intelligence dashboard: figures render from the backend payload, partial scans are flagged,
// and an empty project shows the empty state rather than zeros.
import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { CodeGuardDashboard } from "../api/codeguardIntel";
import { mockApi, overview, PID, renderAt, VERSION } from "./utils";

const SID = "scn_" + "e".repeat(32);
const base = {
  "GET /api/version": { body: VERSION },
  "GET /api/kill-switch": { body: { engaged: false, changed_at: null, reason: "", actor: "local-operator" } },
  "GET /api/audit": { body: { items: [], offset: 0, limit: 10, has_more: false, corrupt_lines: 0 } },
};
const cgProject = overview();
cgProject.project.scan_policy.allowed_modules = ["codeguard"];
const projectMock = { [`GET /api/projects/${PID}`]: { body: cgProject } };
const brief = {
  scan_id: SID, finished_at: "2026-12-01T00:00:00Z", branch: "main", commit: "abcdef123456", source_kind: "git",
  completeness: "partial", findings: 4, by_severity: { high: 3, low: 1 }, baseline: true,
};
const dash = {
  empty: false, scan: brief, branch: "main", branches: ["main"],
  trend: [{ ...brief, new: null, fixed: null, reopened: null, regression: null }],
  vs_baseline: null, regression_scans: 0,
  reachability: { by_state: { confirmed_reachable: 2, unknown: 1 }, exposure: { unauthenticated: 2 }, call_graph: {} },
  attack_paths: { summary: { total: 1 }, top: [{ id: "AP-1", title: "SQL injection via /users", kind: "direct", risk: "high", confidence: "high", exposure: "unauthenticated", reachability: "confirmed_reachable" }] },
  sensitive_data: { by_category: { password: { flows: 3, risky: 2 } }, risky_by_sink: { log: 2 }, findings: 2 },
  dependency_risk: { findings: 0, by_severity: {}, top_packages: [], note: "" },
  posture: { routes: 7, routes_with_authentication: 3, routes_unauthenticated: 4, routes_public: 0, routes_with_authorization: 1, secrets: 0, open_critical_or_high: 3, completeness: "partial" },
  sla: { targets_days: { critical: 7, high: 30, medium: 90, low: 180 }, open: 4, open_breaching: 0, by_severity: {}, fixed: 0, median_days_to_fix_approx: null, note: "" },
  runtime_correlation: null,
} as unknown as CodeGuardDashboard;

describe("CodeGuard code-analysis tab", () => {
  it("renders backend figures and flags a partial scan", async () => {
    mockApi({ ...base, ...projectMock, [`GET /api/projects/${PID}/codeguard/intelligence`]: { body: dash } });
    renderAt(`/projects/${PID}?tab=code`);
    expect(await screen.findByText("SQL injection via /users")).toBeInTheDocument();
    expect(screen.getByText("Partial scan")).toBeInTheDocument();
    expect(screen.getByText("Runtime correlation is unavailable for this scan.")).toBeInTheDocument();
    expect(screen.getAllByText("7").length).toBeGreaterThan(0);
  });

  it("shows an empty state when there are no results", async () => {
    mockApi({ ...base, ...projectMock, [`GET /api/projects/${PID}/codeguard/intelligence`]: { body: { empty: true, reason: "No completed CodeGuard scan." } } });
    renderAt(`/projects/${PID}?tab=code`);
    expect(await screen.findByText("No CodeGuard results yet")).toBeInTheDocument();
  });
});
