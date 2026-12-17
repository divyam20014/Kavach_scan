import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { render } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { makeQueryClient, Providers } from "../App";
import { ScanFinishWatcher } from "../components/ScanFinishWatcher";
import type { ScanJob, ScanState } from "../api/types";
import { scanLabel } from "../components/RecordLabels";
import { newlyFinished } from "../lib/scanFinish";
import { emptyPage, mockApi, overview, PID, renderAt, VERSION } from "./utils";

const SID = "scn_" + "7".repeat(32);
const FID = "fnd_" + "7".repeat(32);

function scan(over: Partial<ScanJob> = {}): ScanJob {
  return {
    scan_id: SID, project_id: PID, module: "web_app", profile: "default", state: "completed", revision: 3,
    created_at: "2026-11-01T10:00:00Z", updated_at: "2026-11-01T10:05:00Z", queued_at: "2026-11-01T10:00:00Z",
    started_at: "2026-11-01T10:00:01Z", finished_at: "2026-11-01T10:05:00Z", targets: ["https://app.example.com/"],
    authorized_targets: ["https://app.example.com/"], parameters: {},
    progress: { stage: "done", percent: 100, counters: {} },
    cancel_requested: false, warnings: [], errors: [], output_refs: ["work/summary.json"],
    correlation_id: "corr-ux", retry_of: null, final_reason: "", scope_hash: "a".repeat(64), ...over,
  };
}

const base = {
  "GET /api/version": { body: VERSION },
  "GET /api/kill-switch": { body: { engaged: false, changed_at: null, reason: "", actor: "local-operator" } },
};
const detail = (s: ScanJob) => ({ scan: s, active: false, terminal: true, elapsed_seconds: 300 });

describe("scan labels", () => {
  it("names a scan by its kind and target", () => {
    expect(scanLabel(scan())).toBe("Web scan · app.example.com");
    expect(scanLabel(scan({ module: "codeguard", targets: ["codeguard"] }))).toBe("CodeGuard scan");
    expect(scanLabel(scan({ module: "attack_surface", targets: ["a.test", "b.test"] }))).toBe("Attack surface scan · a.test +1");
  });
});

describe("scan finish detection", () => {
  const since = Date.parse("2026-11-01T10:01:00Z");
  const before = (state: ScanState) => new Map<string, ScanState>([[SID, state]]);
  it("reports a scan that left a running state", () => {
    expect(newlyFinished(before("running"), [scan()], since)).toHaveLength(1);
  });
  it("stays quiet for scans that were already finished or are still going", () => {
    expect(newlyFinished(before("completed"), [scan()], since)).toHaveLength(0);
    expect(newlyFinished(before("queued"), [scan({ state: "running", finished_at: null })], since)).toHaveLength(0);
  });
  it("reports a scan that started and finished between two polls, but not old history", () => {
    expect(newlyFinished(new Map(), [scan()], since)).toHaveLength(1);
    expect(newlyFinished(new Map(), [scan({ finished_at: "2026-10-01T10:00:00Z" })], since)).toHaveLength(0);
  });
});

describe("scan finish toast", () => {
  it("appears above the router without crashing, and its link opens the scan", async () => {
    let current = scan({ state: "running", finished_at: null });
    mockApi({ "GET /api/scans": () => ({ body: { ...emptyPage(), total: 1, items: [current] } }) });
    const client = makeQueryClient();
    const Where = () => <div data-testid="where">{useLocation().pathname}</div>;
    // Same nesting as main.tsx: Providers (which mounts the toasts) outside the router.
    render(
      <Providers client={client}>
        <MemoryRouter>
          <ScanFinishWatcher />
          <Where />
        </MemoryRouter>
      </Providers>,
    );
    await waitFor(() => expect(client.getQueryData(["scan-finish-watch"])).toBeDefined());
    current = scan();
    await client.invalidateQueries({ queryKey: ["scan-finish-watch"] });
    const link = await screen.findByRole("link", { name: "View the scan" });
    await userEvent.setup().click(link);
    expect(screen.getByTestId("where")).toHaveTextContent(`/projects/${PID}/scans/${SID}`);
  });
});

describe("re-run", () => {
  it("starts the same scan again only after confirmation", async () => {
    const next = scan({ scan_id: "scn_" + "8".repeat(32), state: "queued", retry_of: SID });
    const { calls } = mockApi({
      ...base,
      [`GET /api/projects/${PID}/scans/${SID}`]: { body: detail(scan()) },
      [`POST /api/projects/${PID}/scans/${SID}/retry`]: { status: 202, body: next },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    const u = userEvent.setup();
    await u.click(await screen.findByRole("button", { name: "Re-run with same settings" }));
    const dialog = await screen.findByRole("dialog", { name: "Run this scan again?" });
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    await u.click(within(dialog).getByRole("button", { name: "Start scan" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ confirmed: true }));
  });
});

describe("what changed", () => {
  it("shows new, still open and not-seen findings for a web scan", async () => {
    const row = (title: string, c: string) => ({ finding_id: "fnd_" + c.repeat(32), title, severity: "high", analyst_status: "new" });
    mockApi({
      ...base,
      [`GET /api/projects/${PID}/scans/${SID}`]: { body: detail(scan()) },
      [`GET /api/projects/${PID}/scans/${SID}/web-changes`]: {
        body: { previous_scan_id: "scn_" + "6".repeat(32), previous_at: "2026-10-20T10:00:00Z", new: [row("Fresh issue", "1")], still_open: [row("Old issue", "2"), row("Older issue", "3")], not_seen: [] },
      },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    await userEvent.setup().click(await screen.findByRole("tab", { name: "What changed" }));
    expect(await screen.findByRole("heading", { name: "New (1)" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Still open (2)" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Not seen this time (0)" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Fresh issue" })).toHaveAttribute("href", `/projects/${PID}/findings/fnd_${"1".repeat(32)}`);
  });
});

describe("retest", () => {
  const finding = () => ({
    schema_version: 1, finding_id: FID, project_id: PID, revision: 1, created_at: "2026-11-01T10:00:00Z", updated_at: "2026-11-01T10:00:00Z",
    rule_id: "WEB-HDR-001", title: "Missing header", summary: "", technical_detail: "", affected_asset_ids: [], severity: "low", confidence: "confirmed",
    verification_state: "unverified", analyst_status: "fixed", business_impact: "", business_priority: null, evidence_ids: [], cwe_ids: [], mappings: [],
    cvss: null, remediation: "", references: [], sources: [], dedup_history: [], comments: [], merged_into: null, url: "https://app.example.com/login",
  });
  const view = (module: string) => ({
    finding: finding(), module,
    risk: { severity_points: 25, confidence_multiplier: 1, severity_after_confidence: 25, asset_criticality_bonus: 0, exposure_bonus: 0, verification_bonus: 0, raw_score: 25, score: 25, tier: "low", capped_for_needs_review: false },
    assets: [], duplicate_of: null, merged_duplicates: [],
  });

  it("starts a one-page scan of the finding's URL restricted to its check", async () => {
    const { calls } = mockApi({
      ...base,
      [`GET /api/projects/${PID}/findings/${FID}`]: { body: view("web_app") },
      "GET /api/audit": { body: { items: [], offset: 0, limit: 10, has_more: false, corrupt_lines: 0 } },
      [`POST /api/projects/${PID}/scans`]: { status: 202, body: scan({ state: "queued" }) },
      [`GET /api/projects/${PID}/scans/${SID}`]: { body: detail(scan()) },
    });
    renderAt(`/projects/${PID}/findings/${FID}`);
    const u = userEvent.setup();
    await u.click(await screen.findByRole("button", { name: "Retest" }));
    const dialog = await screen.findByRole("dialog", { name: "Retest this finding" });
    await u.click(within(dialog).getByRole("button", { name: "Run retest" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      module: "web_app", targets: ["https://app.example.com/login"], parameters: { max_pages: 1, max_depth: 0, only_rule: "WEB-HDR-001" }, confirmed: true,
    }));
  });

  it("is not offered for findings the web scanner did not produce", async () => {
    mockApi({ ...base, [`GET /api/projects/${PID}/findings/${FID}`]: { body: view("import") } });
    renderAt(`/projects/${PID}/findings/${FID}`);
    expect(await screen.findByRole("button", { name: "Save triage" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retest" })).not.toBeInTheDocument();
  });

  for (const [outcome, title] of [["finding", "Retest: still present"], ["pass", "Retest: not reproduced"], ["skipped", "Retest: inconclusive"]] as const) {
    it(`reports '${outcome}' as '${title}'`, async () => {
      mockApi({
        ...base,
        [`GET /api/projects/${PID}/scans/${SID}`]: { body: detail(scan({ parameters: { only_rule: "WEB-HDR-001" } })) },
        [`GET /api/projects/${PID}/scans/${SID}/results/coverage`]: { body: { results: [{ rule_id: "WEB-HDR-001", outcome, rationale: "" }] } },
      });
      renderAt(`/projects/${PID}/scans/${SID}`);
      expect(await screen.findByText(title)).toBeInTheDocument();
    });
  }
});

describe("global search", () => {
  it("opens with Ctrl+K and links to matching projects, findings and hosts", async () => {
    const { calls } = mockApi({
      ...base,
      "GET /api/projects": { body: { ...emptyPage(), total: 1, items: [overview({ name: "Acme portal" })] } },
      "GET /api/findings": { body: { ...emptyPage(), errors: [] } },
      "GET /api/assets": { body: { ...emptyPage(), total: 2, items: [
        { asset_id: "ast_1", project_id: PID, asset_type: "host", locator: "acme.example.test", scope_status: "in_scope", confidence: "confirmed", last_seen: "2026-11-01T10:00:00Z" },
        { asset_id: "ast_2", project_id: PID, asset_type: "host", locator: "unrelated.test", scope_status: "in_scope", confidence: "confirmed", last_seen: "2026-11-01T10:00:00Z" },
      ] } },
    });
    renderAt("/help");
    await screen.findByRole("heading", { name: "Help & limitations" });
    const u = userEvent.setup();
    await u.keyboard("{Control>}k{/Control}");
    const dialog = await screen.findByRole("dialog", { name: "Search" });
    await u.type(within(dialog).getByRole("textbox"), "acme");
    expect(await within(dialog).findByRole("link", { name: /Acme portal/ })).toHaveAttribute("href", `/projects/${PID}`);
    expect(await within(dialog).findByRole("link", { name: /acme.example.test/ })).toHaveAttribute("href", `/projects/${PID}?tab=assets`);
    expect(within(dialog).queryByText("unrelated.test")).not.toBeInTheDocument();
    expect(calls.find((c) => c.path === "/api/findings" && c.query.get("q") === "acme")).toBeTruthy();
  });
});
