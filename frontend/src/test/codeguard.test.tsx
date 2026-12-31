// CodeGuard pages: overview KPIs derive from backend records only, the start form builds the
// documented scan payload, the rule lab shows real results, and the result panel reports
// partial analysis and the data-flow trace.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { CodeGuardCatalog, CodeGuardEvidence, CodeGuardSummary, FindingListItem, ScanJob } from "../api/types";
import { emptyPage, emptySummary, mockApi, overview, PID, renderAt, VERSION } from "./utils";

const SID = "scn_" + "c".repeat(32);

const base = {
  "GET /api/version": { body: VERSION },
  "GET /api/kill-switch": { body: { engaged: false, changed_at: null, reason: "", actor: "local-operator" } },
  "GET /api/audit": { body: { items: [], offset: 0, limit: 10, has_more: false, corrupt_lines: 0 } },
};

const catalog = {
  engine_version: "1.0.0",
  rule_catalog: "2026.12.0",
  engines: [
    { name: "taint", description: "Source-to-sink taint analysis" },
    { name: "secrets", description: "Hardcoded credentials" },
  ],
  limitations: ["Static analysis only."],
} as unknown as CodeGuardCatalog;

const scan = (over: Partial<ScanJob> = {}): ScanJob => ({
  scan_id: SID, project_id: PID, module: "codeguard", profile: "default", state: "completed",
  revision: 1, created_at: "2026-12-01T00:00:00Z", updated_at: "", queued_at: "2026-12-01T00:00:00Z",
  started_at: null, finished_at: null, targets: ["codeguard"], authorized_targets: [], parameters: {},
  progress: { stage: "done", percent: null, counters: {} }, cancel_requested: false, warnings: [], errors: [],
  output_refs: [], correlation_id: null, retry_of: null, final_reason: "", scope_hash: null, ...over,
});

const finding = (severity: string, status = "new", cwe = [89]): FindingListItem =>
  ({
    finding: { severity, analyst_status: status, category: "codeguard_injection", cwe_ids: cwe },
    module: "codeguard", risk_score: 1, risk_tier: "x", asset_criticality: null, reviewed: false,
  }) as unknown as FindingListItem;

describe("CodeGuard overview", () => {
  it("dashboard panel derives KPIs from the API and filters scans to the codeguard module", async () => {
    mockApi({
      ...base,
      "GET /api/dashboard/summary": { body: emptySummary() },
      "GET /api/scans": { body: { ...emptyPage(), total: 2, items: [scan(), scan({ module: "repo_scan", scan_id: "scn_" + "d".repeat(32) })] } },
      "GET /api/findings": (c) => {
        expect(c.query.get("source")).toBe("Kavach CodeGuard");
        return { body: { ...emptyPage(), total: 2, items: [finding("critical"), finding("high", "fixed")] } };
      },
    });
    renderAt("/");
    const kpi = await screen.findByText("CodeGuard scans");
    expect(kpi.closest("a")).toHaveTextContent("1"); // the repo_scan record is excluded
    expect(screen.getByText("CWE-89")).toBeInTheDocument();
  });

  it("scan page lists only codeguard scans and the engine limitations", async () => {
    mockApi({
      ...base,
      "GET /api/codeguard/engines": { body: catalog },
      "GET /api/scans": { body: { ...emptyPage(), total: 2, items: [scan(), scan({ module: "repo_scan", scan_id: "scn_" + "d".repeat(32) })] } },
    });
    renderAt("/codeguard");
    expect(await screen.findByRole("heading", { name: "Kavach CodeGuard" })).toBeInTheDocument();
    expect(await screen.findAllByRole("link", { name: "Code analysis" })).toHaveLength(1);
    expect(await screen.findByText(/engine 1.0.0 · rules 2026.12.0/)).toBeInTheDocument();
  });

  it("validates the form and posts a codeguard-only project plus scan", async () => {
    const queued = scan({ state: "queued" });
    const { calls } = mockApi({
      ...base,
      "GET /api/codeguard/engines": { body: catalog },
      "GET /api/scans": { body: emptyPage() },
      "GET /api/findings": { body: emptyPage() },
      "POST /api/projects": { status: 201, body: { project_id: PID, name: "Repo" } },
      [`POST /api/projects/${PID}/scans`]: { status: 202, body: queued },
      [`GET /api/projects/${PID}/scans/${SID}`]: { body: { scan: queued, active: true, terminal: false, elapsed_seconds: null } },
    });
    renderAt("/codeguard?new=scan");
    const u = userEvent.setup();
    await u.click(await screen.findByRole("button", { name: "Start scan" }));
    expect(await screen.findByText("Name is required")).toBeInTheDocument();
    expect(screen.getByText("You must attest that you hold this authorization")).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST")).toBe(false);

    await u.type(screen.getByLabelText(/^Name/), "Repo");
    await u.type(screen.getByLabelText(/^Repository path/), "/srv/repo");
    await u.type(screen.getByLabelText(/^Organization/), "Acme");
    await u.type(screen.getByLabelText(/^Target owner/), "Acme");
    await u.type(screen.getByLabelText(/^Authorized by/), "CISO");
    await u.type(screen.getByLabelText(/^Exclusions/), "tests/*");
    await u.click(screen.getByRole("checkbox", { name: /secrets/i }));
    await u.click(screen.getByRole("checkbox", { name: /Operator attestation/ }));
    await u.click(screen.getByRole("button", { name: "Start scan" }));

    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/scans"))).toBe(true));
    const project = calls.find((c) => c.method === "POST" && c.path === "/api/projects")!.body as {
      scan_policy: { allowed_modules: string[] };
      repository_path: string;
    };
    expect(project.scan_policy.allowed_modules).toEqual(["codeguard"]);
    expect(project.repository_path).toBe("/srv/repo");
    const body = calls.find((c) => c.method === "POST" && c.path.endsWith("/scans"))!.body as {
      module: string;
      parameters: { engines: string[]; exclude_paths: string[]; include_git_history: boolean };
    };
    expect(body.module).toBe("codeguard");
    expect(body.parameters.engines).toEqual(["taint"]);
    expect(body.parameters.exclude_paths).toEqual(["tests/*"]);
    expect(body.parameters.include_git_history).toBe(true);
  });
});

describe("CodeGuard rescans", () => {
  it("offers an existing project first and starts the scan inside it, reusing its last options", async () => {
    const queued = scan({ state: "queued" });
    const { calls } = mockApi({
      ...base,
      "GET /api/codeguard/engines": { body: catalog },
      "GET /api/projects": { body: { ...emptyPage(), total: 1, items: [overview({ name: "Shop backend", repository_path: "/srv/shop", scan_policy: { ...overview().project.scan_policy, allowed_modules: ["codeguard"] } })] } },
      "GET /api/scans": { body: { ...emptyPage(), total: 1, items: [scan({ parameters: { engines: ["taint"], exclude_paths: ["docs/"] } })] } },
      [`POST /api/projects/${PID}/scans`]: { status: 202, body: queued },
      [`GET /api/projects/${PID}/scans/${SID}`]: { body: { scan: queued, active: true, terminal: false, elapsed_seconds: null } },
    });
    renderAt("/codeguard?new=scan");
    const u = userEvent.setup();
    expect(await screen.findByText("/srv/shop", { exact: false })).toBeInTheDocument();
    const start = screen.getByRole("button", { name: "Start scan" });
    expect(start).toBeDisabled();
    await u.click(screen.getByRole("checkbox", { name: /I confirm I am authorized/ }));
    await waitFor(() => expect(start).toBeEnabled());
    await u.click(start);
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.filter((c) => c.method === "POST").map((c) => c.path)).toEqual([`/api/projects/${PID}/scans`]);
    expect(calls.find((c) => c.method === "POST")!.body).toMatchObject({
      module: "codeguard", confirmed: true, parameters: { engines: ["taint", "secrets"], exclude_paths: ["docs/"] },
    });
  });
});

describe("CodeGuard repository sources", () => {
  const fillAuth = async (u: ReturnType<typeof userEvent.setup>) => {
    await u.type(screen.getByLabelText(/^Name/), "Repo");
    await u.type(screen.getByLabelText(/^Organization/), "Acme");
    await u.type(screen.getByLabelText(/^Target owner/), "Acme");
    await u.type(screen.getByLabelText(/^Authorized by/), "CISO");
    await u.click(screen.getByRole("checkbox", { name: /Operator attestation/ }));
  };
  const handlers = (queued: ScanJob) => ({
    ...base,
    "GET /api/codeguard/engines": { body: catalog },
    "GET /api/scans": { body: emptyPage() },
    "GET /api/findings": { body: emptyPage() },
    "POST /api/projects": { status: 201, body: { project_id: PID, name: "Repo" } },
    [`GET /api/projects/${PID}/scans/${SID}`]: { body: { scan: queued, active: true, terminal: false, elapsed_seconds: null } },
  });

  it("sends the chosen branch, tag or commit with a URL clone and rejects an unsafe ref", async () => {
    const queued = scan({ state: "queued" });
    const { calls } = mockApi({ ...handlers(queued), [`POST /api/projects/${PID}/scans`]: { status: 202, body: queued } });
    renderAt("/codeguard?new=scan");
    const u = userEvent.setup();
    await u.click(await screen.findByText("Clone from a URL (https)"));
    await u.type(screen.getByLabelText(/^Repository URL/), "https://example.test/acme/app.git");
    await u.type(screen.getByLabelText(/^Branch, tag or commit/), "--upload-pack=x");
    await fillAuth(u);
    await u.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByText(/Use a branch, tag or full 40-character commit id/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST")).toBe(false);

    const ref = screen.getByLabelText(/^Branch, tag or commit/);
    await u.clear(ref);
    await u.type(ref, "release/1.2");
    await u.click(screen.getByRole("button", { name: "Start scan" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/scans"))).toBe(true));
    const body = calls.find((c) => c.method === "POST" && c.path.endsWith("/scans"))!.body as { parameters: { git_ref: string } };
    expect(body.parameters.git_ref).toBe("release/1.2");
  });

  it("uploads a ZIP into a repository-less project, then scans it by upload id", async () => {
    const queued = scan({ state: "queued" });
    const UPLOAD = "src_" + "a".repeat(32);
    const { calls } = mockApi({
      ...handlers(queued),
      [`POST /api/projects/${PID}/sources`]: { status: 201, body: { upload_id: UPLOAD, project_id: PID, filename: "r.zip", sha256: "0".repeat(64), size_bytes: 3, file_count: 1, extracted_bytes: 3, skipped_count: 0, skipped: [], created_at: "" } },
      [`POST /api/projects/${PID}/scans`]: { status: 202, body: queued },
    });
    renderAt("/codeguard?new=scan");
    const u = userEvent.setup({ applyAccept: false });
    await u.click(await screen.findByText("Upload an archive"));
    await fillAuth(u);
    await u.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByText("Choose a source archive")).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST")).toBe(false);

    const input = document.querySelector('input[type="file"]') as HTMLInputElement;
    await u.upload(input, new File(["PK"], "notes.txt", { type: "text/plain" }));
    await u.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByText(/Only \.zip, \.tar/)).toBeInTheDocument();

    await u.upload(input, new File(["PK"], "r.zip", { type: "application/zip" }));
    await u.click(screen.getByRole("button", { name: "Start scan" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/scans"))).toBe(true));
    const project = calls.find((c) => c.method === "POST" && c.path === "/api/projects")!.body as { repository_path: string; repository_url: string };
    expect(project.repository_path).toBe("");
    expect(project.repository_url).toBe("");
    expect(calls.filter((c) => c.path.endsWith("/sources"))).toHaveLength(1);
    const scanBody = calls.find((c) => c.method === "POST" && c.path.endsWith("/scans"))!.body as { parameters: { upload_id: string } };
    expect(scanBody.parameters.upload_id).toBe(UPLOAD);
    // upload happens before the scan is requested
    const order = calls.filter((c) => c.method === "POST").map((c) => c.path.split("/").pop());
    expect(order).toEqual(["projects", "sources", "scans"]);
  });
});

describe("CodeGuard rules page", () => {
  it("lists rules, opens a detail drawer and reports real rule-lab results", async () => {
    const rule = {
      id: "CG-SAST-001", name: "eval on dynamic input", description: "d", category: "injection", severity: "high", confidence: "probable",
      languages: ["python"], frameworks: [], kind: "pycall", cwe: ["CWE-95"], owasp: [], remediation: "Do not eval.", version: 1,
      author: "kavach", modified: "", enabled: true, fixtures: { positive: 1, negative: 1 }, engine: "rules",
    };
    mockApi({
      ...base,
      "GET /api/codeguard/rules": { body: { catalog_version: "2026.12.0", total: 1, items: [rule] } },
      "GET /api/codeguard/rules/CG-SAST-001": {
        body: { ...rule, detection: { call: "eval" }, fixture_cases: [{ filename: "a.py", code: "eval(x)", expect: true }] },
      },
      "POST /api/codeguard/rules/lab": {
        body: {
          passed: false, total: 1, failed: ["CG-SAST-001"],
          results: [{ rule_id: "CG-SAST-001", passed: false, fixtures: 2, failures: ["negative fixture matched"] }],
        },
      },
    });
    renderAt("/codeguard/rules");
    const u = userEvent.setup();
    expect(await screen.findByText("eval on dynamic input")).toBeInTheDocument();
    await u.click(screen.getByRole("button", { name: "View rule CG-SAST-001" }));
    const drawer = await screen.findByRole("dialog");
    expect(await within(drawer).findByText("must match")).toBeInTheDocument();
    await u.keyboard("{Escape}");
    await u.click(screen.getByRole("button", { name: "Run rule lab" }));
    expect(await screen.findByText(/1 of 1 rules failed: CG-SAST-001/)).toBeInTheDocument();
    expect(screen.getByText(/negative fixture matched/)).toBeInTheDocument();
  });
});

describe("CodeGuard scan result", () => {
  it("shows partial analysis, failed engines, and the source-to-sink trace", async () => {
    const done = scan({ output_refs: ["work/codeguard_summary.json", "work/codeguard_findings.json"] });
    const summary: CodeGuardSummary = {
      engine_version: "1.0.0", rule_catalog: "2026.12.0",
      engines: [
        { name: "taint", status: "completed", findings: 1, files_analyzed: 3, duration_ms: 5, warnings: [], error: "", description: "" },
        { name: "secrets", status: "failed", findings: 0, files_analyzed: 0, duration_ms: 1, warnings: [], error: "engine did not complete", description: "" },
      ],
      failed_engines: ["secrets"], findings_total: 1, findings_by_severity: { high: 1 }, findings_created: 1, findings_reobserved: 0,
      duplicates_merged: 0, suppressed: [], endpoints: 0, rules_enabled: 38, exclusions: [], disabled_rules: [], history_note: "",
      limitations: [], completeness: "partial",
    };
    const ev: CodeGuardEvidence = {
      fingerprint: "f1", rule_id: "CG-PY-SQLI", engine: "taint", title: "SQL injection", message: "tainted query", severity: "high",
      confidence: "probable", path: "app/db.py", line: 12, cwe: [89], owasp: [], code: "cur.execute(q)", remediation: "Use parameters.",
      secure_example: "", impact: "", explanation: "", extra: {},
      trace: [
        { path: "app/api.py", line: 5, kind: "source", description: "request parameter", code: "uid = request.args[\"id\"]" },
        { path: "app/db.py", line: 12, kind: "sink", description: "execute", code: "cur.execute(q)" },
      ],
    };
    mockApi({
      ...base,
      [`GET /api/projects/${PID}/scans/${SID}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET /api/projects/${PID}/scans/${SID}/results/codeguard_summary`]: { body: summary },
      [`GET /api/projects/${PID}/scans/${SID}/results/codeguard_findings`]: { body: { findings: [ev] } },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    const u = userEvent.setup();
    expect(await screen.findByText(/did not complete: Secrets/)).toBeInTheDocument();
    await u.click(screen.getByRole("tab", { name: "Findings" }));
    expect(await screen.findByText("Data-flow trace (source → sink)")).toBeInTheDocument();
    expect(screen.getByText(/request parameter/)).toBeInTheDocument();
    expect(screen.getByText(/uid = request/, { exact: false })).toBeInTheDocument();
  });

  it("lists findings set aside by triage with their rule", async () => {
    const done = scan({ output_refs: ["work/codeguard_summary.json", "work/codeguard_findings.json"] });
    const summary: CodeGuardSummary = {
      engine_version: "1.0.0", rule_catalog: "2026.12.0", engines: [], failed_engines: [], findings_total: 0,
      findings_by_severity: {}, findings_created: 0, findings_reobserved: 0, duplicates_merged: 0,
      suppressed: [{ rule_id: "CG-X", path: "tests/a.py", line: 3, reason: "triage TRI-01: test path", source: "triage", rule: "TRI-01" }],
      endpoints: 0, rules_enabled: 38, exclusions: [], disabled_rules: [], history_note: "", limitations: [], completeness: "complete",
    };
    mockApi({
      ...base,
      [`GET /api/projects/${PID}/scans/${SID}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET /api/projects/${PID}/scans/${SID}/results/codeguard_summary`]: { body: summary },
      [`GET /api/projects/${PID}/scans/${SID}/results/codeguard_findings`]: { body: { findings: [] } },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    expect(await screen.findByText("Hidden or suppressed (1)")).toBeInTheDocument();
    expect(screen.getByText(/TRI-01: CG-X at tests\/a\.py:3/)).toBeInTheDocument();
  });
});
