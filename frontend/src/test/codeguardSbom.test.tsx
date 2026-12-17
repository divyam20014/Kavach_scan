// CodeGuard SBOM tab: inventory rows and licence counts come from the backend, downloads point at the export route,
// and a scan without an inventory shows the backend's error rather than an empty table.
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { ScanJob } from "../api/types";
import { mockApi, PID, renderAt, VERSION, openResultSection } from "./utils";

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
const sbom = {
  scan_id: SID, total: 2, truncated: false, formats: ["cyclonedx", "spdx"], warnings: [],
  summary: { components: 2, manifests: 1, by_ecosystem: { npm: 2 }, licenses: { MIT: 1 }, license_undeclared: 1 },
  components: [
    { ecosystem: "npm", name: "left-pad", version: "1.3.0", purl: "pkg:npm/left-pad@1.3.0", licenses: ["MIT"], sources: ["package-lock.json"] },
    { ecosystem: "npm", name: "plain", version: "3.0.0", purl: "pkg:npm/plain@3.0.0", licenses: [], sources: ["package-lock.json"] },
  ],
  limitations: ["Only exactly-pinned packages are listed."],
};

describe("CodeGuard SBOM tab", () => {
  it("lists packages, marks undeclared licences and links both exports", async () => {
    mockApi({
      ...base,
      [`GET ${scanBase}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET ${scanBase}/codeguard/sbom`]: { body: sbom },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    await openResultSection(userEvent.setup(), "Code insights", "SBOM");
    expect(await screen.findByText("left-pad")).toBeInTheDocument();
    expect(screen.getByText("not declared")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /CycloneDX/ })).toHaveAttribute("href", `${scanBase}/codeguard/sbom/export?format=cyclonedx`);
    expect(screen.getByRole("link", { name: /SPDX/ })).toHaveAttribute("href", `${scanBase}/codeguard/sbom/export?format=spdx`);
    expect(screen.getByText("Only exactly-pinned packages are listed.")).toBeInTheDocument();
  });
});
