// CodeGuard containers tab: Dockerfile stages and Compose services come from the backend, a root final stage is
// highlighted, and the "no image is scanned" limitation is always visible.
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { ScanJob } from "../api/types";
import { mockApi, PID, renderAt, VERSION, openResultSection } from "./utils";

const SID = "scn_" + "b".repeat(32);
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
  summary: { dockerfiles: 1, stages: 2, compose_services: 1, final_images_running_as_root: 1, final_images_pinned_by_digest: 0, files_recognised: 2, files_parsed: 1 },
  images: [
    { file: "Dockerfile", stage: "build", line: 1, base: "golang:1.22", base_is_stage: false, tag: "1.22", pinned_by_digest: false, user: "app", final: false, expose: [], healthcheck: false },
    { file: "Dockerfile", stage: "1", line: 5, base: "debian:12", base_is_stage: false, tag: "12", pinned_by_digest: false, user: "", final: true, expose: ["8080"], healthcheck: false },
  ],
  services: [{ file: "docker-compose.yml", service: "web", line: 2, image: "nginx:1.27", build: false, privileged: false, ports: ["80:80"] }],
  files: [{ path: "tmpl/Dockerfile", kind: "dockerfile", parsed: false, note: "contains template syntax; render it first", findings: 0 }],
  limitations: ["No image is built, pulled, unpacked or scanned, so vulnerabilities in a base image are NOT detected."],
};

describe("CodeGuard containers tab", () => {
  it("shows stages, a root final image, services and the limitation", async () => {
    mockApi({
      ...base,
      [`GET ${scanBase}`]: { body: { scan: done, active: false, terminal: true, elapsed_seconds: 1 } },
      [`GET ${scanBase}/codeguard/containers`]: { body },
    });
    renderAt(`/projects/${PID}/scans/${SID}`);
    await openResultSection(userEvent.setup(), "Code insights", "Containers");
    expect(await screen.findByText("golang:1.22")).toBeInTheDocument();
    expect(screen.getByText("root (no USER)")).toBeInTheDocument();
    expect(screen.getByText("nginx:1.27")).toBeInTheDocument();
    expect(screen.getByText(/NOT detected/)).toBeInTheDocument();
    expect(screen.getByText("1 container file(s) were not analysed")).toBeInTheDocument();
  });
});
