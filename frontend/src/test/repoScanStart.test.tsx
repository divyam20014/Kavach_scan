// Repository scan start dialog: engine selection (secrets / sast / dependencies, all
// built-in, no external tool), the repository-path target placeholder, and a disabled
// start when no repository_path/url is set.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { ScopePolicyView } from "../api/types";
import { mockApi, overview, PID, renderAt, VERSION } from "./utils";

const SID = "scn_" + "7".repeat(32);

const base = {
  "GET /api/version": { body: VERSION },
  "GET /api/kill-switch": { body: { engaged: false, changed_at: null, reason: "", actor: "local-operator" } },
  "GET /api/audit": { body: { items: [], offset: 0, limit: 10, has_more: false, corrupt_lines: 0 } },
};

function policy(): ScopePolicyView {
  return {
    project_id: PID, scope: overview().project.scope, scope_hash: "a".repeat(64), valid: true,
    authorization: { decision_id: "d", at: "", allowed: true, reason: "allowed", message: "Authorization is active", check: "authorization", input: "", target: null, ip: null, rule: null, project_id: PID, scope_hash: null },
    can_start_active_work: true, internal_override: null, warnings: [], blocked_ranges: [],
  };
}

const scanRecord = {
  scan_id: SID, project_id: PID, module: "repo_scan", profile: "default", state: "queued" as const,
  revision: 1, created_at: "", updated_at: "", queued_at: "", started_at: null, finished_at: null,
  targets: ["repo-scan"], authorized_targets: [], parameters: {},
  progress: { stage: "", percent: null, counters: {} }, cancel_requested: false,
  warnings: [], errors: [], output_refs: [], correlation_id: null, retry_of: null,
  final_reason: "", scope_hash: null,
};

describe("Repository scan start dialog", () => {
  it("shows the configured repository path, selects engines, and sends them as parameters", async () => {
    const withRepoPath = overview({ repository_path: "/srv/some-repo" });
    const { calls } = mockApi({
      ...base,
      [`GET /api/projects/${PID}`]: { body: withRepoPath },
      [`GET /api/projects/${PID}/scope/policy`]: { body: policy() },
      "GET /api/jobs/modules": { body: [{ module: "repo_scan", label: "Repository scanner (secrets / SAST / dependencies)", available: true, reason: "" }] },
      [`POST /api/projects/${PID}/scans`]: { status: 202, body: scanRecord },
      [`GET /api/projects/${PID}/scans/${SID}`]: { body: { scan: scanRecord, active: false, terminal: false, elapsed_seconds: null } },
    });
    renderAt(`/projects/${PID}?new=scan`);
    const u = userEvent.setup();
    const card = await screen.findByRole("region", { name: "Start a job" });
    await u.click(await within(card).findByRole("radio", { name: /Repository scanner/ }));

    expect(await within(card).findByText("/srv/some-repo")).toBeInTheDocument();
    // secrets/sast/dependencies are all selected by default.
    expect(within(card).getByRole("checkbox", { name: /^Secrets/ })).toBeChecked();
    expect(within(card).getByRole("checkbox", { name: /^SAST/ })).toBeChecked();
    expect(within(card).getByRole("checkbox", { name: /^Dependencies/ })).toBeChecked();

    await u.click(within(card).getByRole("button", { name: /Review & confirm/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm job start" });
    expect(within(dialog).getByText("/srv/some-repo")).toBeInTheDocument();
    await u.click(within(dialog).getByRole("checkbox", { name: /I confirm/ }));
    await u.click(within(dialog).getByRole("button", { name: "Start job" }));

    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/scans"))).toBe(true));
    const body = calls.find((c) => c.method === "POST" && c.path.endsWith("/scans"))!.body as {
      module: string;
      targets: string[];
      parameters: { engines: string[] };
    };
    expect(body.module).toBe("repo_scan");
    expect(body.targets).toEqual(["repo-scan"]);
    expect(body.parameters.engines.sort()).toEqual(["dependencies", "sast", "secrets"]);
  });

  it("falls back to the secrets engine when every engine is unchecked", async () => {
    mockApi({
      ...base,
      [`GET /api/projects/${PID}`]: { body: overview({ repository_path: "/srv/some-repo" }) },
      [`GET /api/projects/${PID}/scope/policy`]: { body: policy() },
      "GET /api/jobs/modules": { body: [{ module: "repo_scan", label: "Repository scanner (secrets / SAST / dependencies)", available: true, reason: "" }] },
    });
    renderAt(`/projects/${PID}?new=scan`);
    const u = userEvent.setup();
    const card = await screen.findByRole("region", { name: "Start a job" });
    await u.click(await within(card).findByRole("radio", { name: /Repository scanner/ }));

    await u.click(within(card).getByRole("checkbox", { name: /^Secrets/ }));
    await u.click(within(card).getByRole("checkbox", { name: /^SAST/ }));
    await u.click(within(card).getByRole("checkbox", { name: /^Dependencies/ }));
    // Unchecking every engine falls back to the default (secrets) rather than an empty
    // selection.
    expect(within(card).getByRole("checkbox", { name: /^Secrets/ })).toBeChecked();
  });

  it("sends iac_checks only when the SAST engine is selected and the checkbox is on", async () => {
    const { calls } = mockApi({
      ...base,
      [`GET /api/projects/${PID}`]: { body: overview({ repository_path: "/srv/some-repo" }) },
      [`GET /api/projects/${PID}/scope/policy`]: { body: policy() },
      "GET /api/jobs/modules": { body: [{ module: "repo_scan", label: "Repository scanner (secrets / SAST / dependencies)", available: true, reason: "" }] },
      [`POST /api/projects/${PID}/scans`]: { status: 202, body: scanRecord },
      [`GET /api/projects/${PID}/scans/${SID}`]: { body: { scan: scanRecord, active: false, terminal: false, elapsed_seconds: null } },
    });
    renderAt(`/projects/${PID}?new=scan`);
    const u = userEvent.setup();
    const card = await screen.findByRole("region", { name: "Start a job" });
    await u.click(await within(card).findByRole("radio", { name: /Repository scanner/ }));

    await u.click(within(card).getByRole("checkbox", { name: /infrastructure-as-code checks/i }));

    await u.click(within(card).getByRole("button", { name: /Review & confirm/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm job start" });
    await u.click(within(dialog).getByRole("checkbox", { name: /I confirm/ }));
    await u.click(within(dialog).getByRole("button", { name: "Start job" }));

    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/scans"))).toBe(true));
    const body = calls.find((c) => c.method === "POST" && c.path.endsWith("/scans"))!.body as {
      parameters: { engines: string[]; iac_checks?: boolean };
    };
    expect(body.parameters.iac_checks).toBe(true);
  });

  it("sends generate_sbom only when the dependencies engine is selected and the checkbox is on", async () => {
    const { calls } = mockApi({
      ...base,
      [`GET /api/projects/${PID}`]: { body: overview({ repository_path: "/srv/some-repo" }) },
      [`GET /api/projects/${PID}/scope/policy`]: { body: policy() },
      "GET /api/jobs/modules": { body: [{ module: "repo_scan", label: "Repository scanner (secrets / SAST / dependencies)", available: true, reason: "" }] },
      [`POST /api/projects/${PID}/scans`]: { status: 202, body: scanRecord },
      [`GET /api/projects/${PID}/scans/${SID}`]: { body: { scan: scanRecord, active: false, terminal: false, elapsed_seconds: null } },
    });
    renderAt(`/projects/${PID}?new=scan`);
    const u = userEvent.setup();
    const card = await screen.findByRole("region", { name: "Start a job" });
    await u.click(await within(card).findByRole("radio", { name: /Repository scanner/ }));

    await u.click(within(card).getByRole("checkbox", { name: /software bill of materials/i }));

    await u.click(within(card).getByRole("button", { name: /Review & confirm/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm job start" });
    await u.click(within(dialog).getByRole("checkbox", { name: /I confirm/ }));
    await u.click(within(dialog).getByRole("button", { name: "Start job" }));

    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/scans"))).toBe(true));
    const body = calls.find((c) => c.method === "POST" && c.path.endsWith("/scans"))!.body as {
      parameters: { engines: string[]; generate_sbom?: boolean };
    };
    expect(body.parameters.generate_sbom).toBe(true);
  });

  it("clears the IaC checkbox when SAST is unchecked", async () => {
    mockApi({
      ...base,
      [`GET /api/projects/${PID}`]: { body: overview({ repository_path: "/srv/some-repo" }) },
      [`GET /api/projects/${PID}/scope/policy`]: { body: policy() },
      "GET /api/jobs/modules": { body: [{ module: "repo_scan", label: "Repository scanner (secrets / SAST / dependencies)", available: true, reason: "" }] },
    });
    renderAt(`/projects/${PID}?new=scan`);
    const u = userEvent.setup();
    const card = await screen.findByRole("region", { name: "Start a job" });
    await u.click(await within(card).findByRole("radio", { name: /Repository scanner/ }));

    await u.click(within(card).getByRole("checkbox", { name: /infrastructure-as-code checks/i }));
    await u.click(within(card).getByRole("checkbox", { name: /^SAST/ }));

    expect(within(card).queryByRole("checkbox", { name: /infrastructure-as-code checks/i })).not.toBeInTheDocument();
  });

  it("disables starting a repository scan when the project has no repository path or URL", async () => {
    mockApi({
      ...base,
      [`GET /api/projects/${PID}`]: { body: overview({ repository_path: "" }) },
      [`GET /api/projects/${PID}/scope/policy`]: { body: policy() },
      "GET /api/jobs/modules": { body: [{ module: "repo_scan", label: "Repository scanner (secrets / SAST / dependencies)", available: true, reason: "" }] },
    });
    renderAt(`/projects/${PID}?new=scan`);
    const u = userEvent.setup();
    const card = await screen.findByRole("region", { name: "Start a job" });
    await u.click(await within(card).findByRole("radio", { name: /Repository scanner/ }));

    expect(await within(card).findByText(/no repository path or url configured/i)).toBeInTheDocument();
    expect(within(card).getByRole("button", { name: /Review & confirm/ })).toBeDisabled();
  });

  it("shows the configured repository URL and enables starting a repository scan", async () => {
    const withRepoUrl = overview({
      repository_path: "",
      repository_url: "https://github.com/octocat/Hello-World.git",
    });
    mockApi({
      ...base,
      [`GET /api/projects/${PID}`]: { body: withRepoUrl },
      [`GET /api/projects/${PID}/scope/policy`]: { body: policy() },
      "GET /api/jobs/modules": { body: [{ module: "repo_scan", label: "Repository scanner (secrets / SAST / dependencies)", available: true, reason: "" }] },
    });
    renderAt(`/projects/${PID}?new=scan`);
    const u = userEvent.setup();
    const card = await screen.findByRole("region", { name: "Start a job" });
    await u.click(await within(card).findByRole("radio", { name: /Repository scanner/ }));

    expect(await within(card).findByText(/Cloning from:/)).toBeInTheDocument();
    expect(within(card).getByText("https://github.com/octocat/Hello-World.git")).toBeInTheDocument();
    expect(within(card).getByRole("button", { name: /Review & confirm/ })).not.toBeDisabled();
  });
});
