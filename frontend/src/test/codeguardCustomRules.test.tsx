// CodeGuard custom-rule editor: list, create (client + server validation), edit, enable, history/rollback,
// delete, import. Every request is checked against the documented API contract.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { CustomRuleDefinition, CustomRuleDetail, CustomRuleSummary } from "../api/types";
import { blankForm, definitionFromForm, formFromDefinition } from "../pages/CodeGuardCustomRules";
import { mockApi, renderAt, VERSION } from "./utils";

type User = ReturnType<typeof userEvent.setup>;
/** Paste instead of typing: the same input event for the component, without per-key cost under load. */
async function fill(u: User, el: HTMLElement, text: string) {
  await u.click(el);
  await u.paste(text);
}
const SLOW = { timeout: 10_000 };

const base = {
  "GET /api/version": { body: VERSION },
  "GET /api/kill-switch": { body: { engaged: false, changed_at: null, reason: "", actor: "local-operator" } },
  "GET /api/audit": { body: { items: [], offset: 0, limit: 10, has_more: false, corrupt_lines: 0 } },
  "GET /api/codeguard/rules": { body: { catalog_version: "2026.12.0", total: 0, items: [] } },
};

const def: CustomRuleDefinition = {
  id: "CG-CUS-001", name: "Debug token", description: "", category: "information_disclosure", severity: "medium",
  confidence: "potential", languages: ["*"], kind: "regex", pattern: "debug_token", files: "", unless: "", call: "", kw_equals: {},
  arg0_nonconst: false, cwe: [798], owasp: ["A07:2021-Identification and Authentication Failures"], remediation: "Use env vars.",
  fixtures: [
    { filename: "a.py", code: "debug_token = 'x'", expect: true },
    { filename: "a.py", code: "x = 1", expect: false },
  ],
};
const summary = (over: Partial<CustomRuleSummary> = {}): CustomRuleSummary => ({
  id: "CG-CUS-001", name: "Debug token", category: "information_disclosure", severity: "medium", kind: "regex", version: 2,
  enabled: true, saved_at: "2026-12-07T10:00:00Z", actor: "local-operator", note: "", ...over,
});
const list = (items: CustomRuleSummary[], revision = 7) => ({ body: { revision, limit: 100, items } });
const detail = (): CustomRuleDetail => ({
  revision: 7, deleted: false, current: { ...summary(), definition: def },
  history: [
    { version: 2, operation: "update", enabled: true, deleted: false, saved_at: "2026-12-07T10:00:00Z", actor: "x", note: "tighten" },
    { version: 1, operation: "create", enabled: true, deleted: false, saved_at: "2026-12-06T10:00:00Z", actor: "x", note: "" },
  ],
});

describe("form helpers", () => {
  it("round-trips a definition through the form", () => {
    const r = definitionFromForm(formFromDefinition(def, true));
    expect(r.errors).toEqual({});
    expect(r.definition).toEqual(def);
  });

  it("builds absent definitions with a file pattern and requires both fields", () => {
    const f = { ...formFromDefinition(def, true), kind: "absent" as const, pattern: "restart:", files: "docker-compose\.ya?ml$", unless: "ignored" };
    expect(definitionFromForm(f).definition).toMatchObject({ kind: "absent", pattern: "restart:", files: "docker-compose\.ya?ml$" });
    expect(definitionFromForm({ ...f, files: "" }).errors.files).toBeTruthy();
    expect(definitionFromForm({ ...f, pattern: "" }).errors.pattern).toBeTruthy();
  });

  it("reports every missing or malformed field and the fixture rules", () => {
    const f = blankForm("bad");
    const { errors, definition } = definitionFromForm({ ...f, cwe: "abc" });
    expect(definition).toBeUndefined();
    expect(Object.keys(errors).sort()).toEqual(["cwe", "fixtures", "id", "name", "owasp", "pattern", "remediation"]);
    const noMatch = definitionFromForm({ ...formFromDefinition(def, true), fixtures: def.fixtures.map((x) => ({ ...x, expect: true })) });
    expect(noMatch.errors.fixtures).toMatch(/one that must not/);
  });

  it("builds pycall definitions with keyword conditions and drops regex fields", () => {
    const f = { ...formFromDefinition(def, true), kind: "pycall" as const, call: "legacy\\.load", kwEquals: "unsafe=True", arg0Nonconst: true, pattern: "ignored" };
    const d = definitionFromForm(f).definition!;
    expect(d).toMatchObject({ kind: "pycall", call: "legacy\\.load", kw_equals: { unsafe: "True" }, arg0_nonconst: true, pattern: "" });
    expect(definitionFromForm({ ...f, kwEquals: "novalue" }).errors.kwEquals).toBeTruthy();
  });
});

describe("custom rules card", () => {
  it("lists rules and toggles enablement with the current revision", async () => {
    const { calls } = mockApi({
      ...base,
      "GET /api/codeguard/custom-rules": list([summary()]),
      "POST /api/codeguard/custom-rules/CG-CUS-001/enabled": { body: summary({ enabled: false }) },
    });
    renderAt("/codeguard/rules");
    const u = userEvent.setup();
    expect(await screen.findByText("Debug token")).toBeInTheDocument();
    await u.click(screen.getByRole("switch", { name: "Enable CG-CUS-001" }));
    await waitFor(() => expect(calls.some((c) => c.path.endsWith("/enabled"))).toBe(true));
    expect(calls.find((c) => c.path.endsWith("/enabled"))!.body).toEqual({ enabled: false, expected_revision: 7 });
  });

  it("creates a rule: shows client errors, server validation problems, then saves with the revision", async () => {
    const { calls } = mockApi({
      ...base,
      "GET /api/codeguard/custom-rules": list([], 3),
      "POST /api/codeguard/custom-rules/validate": () => ({ body: { valid: false, problems: ["pattern has a nested quantifier"] } }),
      "PUT /api/codeguard/custom-rules/CG-CUS-001": { body: summary({ version: 1 }) },
    });
    renderAt("/codeguard/rules");
    const u = userEvent.setup();
    await u.click(await screen.findByRole("button", { name: "New rule" }));
    const dialog = await screen.findByRole("dialog", { name: "New custom rule" }, SLOW);
    expect(within(dialog).getByLabelText(/Rule ID/)).toHaveValue("CG-CUS-001");

    await u.click(within(dialog).getByRole("button", { name: "Save rule" }));
    expect(await within(dialog).findByText("Name is required")).toBeInTheDocument();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);

    await fill(u, within(dialog).getByLabelText(/^Name/), "Debug token");
    await fill(u, within(dialog).getByLabelText(/^Pattern/), "debug_token");
    await fill(u, within(dialog).getByLabelText(/CWE numbers/), "798");
    await fill(u, within(dialog).getByLabelText(/OWASP categories/), "A07:2021-Identification and Authentication Failures");
    await fill(u, within(dialog).getByLabelText(/^Remediation/), "Use env vars.");
    await fill(u, within(dialog).getByLabelText("Fixture 1 code"), "debug_token = 'x'");
    await fill(u, within(dialog).getByLabelText("Fixture 2 code"), "x = 1");

    await u.click(within(dialog).getByRole("button", { name: "Validate" }));
    expect(await within(dialog).findByText(/nested quantifier/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);

    await u.click(within(dialog).getByRole("button", { name: "Save rule" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    const put = calls.find((c) => c.method === "PUT")!.body as { definition: CustomRuleDefinition; enabled: boolean; expected_revision: number };
    expect(put.expected_revision).toBe(3);
    expect(put.enabled).toBe(true);
    expect(put.definition).toMatchObject({ id: "CG-CUS-001", kind: "regex", pattern: "debug_token", cwe: [798] });
    expect(put.definition.fixtures.map((x) => x.expect)).toEqual([true, false]);
  });

  it("shows the backend's reason when a save is rejected", async () => {
    mockApi({
      ...base,
      "GET /api/codeguard/custom-rules": list([summary()]),
      "GET /api/codeguard/custom-rules/CG-CUS-001": { body: detail() },
      "PUT /api/codeguard/custom-rules/CG-CUS-001": { status: 409, body: { error: { code: "revision_conflict", message: "Custom rules changed (now revision 8); reload and retry", details: [] } } },
    });
    renderAt("/codeguard/rules");
    const u = userEvent.setup();
    await u.click(await screen.findByRole("button", { name: "Edit CG-CUS-001" }));
    const dialog = await screen.findByRole("dialog", { name: "Edit CG-CUS-001" }, SLOW);
    expect(await within(dialog).findByLabelText(/Rule ID/)).toHaveAttribute("readonly");
    expect(within(dialog).getByLabelText(/^Pattern/)).toHaveValue("debug_token");
    await u.click(within(dialog).getByRole("button", { name: "Save rule" }));
    expect(await within(dialog).findByText(/changed \(now revision 8\)/)).toBeInTheDocument();
  });

  it("rolls back to an older version from the history", async () => {
    const { calls } = mockApi({
      ...base,
      "GET /api/codeguard/custom-rules": list([summary()]),
      "GET /api/codeguard/custom-rules/CG-CUS-001": { body: detail() },
      "POST /api/codeguard/custom-rules/CG-CUS-001/rollback": { body: summary({ version: 3 }) },
    });
    renderAt("/codeguard/rules");
    const u = userEvent.setup();
    await u.click(await screen.findByRole("button", { name: "History of CG-CUS-001" }));
    const dialog = await screen.findByRole("dialog", { name: "History of CG-CUS-001" }, SLOW);
    expect(await within(dialog).findByText("v2 (current)")).toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "Roll back to version 2" })).toBeNull();
    await u.click(within(dialog).getByRole("button", { name: "Roll back to version 1" }));
    await waitFor(() => expect(calls.some((c) => c.path.endsWith("/rollback"))).toBe(true));
    expect(calls.find((c) => c.path.endsWith("/rollback"))!.body).toEqual({ version: 1, expected_revision: 7 });
  });

  it("deletes only after confirmation", async () => {
    const { calls } = mockApi({
      ...base,
      "GET /api/codeguard/custom-rules": list([summary()]),
      "DELETE /api/codeguard/custom-rules/CG-CUS-001": { body: { revision: 8, deleted: "CG-CUS-001" } },
    });
    renderAt("/codeguard/rules");
    const u = userEvent.setup();
    await u.click(await screen.findByRole("button", { name: "Delete CG-CUS-001" }));
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
    const dialog = await screen.findByRole("dialog", { name: /Delete CG-CUS-001/ }, SLOW);
    await u.click(within(dialog).getByRole("button", { name: "Delete rule" }));
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE")).toBe(true));
    expect(calls.find((c) => c.method === "DELETE")!.query.get("expected_revision")).toBe("7");
  });

  it("imports rules from pasted JSON and rejects malformed input before calling the API", async () => {
    const { calls } = mockApi({
      ...base,
      "GET /api/codeguard/custom-rules": list([]),
      "POST /api/codeguard/custom-rules/import": { body: { revision: 8, imported: [summary({ version: 1 })] } },
    });
    renderAt("/codeguard/rules");
    const u = userEvent.setup();
    await u.click(await screen.findByRole("button", { name: "Import" }));
    const dialog = await screen.findByRole("dialog", { name: "Import custom rules" }, SLOW);
    const box = within(dialog).getByLabelText("Rule JSON");
    await u.click(box);
    await u.paste("{nope");
    await u.click(within(dialog).getByRole("button", { name: "Import" }));
    expect(await within(dialog).findByText("That is not valid JSON.")).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST")).toBe(false);

    await u.clear(box);
    await u.click(box);
    await u.paste(JSON.stringify({ format: "kavach-codeguard-rules/1", rules: [def] }));
    await u.click(within(dialog).getByRole("checkbox", { name: /Replace rules/ }));
    await u.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(calls.some((c) => c.path.endsWith("/import"))).toBe(true));
    const body = calls.find((c) => c.path.endsWith("/import"))!.body as { rules: CustomRuleDefinition[]; replace: boolean; expected_revision: number };
    expect(body.rules).toEqual([def]);
    expect(body.replace).toBe(true);
    expect(body.expected_revision).toBe(7);
  });

  it("labels custom rules in the catalog table", async () => {
    mockApi({
      ...base,
      "GET /api/codeguard/rules": { body: { catalog_version: "2026.12.0", total: 1, items: [{
        id: "CG-CUS-001", name: "Debug token", description: "", category: "information_disclosure", severity: "medium", confidence: "potential",
        languages: ["*"], frameworks: [], kind: "regex", cwe: ["CWE-798"], owasp: [], remediation: "x", version: 2, author: "custom", modified: "",
        enabled: true, fixtures: { positive: 1, negative: 1 }, engine: "configuration", source: "custom" }] } },
      "GET /api/codeguard/custom-rules": list([]),
    });
    renderAt("/codeguard/rules");
    const row = (await screen.findAllByText("CG-CUS-001"))[0]!.closest("tr")!;
    expect(within(row).getByText("custom")).toBeInTheDocument();
  });
});
