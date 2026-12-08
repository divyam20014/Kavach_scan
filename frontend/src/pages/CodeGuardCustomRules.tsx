import {
  Alert, Badge, Button, Card, Checkbox, Group, Modal, SegmentedControl, Select, Stack, Switch, Table, Text, Textarea, TextInput, Title,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useState } from "react";
import {
  fetchCustomRuleExport, useCustomRule, useCustomRules, useDeleteCustomRule, useImportCustomRules, useRollbackCustomRule,
  useSaveCustomRule, useSetCustomRuleEnabled, useValidateCustomRule,
} from "../api/hooks";
import type { CustomRuleDefinition } from "../api/types";
import { EmptyState, ErrorAlert, QueryState } from "../components/QueryState";
import { formatDateTime } from "../lib/format";

const CATEGORIES = [
  "injection", "cryptography", "deserialization", "xss", "file_security", "information_disclosure",
  "authentication", "authorization", "api_security", "configuration",
];
const SEVERITIES = ["critical", "high", "medium", "low", "informational"];
const CONFIDENCES = ["probable", "potential", "needs_review"];
const ID_RE = /^CG-CUS-\d{3}$/;

interface FixtureForm { filename: string; code: string; expect: boolean }
export interface RuleForm {
  id: string; name: string; description: string; category: string; severity: string; confidence: string;
  languages: string; kind: "regex" | "pycall" | "absent"; pattern: string; files: string; unless: string; call: string; kwEquals: string;
  arg0Nonconst: boolean; cwe: string; owasp: string; remediation: string; fixtures: FixtureForm[];
  enabled: boolean; note: string;
}

export function blankForm(id: string): RuleForm {
  return {
    id, name: "", description: "", category: "injection", severity: "medium", confidence: "potential", languages: "*",
    kind: "regex", pattern: "", files: "", unless: "", call: "", kwEquals: "", arg0Nonconst: false, cwe: "", owasp: "", remediation: "",
    fixtures: [
      { filename: "example.py", code: "", expect: true },
      { filename: "example.py", code: "", expect: false },
    ],
    enabled: true, note: "",
  };
}

export function formFromDefinition(d: CustomRuleDefinition, enabled: boolean): RuleForm {
  return {
    id: d.id, name: d.name, description: d.description, category: d.category, severity: d.severity, confidence: d.confidence,
    languages: d.languages.join(", "), kind: d.kind, pattern: d.pattern, files: d.files ?? "", unless: d.unless, call: d.call,
    kwEquals: Object.entries(d.kw_equals).map(([k, v]) => `${k}=${v}`).join("\n"), arg0Nonconst: d.arg0_nonconst,
    cwe: d.cwe.join(", "), owasp: d.owasp.join(", "), remediation: d.remediation, fixtures: d.fixtures.map((f) => ({ ...f })),
    enabled, note: "",
  };
}

/** Form -> definition. Only shape problems are caught here; the backend is the authority on whether
 * the rule is acceptable (compilation, ReDoS shape, fixtures run through the real engine). */
export function definitionFromForm(f: RuleForm): { definition?: CustomRuleDefinition; errors: Record<string, string> } {
  const errors: Record<string, string> = {};
  if (!ID_RE.test(f.id)) errors.id = "Use the form CG-CUS-001 (three digits)";
  if (!f.name.trim()) errors.name = "Name is required";
  if (!f.remediation.trim()) errors.remediation = "Remediation is required";
  const cwe = f.cwe.split(",").map((x) => x.trim()).filter(Boolean).map((x) => Number(x.replace(/^CWE-/i, "")));
  if (cwe.length === 0 || cwe.some((n) => !Number.isInteger(n) || n < 1)) errors.cwe = "Enter CWE numbers such as 89, 798";
  const owasp = f.owasp.split(",").map((x) => x.trim()).filter(Boolean);
  if (owasp.length === 0) errors.owasp = "Enter at least one OWASP category";
  if (f.kind === "regex" && !f.pattern) errors.pattern = "A regex rule needs a pattern";
  if (f.kind === "absent" && !f.pattern) errors.pattern = "An absent rule needs a pattern for the control that must be present";
  if (f.kind === "absent" && !f.files) errors.files = "An absent rule needs a file path pattern";
  if (f.kind === "pycall" && !f.call) errors.call = "A Python-call rule needs a call pattern";
  const kw: Record<string, string> = {};
  for (const line of f.kwEquals.split("\n").map((x) => x.trim()).filter(Boolean)) {
    const at = line.indexOf("=");
    if (at < 1) { errors.kwEquals = "Use one key=value per line"; break; }
    kw[line.slice(0, at).trim()] = line.slice(at + 1).trim();
  }
  if (f.fixtures.length < 2) errors.fixtures = "At least two fixtures are required";
  else if (!f.fixtures.some((x) => x.expect) || !f.fixtures.some((x) => !x.expect)) errors.fixtures = "Include at least one fixture that must match and one that must not";
  else if (f.fixtures.some((x) => !x.filename.trim() || !x.code.trim())) errors.fixtures = "Every fixture needs a file name and code";
  if (Object.keys(errors).length > 0) return { errors };
  return {
    errors,
    definition: {
      id: f.id, name: f.name.trim(), description: f.description.trim(), category: f.category, severity: f.severity,
      confidence: f.confidence, languages: f.languages.split(",").map((x) => x.trim()).filter(Boolean).length ? f.languages.split(",").map((x) => x.trim()).filter(Boolean) : ["*"],
      kind: f.kind, pattern: f.kind === "pycall" ? "" : f.pattern, files: f.kind === "absent" ? f.files : "", unless: f.kind === "regex" ? f.unless : "",
      call: f.kind === "pycall" ? f.call : "", kw_equals: f.kind === "pycall" ? kw : {}, arg0_nonconst: f.kind === "pycall" && f.arg0Nonconst,
      cwe, owasp, remediation: f.remediation.trim(), fixtures: f.fixtures,
    },
  };
}

function nextFreeId(used: string[]): string {
  for (let i = 1; i < 1000; i += 1) {
    const id = `CG-CUS-${String(i).padStart(3, "0")}`;
    if (!used.includes(id)) return id;
  }
  return "CG-CUS-999";
}

function RuleEditor({ initial, creating, revision, onClose }: { initial: RuleForm; creating: boolean; revision: number; onClose: () => void }) {
  const [f, setF] = useState<RuleForm>(initial);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const save = useSaveCustomRule();
  const validate = useValidateCustomRule();
  const set = <K extends keyof RuleForm>(k: K, v: RuleForm[K]) => setF({ ...f, [k]: v });
  const setFixture = (i: number, patch: Partial<FixtureForm>) => set("fixtures", f.fixtures.map((x, j) => (j === i ? { ...x, ...patch } : x)));

  const build = () => {
    const r = definitionFromForm(f);
    setErrors(r.errors);
    return r.definition;
  };
  const doValidate = () => {
    const d = build();
    if (d) validate.mutate(d);
  };
  const doSave = () => {
    const d = build();
    if (!d) return;
    save.mutate({ definition: d, enabled: f.enabled, note: f.note, expectedRevision: revision }, {
      onSuccess: (r) => {
        notifications.show({ color: "green", message: `Saved ${r.id} as version ${r.version}` });
        onClose();
      },
    });
  };

  return (
    <Stack gap="sm">
      <Group grow align="flex-start">
        <TextInput label="Rule ID" required readOnly={!creating} value={f.id} error={errors.id} onChange={(e) => set("id", e.currentTarget.value.toUpperCase())} />
        <TextInput label="Name" required value={f.name} error={errors.name} onChange={(e) => set("name", e.currentTarget.value)} />
      </Group>
      <TextInput label="Description" value={f.description} onChange={(e) => set("description", e.currentTarget.value)} />
      <Group grow>
        <Select label="Category" data={CATEGORIES} value={f.category} allowDeselect={false} onChange={(v) => set("category", v ?? "injection")} />
        <Select label="Severity" data={SEVERITIES} value={f.severity} allowDeselect={false} onChange={(v) => set("severity", v ?? "medium")} />
        <Select label="Confidence" data={CONFIDENCES} value={f.confidence} allowDeselect={false} onChange={(v) => set("confidence", v ?? "potential")} />
      </Group>
      <div>
        <Text size="sm" fw={500} mb={4}>Matcher</Text>
        <SegmentedControl value={f.kind} onChange={(v) => set("kind", v as "regex" | "pycall" | "absent")}
          data={[{ label: "Regular expression (per line)", value: "regex" }, { label: "Python function call", value: "pycall" }, { label: "Required control missing (per file)", value: "absent" }]} />
      </div>
      {f.kind === "absent" ? (
        <>
          <TextInput label="Files to check (path pattern)" required value={f.files} error={errors.files} placeholder="(^|/)docker-compose\.ya?ml$"
            onChange={(e) => set("files", e.currentTarget.value)} description="Only files whose path matches are checked." />
          <TextInput label="Control that must be present" required value={f.pattern} error={errors.pattern} onChange={(e) => set("pattern", e.currentTarget.value)}
            description="Searched across the whole file. The rule reports once per file when this is NOT found." />
        </>
      ) : f.kind === "regex" ? (
        <>
          <TextInput label="Pattern" required value={f.pattern} error={errors.pattern} onChange={(e) => set("pattern", e.currentTarget.value)}
            description="Matched against each line. Nested quantifiers such as (a+)+ are refused." />
          <TextInput label="Exempt when the same line also matches (optional)" value={f.unless} onChange={(e) => set("unless", e.currentTarget.value)} />
        </>
      ) : (
        <>
          <TextInput label="Call pattern" required value={f.call} error={errors.call} placeholder="legacy\.unsafe_load" onChange={(e) => set("call", e.currentTarget.value)} />
          <Textarea label="Keyword must equal (one key=value per line, optional)" autosize minRows={1} value={f.kwEquals} error={errors.kwEquals}
            onChange={(e) => set("kwEquals", e.currentTarget.value)} />
          <Checkbox label="Only when the first argument is not a constant" checked={f.arg0Nonconst} onChange={(e) => set("arg0Nonconst", e.currentTarget.checked)} />
        </>
      )}
      <TextInput label="Languages (comma separated, * for any)" value={f.languages} onChange={(e) => set("languages", e.currentTarget.value)} />
      <Group grow align="flex-start">
        <TextInput label="CWE numbers" required value={f.cwe} error={errors.cwe} placeholder="89, 943" onChange={(e) => set("cwe", e.currentTarget.value)} />
        <TextInput label="OWASP categories" required value={f.owasp} error={errors.owasp} placeholder="A03:2021-Injection" onChange={(e) => set("owasp", e.currentTarget.value)} />
      </Group>
      <Textarea label="Remediation" required autosize minRows={2} value={f.remediation} error={errors.remediation} onChange={(e) => set("remediation", e.currentTarget.value)} />
      <div>
        <Text size="sm" fw={500}>Fixtures</Text>
        <Text size="xs" c="dimmed" mb={6}>Run through the real engine on save. The rule is rejected if any fixture disagrees with its expectation.</Text>
        <Stack gap="xs" role="group" aria-label="Fixtures">
          {f.fixtures.map((x, i) => (
            <Card key={i} withBorder padding="xs">
              <Group align="flex-end" mb={4}>
                <TextInput label="File name" size="xs" value={x.filename} onChange={(e) => setFixture(i, { filename: e.currentTarget.value })} />
                <Select label="Expectation" size="xs" allowDeselect={false} value={x.expect ? "match" : "no-match"}
                  data={[{ value: "match", label: "Must match" }, { value: "no-match", label: "Must not match" }]}
                  onChange={(v) => setFixture(i, { expect: v === "match" })} />
                <Button size="compact-xs" variant="subtle" color="red" disabled={f.fixtures.length <= 2}
                  aria-label={`Remove fixture ${i + 1}`} onClick={() => set("fixtures", f.fixtures.filter((_, j) => j !== i))}>Remove</Button>
              </Group>
              <Textarea aria-label={`Fixture ${i + 1} code`} autosize minRows={2} styles={{ input: { fontFamily: "monospace" } }}
                value={x.code} onChange={(e) => setFixture(i, { code: e.currentTarget.value })} />
            </Card>
          ))}
          {errors.fixtures && <Text size="xs" c="red">{errors.fixtures}</Text>}
          <Button size="xs" variant="light" w="fit-content" disabled={f.fixtures.length >= 6}
            onClick={() => set("fixtures", [...f.fixtures, { filename: "example.py", code: "", expect: false }])}>Add fixture</Button>
        </Stack>
      </div>
      <Group grow align="flex-end">
        <TextInput label="Change note (audited)" value={f.note} maxLength={300} onChange={(e) => set("note", e.currentTarget.value)} />
        <Switch label="Enabled for scans" checked={f.enabled} onChange={(e) => set("enabled", e.currentTarget.checked)} />
      </Group>
      {validate.isError && <ErrorAlert error={validate.error} title="The rule did not validate" />}
      {validate.data && (validate.data.valid
        ? <Alert color="green" role="status">Valid: the pattern compiles and every fixture behaves as expected.</Alert>
        : <Alert color="red" role="alert" title="Problems">{validate.data.problems.map((p) => <Text key={p} size="sm">• {p}</Text>)}</Alert>)}
      {save.isError && <ErrorAlert error={save.error} title="The rule was not saved" />}
      <Group justify="flex-end">
        <Button variant="default" onClick={onClose}>Cancel</Button>
        <Button variant="light" loading={validate.isPending} onClick={doValidate}>Validate</Button>
        <Button loading={save.isPending} onClick={doSave}>Save rule</Button>
      </Group>
    </Stack>
  );
}

function EditorModal({ ruleId, usedIds, revision, onClose }: { ruleId: string | null; usedIds: string[]; revision: number; onClose: () => void }) {
  const creating = ruleId === "new";
  const detail = useCustomRule(creating ? null : ruleId);
  return (
    <Modal opened={ruleId !== null} onClose={onClose} size="xl" title={creating ? "New custom rule" : `Edit ${ruleId ?? ""}`} closeOnClickOutside={false}>
      {creating ? (
        <RuleEditor initial={blankForm(nextFreeId(usedIds))} creating revision={revision} onClose={onClose} />
      ) : detail.data?.current ? (
        <RuleEditor key={`${ruleId}-${detail.data.current.version}`} initial={formFromDefinition(detail.data.current.definition, detail.data.current.enabled)}
          creating={false} revision={revision} onClose={onClose} />
      ) : detail.isError ? (
        <ErrorAlert error={detail.error} />
      ) : (
        <Text c="dimmed">Loading…</Text>
      )}
    </Modal>
  );
}

function HistoryModal({ ruleId, revision, onClose }: { ruleId: string | null; revision: number; onClose: () => void }) {
  const detail = useCustomRule(ruleId);
  const rollback = useRollbackCustomRule();
  return (
    <Modal opened={ruleId !== null} onClose={onClose} size="lg" title={`History of ${ruleId ?? ""}`}>
      <QueryState query={detail} loadingLabel="Loading history…">
        {(d) => (
          <Stack gap="sm">
            <Text size="xs" c="dimmed">History is append-only: a rollback adds a new version that copies the older one. The last 20 versions are kept.</Text>
            {rollback.isError && <ErrorAlert error={rollback.error} title="Rollback failed" />}
            <Table aria-label="Rule history">
              <Table.Thead><Table.Tr><Table.Th>Version</Table.Th><Table.Th>Change</Table.Th><Table.Th>When</Table.Th><Table.Th>Note</Table.Th><Table.Th /></Table.Tr></Table.Thead>
              <Table.Tbody>
                {d.history.map((h, i) => (
                  <Table.Tr key={h.version}>
                    <Table.Td>v{h.version}{i === 0 && !d.deleted ? " (current)" : ""}</Table.Td>
                    <Table.Td>{h.operation}{h.enabled ? "" : " (disabled)"}</Table.Td>
                    <Table.Td>{formatDateTime(h.saved_at)}</Table.Td>
                    <Table.Td>{h.note || "—"}</Table.Td>
                    <Table.Td>
                      {i > 0 && !h.deleted && (
                        <Button size="compact-sm" variant="light" aria-label={`Roll back to version ${h.version}`} loading={rollback.isPending}
                          onClick={() => ruleId && rollback.mutate({ id: ruleId, version: h.version, expectedRevision: revision }, {
                            onSuccess: () => { notifications.show({ color: "green", message: `Rolled back to v${h.version}` }); onClose(); },
                          })}>Roll back</Button>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Stack>
        )}
      </QueryState>
    </Modal>
  );
}

function ImportModal({ opened, revision, onClose }: { opened: boolean; revision: number; onClose: () => void }) {
  const imp = useImportCustomRules();
  const [text, setText] = useState("");
  const [replace, setReplace] = useState(false);
  const [parseError, setParseError] = useState("");
  const submit = () => {
    let rules: CustomRuleDefinition[];
    try {
      const data = JSON.parse(text) as { rules?: CustomRuleDefinition[] } | CustomRuleDefinition[];
      rules = Array.isArray(data) ? data : data.rules ?? [];
    } catch {
      setParseError("That is not valid JSON.");
      return;
    }
    if (rules.length === 0) { setParseError("The file contains no rules."); return; }
    setParseError("");
    imp.mutate({ rules, replace, expectedRevision: revision }, {
      onSuccess: (r) => { notifications.show({ color: "green", message: `Imported ${r.imported.length} rule(s)` }); setText(""); onClose(); },
    });
  };
  return (
    <Modal opened={opened} onClose={onClose} size="lg" title="Import custom rules">
      <Stack gap="sm">
        <Text size="sm" c="dimmed">Paste an exported rule file. Every rule is validated first; if any one is rejected, nothing is imported.</Text>
        <input type="file" accept="application/json,.json" aria-label="Rule file"
          onChange={(e) => { void e.currentTarget.files?.[0]?.text().then(setText); }} />
        <Textarea aria-label="Rule JSON" autosize minRows={6} maxRows={14} styles={{ input: { fontFamily: "monospace" } }} value={text} onChange={(e) => setText(e.currentTarget.value)} />
        <Checkbox label="Replace rules that already exist (adds a new version)" checked={replace} onChange={(e) => setReplace(e.currentTarget.checked)} />
        {parseError && <Text size="sm" c="red" role="alert">{parseError}</Text>}
        {imp.isError && <ErrorAlert error={imp.error} title="Nothing was imported" />}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>Cancel</Button>
          <Button loading={imp.isPending} disabled={!text.trim()} onClick={submit}>Import</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

export function CustomRulesCard() {
  const rules = useCustomRules();
  const setEnabled = useSetCustomRuleEnabled();
  const del = useDeleteCustomRule();
  const [editing, setEditing] = useState<string | null>(null);
  const [history, setHistory] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const [exportError, setExportError] = useState("");

  const doExport = () => {
    setExportError("");
    fetchCustomRuleExport().then((data) => {
      const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = "kavach-codeguard-rules.json";
      a.click();
      URL.revokeObjectURL(url);
    }, () => setExportError("The export failed."));
  };

  return (
    <Card component="section" aria-labelledby="cg-custom-h">
      <QueryState query={rules} loadingLabel="Loading custom rules…">
        {(d) => (
          <Stack gap="sm">
            <Group justify="space-between">
              <Title order={2} size="h4" id="cg-custom-h">Custom rules</Title>
              <Group gap="xs">
                <Badge variant="light">{d.items.length} of {d.limit}</Badge>
                <Button size="xs" variant="default" onClick={() => setImporting(true)}>Import</Button>
                <Button size="xs" variant="default" disabled={d.items.length === 0} onClick={doExport}>Export</Button>
                <Button size="xs" onClick={() => setEditing("new")} disabled={d.items.length >= d.limit}>New rule</Button>
              </Group>
            </Group>
            <Text size="sm" c="dimmed">
              Data-only regex or Python-call rules that run with the built-in rules in every scan. Each save is validated against its own fixtures and recorded in the audit log.
            </Text>
            {exportError && <Text size="sm" c="red" role="alert">{exportError}</Text>}
            {(setEnabled.isError || del.isError) && <ErrorAlert error={setEnabled.error ?? del.error} title="The change was not applied" />}
            {d.items.length === 0 ? (
              <EmptyState title="No custom rules yet">Create one, or import a rule file.</EmptyState>
            ) : (
              <Table aria-label="Custom rules" highlightOnHover>
                <Table.Thead>
                  <Table.Tr><Table.Th>ID</Table.Th><Table.Th>Name</Table.Th><Table.Th>Severity</Table.Th><Table.Th>Version</Table.Th><Table.Th>Enabled</Table.Th><Table.Th>Actions</Table.Th></Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {d.items.map((r) => (
                    <Table.Tr key={r.id}>
                      <Table.Td>{r.id}</Table.Td>
                      <Table.Td>{r.name}</Table.Td>
                      <Table.Td>{r.severity}</Table.Td>
                      <Table.Td>v{r.version}</Table.Td>
                      <Table.Td>
                        <Switch aria-label={`Enable ${r.id}`} checked={r.enabled} disabled={setEnabled.isPending}
                          onChange={(e) => setEnabled.mutate({ id: r.id, enabled: e.currentTarget.checked, expectedRevision: d.revision })} />
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4}>
                          <Button size="compact-sm" variant="subtle" aria-label={`Edit ${r.id}`} onClick={() => setEditing(r.id)}>Edit</Button>
                          <Button size="compact-sm" variant="subtle" aria-label={`History of ${r.id}`} onClick={() => setHistory(r.id)}>History</Button>
                          <Button size="compact-sm" variant="subtle" color="red" aria-label={`Delete ${r.id}`} onClick={() => setConfirmDelete(r.id)}>Delete</Button>
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
            <EditorModal key={editing ?? "closed"} ruleId={editing} usedIds={d.items.map((r) => r.id)} revision={d.revision} onClose={() => setEditing(null)} />
            <HistoryModal key={`h-${history ?? "closed"}`} ruleId={history} revision={d.revision} onClose={() => setHistory(null)} />
            <ImportModal opened={importing} revision={d.revision} onClose={() => setImporting(false)} />
            <Modal opened={confirmDelete !== null} onClose={() => setConfirmDelete(null)} title={`Delete ${confirmDelete ?? ""}?`} centered>
              <Stack>
                <Text size="sm">The rule stops running in scans immediately. The deletion is recorded in the audit log and cannot be undone from this page.</Text>
                <Group justify="flex-end">
                  <Button variant="default" onClick={() => setConfirmDelete(null)}>Keep rule</Button>
                  <Button color="red" loading={del.isPending}
                    onClick={() => confirmDelete && del.mutate({ id: confirmDelete, expectedRevision: d.revision }, {
                      onSuccess: () => { notifications.show({ color: "green", message: `Deleted ${confirmDelete}` }); setConfirmDelete(null); },
                    })}>Delete rule</Button>
                </Group>
              </Stack>
            </Modal>
          </Stack>
        )}
      </QueryState>
    </Card>
  );
}
