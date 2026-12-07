import { Alert, Badge, Button, Card, Drawer, Group, Select, Stack, Table, Text, Textarea, TextInput, Title } from "@mantine/core";
import { useState } from "react";
import { useCodeGuardRule, useCodeGuardRules, useRunRuleLab, useTestRule } from "../api/hooks";
import { PageHeader } from "../components/PageHeader";
import { CustomRulesCard } from "./CodeGuardCustomRules";
import { EmptyState, ErrorAlert, QueryState } from "../components/QueryState";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

function RuleDrawer({ ruleId, onClose }: { ruleId: string | null; onClose: () => void }) {
  const rule = useCodeGuardRule(ruleId);
  return (
    <Drawer opened={Boolean(ruleId)} onClose={onClose} position="right" size="lg" title={ruleId ?? ""}>
      {rule.data ? (
        <Stack gap="sm">
          <Title order={3} size="h4">{rule.data.name}</Title>
          <Text size="sm">{rule.data.description}</Text>
          <Group gap="xs">
            <Badge>{rule.data.severity}</Badge>
            <Badge variant="light">{rule.data.confidence}</Badge>
            <Badge variant="outline">{rule.data.category}</Badge>
            <Badge variant="outline">{rule.data.kind}</Badge>
            <Badge variant="outline">v{rule.data.version}</Badge>
          </Group>
          <Text size="sm">Languages: {rule.data.languages.join(", ")}</Text>
          {rule.data.cwe.length > 0 && <Text size="sm">CWE: {rule.data.cwe.join(", ")}</Text>}
          {rule.data.owasp.length > 0 && <Text size="sm">OWASP: {rule.data.owasp.join(", ")}</Text>}
          <Text size="sm" fw={600}>Remediation</Text>
          <Text size="sm">{rule.data.remediation}</Text>
          {rule.data.secure_example && (
            <>
              <Text size="sm" fw={600}>Secure example</Text>
              <pre style={{ margin: 0, whiteSpace: "pre-wrap" }}>{rule.data.secure_example}</pre>
            </>
          )}
          <Text size="sm" fw={600}>Detection (data only, no executable code)</Text>
          <pre style={{ margin: 0, whiteSpace: "pre-wrap" }}>{JSON.stringify(rule.data.detection ?? {}, null, 2)}</pre>
          <Text size="sm" fw={600}>Fixtures ({rule.data.fixtures.positive} positive, {rule.data.fixtures.negative} negative)</Text>
          {(rule.data.fixture_cases ?? []).map((f, i) => (
            <div key={i}>
              <Badge color={f.expect ? "red" : "green"} variant="light">{f.expect ? "must match" : "must not match"}</Badge>{" "}
              <Text span size="xs" c="dimmed">{f.filename}</Text>
              <pre style={{ margin: 0, whiteSpace: "pre-wrap" }}>{f.code}</pre>
            </div>
          ))}
        </Stack>
      ) : rule.isError ? (
        <ErrorAlert error={rule.error} />
      ) : (
        <Text c="dimmed">Loading…</Text>
      )}
    </Drawer>
  );
}

function RuleLab() {
  const lab = useRunRuleLab();
  return (
    <Card component="section" aria-labelledby="cg-lab-h">
      <Group justify="space-between" mb="xs">
        <Title order={2} size="h4" id="cg-lab-h">Rule lab</Title>
        <Button loading={lab.isPending} onClick={() => lab.mutate(undefined)}>Run rule lab</Button>
      </Group>
      <Text size="sm" c="dimmed" mb="sm">
        Replays every rule&apos;s embedded positive and negative fixtures against the current engine and reports real pass/fail results.
      </Text>
      {lab.isError && <ErrorAlert error={lab.error} title="Rule lab failed to run" />}
      {lab.data && (
        <Stack gap="xs">
          <Alert color={lab.data.passed ? "green" : "red"} role="status">
            {lab.data.passed
              ? `All ${lab.data.total} rules passed their fixtures.`
              : `${lab.data.failed.length} of ${lab.data.total} rules failed: ${lab.data.failed.join(", ")}`}
          </Alert>
          {lab.data.results.filter((r) => !r.passed).map((r) => (
            <Text key={r.rule_id} size="sm">{r.rule_id}: {r.failures.join("; ")}</Text>
          ))}
        </Stack>
      )}
    </Card>
  );
}

function RuleTester() {
  const test = useTestRule();
  const [kind, setKind] = useState<string>("regex");
  const [pattern, setPattern] = useState("");
  const [call, setCall] = useState("");
  const [filename, setFilename] = useState("a.py");
  const [code, setCode] = useState("");
  const run = () =>
    test.mutate({
      rule: kind === "regex" ? { kind: "regex", pattern } : { kind: "pycall", call },
      filename,
      code,
    });
  return (
    <Card component="section" aria-labelledby="cg-test-h">
      <Title order={2} size="h4" id="cg-test-h" mb="xs">Test a rule on a snippet</Title>
      <Text size="sm" c="dimmed" mb="sm">Nothing is saved. The snippet is analysed as text and never executed.</Text>
      <Stack gap="sm">
        <Group grow align="flex-end">
          <Select label="Matcher" data={[{ value: "regex", label: "Regular expression" }, { value: "pycall", label: "Python call" }]}
            value={kind} onChange={(v) => setKind(v ?? "regex")} allowDeselect={false} />
          {kind === "regex" ? (
            <TextInput label="Pattern" value={pattern} onChange={(e) => setPattern(e.currentTarget.value)} />
          ) : (
            <TextInput label="Call pattern" placeholder="subprocess\.\w+" value={call} onChange={(e) => setCall(e.currentTarget.value)} />
          )}
          <TextInput label="File name" value={filename} onChange={(e) => setFilename(e.currentTarget.value)} />
        </Group>
        <Textarea label="Code snippet" autosize minRows={4} value={code} onChange={(e) => setCode(e.currentTarget.value)} />
        <Group justify="flex-end">
          <Button loading={test.isPending} disabled={!code.trim() || !(kind === "regex" ? pattern : call)} onClick={run}>Test</Button>
        </Group>
        {test.isError && <ErrorAlert error={test.error} title="The rule could not be tested" />}
        {test.data && (
          <Stack gap="xs" role="status">
            <Text size="sm">{test.data.matches.length} match(es). {test.data.note}</Text>
            {test.data.matches.map((m, i) => (
              <Text key={i} size="sm" ff="monospace">line {m.line}: {m.code} ({m.severity}/{m.confidence})</Text>
            ))}
          </Stack>
        )}
      </Stack>
    </Card>
  );
}

export function CodeGuardRulesPage() {
  const [q, setQ] = useState("");
  const [category, setCategory] = useState<string | null>(null);
  const [language, setLanguage] = useState<string | null>(null);
  const [severity, setSeverity] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const rules = useCodeGuardRules({ q: q || undefined, category: category ?? undefined, language: language ?? undefined, severity: severity ?? undefined });
  // filter options come from the unfiltered catalog so choosing one never hides the others
  const all = useCodeGuardRules({});
  const cats = [...new Set((all.data?.items ?? []).map((r) => r.category))].sort();
  const langs = [...new Set((all.data?.items ?? []).flatMap((r) => r.languages))].filter((l) => l !== "*").sort();
  return (
    <>
      <PageHeader
        title="CodeGuard security rules"
        description="Versioned, data-only detection rules with embedded test fixtures."
        crumbs={[{ label: "CodeGuard", to: "/codeguard" }, { label: "Rules" }]}
      />
      <Stack gap="lg">
        <Card component="section" aria-labelledby="cg-rules-h">
          <Group justify="space-between" mb="sm">
            <Title order={2} size="h4" id="cg-rules-h">Rule catalog</Title>
            {rules.data && <Badge variant="light">{rules.data.total} rules · catalog {rules.data.catalog_version}</Badge>}
          </Group>
          <Group mb="sm" align="flex-end">
            <TextInput label="Search" value={q} onChange={(e) => setQ(e.currentTarget.value)} />
            <Select label="Category" clearable data={cats} value={category} onChange={setCategory} />
            <Select label="Language" clearable data={langs} value={language} onChange={setLanguage} />
            <Select label="Severity" clearable data={SEVERITIES} value={severity} onChange={setSeverity} />
          </Group>
          <QueryState query={rules} loadingLabel="Loading rules…">
            {(d) =>
              d.items.length === 0 ? (
                <EmptyState title="No rules match these filters" />
              ) : (
                <Table aria-label="Rules" highlightOnHover>
                  <Table.Thead>
                    <Table.Tr><Table.Th>ID</Table.Th><Table.Th>Name</Table.Th><Table.Th>Category</Table.Th><Table.Th>Severity</Table.Th><Table.Th>Languages</Table.Th><Table.Th>Fixtures</Table.Th><Table.Th /></Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {d.items.map((r) => (
                      <Table.Tr key={r.id}>
                        <Table.Td>{r.id}{r.source === "custom" && <Badge ml={6} size="xs" variant="light">custom</Badge>}</Table.Td>
                        <Table.Td>{r.name}</Table.Td>
                        <Table.Td>{r.category}</Table.Td>
                        <Table.Td>{r.severity}</Table.Td>
                        <Table.Td>{r.languages.join(", ")}</Table.Td>
                        <Table.Td>{r.fixtures.positive}+ / {r.fixtures.negative}−</Table.Td>
                        <Table.Td><Button size="compact-sm" variant="subtle" onClick={() => setOpen(r.id)} aria-label={`View rule ${r.id}`}>View</Button></Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              )
            }
          </QueryState>
        </Card>
        <CustomRulesCard />
        <RuleLab />
        <RuleTester />
      </Stack>
      <RuleDrawer ruleId={open} onClose={() => setOpen(null)} />
    </>
  );
}
