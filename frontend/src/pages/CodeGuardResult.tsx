import { Alert, Badge, Card, Code, Group, List, Progress, Select, SimpleGrid, Stack, Table, Text, TextInput, Title } from "@mantine/core";
import { useState } from "react";
import { useCodeGuardCompare, useRecords, useScanResult } from "../api/hooks";
import type {
  CodeGuardCompare,
  CodeGuardCoverage,
  CodeGuardEndpoint,
  CodeGuardEvidence,
  CodeGuardFindingsFile,
  CodeGuardSummary,
  ScanJob,
} from "../api/types";
import { EmptyState, QueryState } from "../components/QueryState";
import { humanize } from "../lib/format";
import { SeverityBar, SeverityGlyph, SeverityTiles, StackedBar } from "../components/SeverityChart";
import { severityToken } from "../theme/tokens";

const SEV_ORDER = ["critical", "high", "medium", "low", "info"];

function Stat({ label, value }: { label: string; value: number | string }) {
  return (
    <Card withBorder padding="sm">
      <Text size="xs" c="dimmed">{label}</Text>
      <Text fw={700} size="xl">{value}</Text>
    </Card>
  );
}

function NotReady({ scan }: { scan: ScanJob }) {
  return (
    <Text size="sm" c="dimmed">
      {["queued", "validating", "running"].includes(scan.state)
        ? "Results are written when the scan finishes."
        : "This scan produced no CodeGuard results."}
    </Text>
  );
}

/** Severity distribution: shared tiles plus a proportional bar. */
function SeverityOverview({ counts }: { counts: Record<string, number> }) {
  return (
    <Stack gap="xs">
      <SeverityTiles counts={counts} />
      <SeverityBar counts={counts} />
    </Stack>
  );
}

const SevBadge = ({ severity }: { severity: string }) => (
  <Badge color={severityToken(severity).mantine} variant="light" className="kv-sev" data-sev={severity === "info" ? "informational" : severity} leftSection={<SeverityGlyph severity={severity} />}>{severity}</Badge>
);

export function CodeGuardSummaryPanel({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const summary = useScanResult<CodeGuardSummary>(scan.project_id, scan.scan_id, "codeguard_summary", ready);
  if (!ready) return <NotReady scan={scan} />;
  return (
    <QueryState query={summary} loadingLabel="Loading CodeGuard summary…">
      {(s) => (
        <Stack gap="md">
          {s.completeness === "partial" ? (
            <Alert color="orange" title="Partial analysis" role="alert">
              {s.failed_engines.length > 0
                ? `These engines did not complete: ${s.failed_engines.map(humanize).join(", ")}. Results below are incomplete.`
                : "Some files or analyses were skipped; see the coverage and warnings tabs."}
            </Alert>
          ) : (
            <Alert color="green" variant="light" role="status">All selected engines completed.</Alert>
          )}
          <SimpleGrid cols={{ base: 2, sm: 4 }}>
            <Stat label="Findings" value={s.findings_total} />
            <Stat label="New" value={s.findings_created} />
            <Stat label="Re-observed" value={s.findings_reobserved} />
            <Stat label="API endpoints" value={s.endpoints} />
          </SimpleGrid>
          <SeverityOverview counts={s.findings_by_severity} />
          <Group gap="xs">
            <Badge variant="outline">engine {s.engine_version} · rules {s.rule_catalog} · {s.rules_enabled} enabled</Badge>
            {s.duplicates_merged > 0 && <Badge variant="outline">{s.duplicates_merged} duplicate(s) merged</Badge>}
          </Group>
          <Card withBorder component="section" aria-labelledby="cg-eng-h">
            <Title order={2} size="h4" id="cg-eng-h" mb="sm">Engines</Title>
            <Table>
              <Table.Thead>
                <Table.Tr><Table.Th scope="col">Engine</Table.Th><Table.Th scope="col">Status</Table.Th><Table.Th scope="col">Findings</Table.Th><Table.Th scope="col">Files</Table.Th><Table.Th scope="col">Detail</Table.Th></Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {s.engines.map((e) => (
                  <Table.Tr key={e.name}>
                    <Table.Th scope="row">{humanize(e.name)}</Table.Th>
                    <Table.Td><Badge color={e.status === "completed" ? "green" : e.status === "skipped" ? "gray" : "red"} variant="light">{e.status}</Badge></Table.Td>
                    <Table.Td>{e.findings}</Table.Td>
                    <Table.Td>{e.files_analyzed}</Table.Td>
                    <Table.Td>{e.error || e.warnings.join("; ") || "—"}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Card>
          {s.history_note && <Text size="sm" c="dimmed">{s.history_note}</Text>}
          {s.suppressed.length > 0 && (
            <Card withBorder component="section" aria-labelledby="cg-sup-h">
              <Title order={2} size="h4" id="cg-sup-h" mb="sm">Hidden or suppressed ({s.suppressed.length})</Title>
              {s.suppressed.some((x) => x.source === "triage") && (
                <Text size="sm" c="dimmed" mb="xs">Rows marked TRI were set aside by triage as certain noise. Scan again with triage off to get the full list, or add a triage_keep entry to .codeguard-suppressions.json to keep one visible.</Text>
              )}
              <List size="sm">
                {s.suppressed.map((x, i) => <List.Item key={i}>{x.rule ? `${x.rule}: ` : ""}{x.rule_id} at {x.path}:{x.line} — {x.reason}</List.Item>)}
              </List>
            </Card>
          )}
          {s.limitations.length > 0 && (
            <Card withBorder component="section" aria-labelledby="cg-lim2-h">
              <Title order={2} size="h4" id="cg-lim2-h" mb="sm">Limitations of this scan</Title>
              <List size="sm">{s.limitations.map((l) => <List.Item key={l}>{l}</List.Item>)}</List>
            </Card>
          )}
        </Stack>
      )}
    </QueryState>
  );
}

function CodeBlock({ code, line, label }: { code: string; line?: number; label?: string }) {
  return (
    <Code block aria-label={label} style={{ whiteSpace: "pre-wrap" }}>
      {line !== undefined ? `${line}: ` : ""}{code}
    </Code>
  );
}

function EvidenceCard({ f }: { f: CodeGuardEvidence }) {
  return (
    <Card withBorder component="article" aria-label={`${f.rule_id} ${f.path}:${f.line}`} style={{ borderLeft: `5px solid ${severityToken(f.severity).hex}` }}>
      <Stack gap="sm">
        <Group justify="space-between" align="flex-start" wrap="nowrap">
          <Group gap="xs">
            <SevBadge severity={f.severity} />
            <Text fw={600}>{f.title}</Text>
          </Group>
          <Text size="xs" c="dimmed" ta="right">{f.rule_id} · {f.engine} · <Badge variant="outline" size="xs">{f.confidence}</Badge></Text>
        </Group>

        <div className="kv-block kv-block-issue" style={{ padding: "8px 12px", background: "var(--kv-surface-2)" }}>
          <Text size="xs" fw={700} tt="uppercase" c="blue.7" style={{ letterSpacing: "0.06em" }}>Issue</Text>
          <Text size="sm">{f.message}</Text>
          {f.explanation && <Text size="sm" c="dimmed">{f.explanation}</Text>}
          {f.impact && <Text size="sm"><b>Impact:</b> {f.impact}</Text>}
        </div>

        <div className="kv-block kv-block-evidence" style={{ padding: "8px 12px", background: "var(--kv-surface-2)" }}>
          <Text size="xs" fw={700} tt="uppercase" c="gray.7" style={{ letterSpacing: "0.06em" }}>Evidence</Text>
          <Text size="sm"><Code>{f.path}:{f.line}</Code></Text>
          {f.code && <CodeBlock code={f.code} line={f.line} label="Flagged line" />}
          {f.trace.length > 0 && (
            <div>
              <Text size="sm" fw={600} mb={4} mt={4}>Data-flow trace (source → sink)</Text>
              <List type="ordered" size="sm" spacing={4}>
                {f.trace.map((t, i) => (
                  <List.Item key={i}>
                    <Badge size="xs" variant="light" mr={6}>{t.kind}</Badge>
                    <Code>{t.path}:{t.line}</Code> — {t.description}
                    {t.code && <CodeBlock code={t.code} line={t.line} />}
                  </List.Item>
                ))}
              </List>
            </div>
          )}
        </div>

        <div className="kv-block kv-block-solution" style={{ padding: "8px 12px" }}>
          <Text size="xs" fw={700} tt="uppercase" c="green.8" style={{ letterSpacing: "0.06em" }}>Solution</Text>
          {f.remediation ? <Text size="sm"><b>Fix:</b> {f.remediation}</Text> : <Text size="sm" c="dimmed">No remediation guidance is recorded for this rule.</Text>}
          {f.secure_example && <CodeBlock code={f.secure_example} label="Secure example" />}
        </div>

        {(f.cwe.length > 0 || f.owasp.length > 0) && (
          <Group gap={4}>
            {f.cwe.map((c) => <Badge key={`c${c}`} variant="outline" size="sm">CWE-{c}</Badge>)}
            {f.owasp.map((o) => <Badge key={o} variant="outline" size="sm" color="grape">{o}</Badge>)}
          </Group>
        )}
      </Stack>
    </Card>
  );
}

export function CodeGuardFindingsTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const data = useScanResult<CodeGuardFindingsFile>(scan.project_id, scan.scan_id, "codeguard_findings", ready);
  const [sev, setSev] = useState<string | null>(null);
  const [engine, setEngine] = useState<string | null>(null);
  const [q, setQ] = useState("");
  if (!ready) return <NotReady scan={scan} />;
  return (
    <QueryState query={data} loadingLabel="Loading findings…">
      {(d) => {
        const engines = [...new Set(d.findings.map((f) => f.engine))].sort();
        const rows = d.findings
          .filter((f) => (!sev || f.severity === sev) && (!engine || f.engine === engine))
          .filter((f) => !q.trim() || `${f.title} ${f.path} ${f.rule_id} ${f.message}`.toLowerCase().includes(q.trim().toLowerCase()))
          .sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));
        return (
          <Stack gap="md">
            <SeverityOverview counts={d.findings.reduce<Record<string, number>>((m, f) => ({ ...m, [f.severity]: (m[f.severity] ?? 0) + 1 }), {})} />
            <Group align="flex-end">
              <TextInput label="Search" placeholder="Title, file, rule…" value={q} onChange={(e) => setQ(e.currentTarget.value)} />
              <Select label="Severity" clearable data={SEV_ORDER} value={sev} onChange={setSev} />
              <Select label="Engine" clearable data={engines} value={engine} onChange={setEngine} />
              <Text size="sm" c="dimmed">{rows.length} of {d.findings.length} finding(s)</Text>
            </Group>
            {rows.length === 0 ? (
              <EmptyState title={d.findings.length === 0 ? "No findings" : "No findings match these filters"}>
                {d.findings.length === 0 ? "The selected engines reported nothing. Check the coverage tab for what was analysed." : undefined}
              </EmptyState>
            ) : (
              rows.map((f) => <EvidenceCard key={f.fingerprint} f={f} />)
            )}
          </Stack>
        );
      }}
    </QueryState>
  );
}

const AUTH_COLOR: Record<CodeGuardEndpoint["auth"], string> = { required: "green", public: "blue", "none-detected": "red", unknown: "gray" };

export function CodeGuardApiTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const inv = useScanResult<{ endpoints: CodeGuardEndpoint[] }>(scan.project_id, scan.scan_id, "codeguard_api_inventory", ready);
  if (!ready) return <NotReady scan={scan} />;
  return (
    <QueryState query={inv} loadingLabel="Loading API inventory…">
      {(d) =>
        d.endpoints.length === 0 ? (
          <EmptyState title="No API endpoints detected">No supported web-framework route declarations were found in the analysed files.</EmptyState>
        ) : (
          <Stack gap="xs">
            <Text size="xs" c="dimmed">
              Auth status reflects only controls visible in the repository; “none detected” is not proof of absence (gateways and proxies are invisible).
            </Text>
            <Table aria-label="API inventory" highlightOnHover>
              <Table.Thead>
                <Table.Tr><Table.Th>Method</Table.Th><Table.Th>Path</Table.Th><Table.Th>Framework</Table.Th><Table.Th>Authentication</Table.Th><Table.Th>Authorization</Table.Th><Table.Th>Location</Table.Th></Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {d.endpoints.map((e, i) => (
                  <Table.Tr key={i}>
                    <Table.Td>{e.method}</Table.Td>
                    <Table.Td><Code>{e.path}</Code></Table.Td>
                    <Table.Td>{e.framework}</Table.Td>
                    <Table.Td><Badge color={AUTH_COLOR[e.auth]} variant="light" title={e.auth_evidence}>{e.auth}</Badge></Table.Td>
                    <Table.Td>{e.authz}</Table.Td>
                    <Table.Td><Code>{e.file}:{e.line}</Code></Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Stack>
        )
      }
    </QueryState>
  );
}

export function CodeGuardCoverageTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const cov = useScanResult<CodeGuardCoverage>(scan.project_id, scan.scan_id, "codeguard_coverage", ready);
  if (!ready) return <NotReady scan={scan} />;
  return (
    <QueryState query={cov} loadingLabel="Loading coverage…">
      {(c) => (
        <Stack gap="md">
          {c.truncated && <Alert color="orange" role="alert">The repository exceeded a size or file-count cap; analysis covers only part of it.</Alert>}
          <SimpleGrid cols={{ base: 2, sm: 3 }}>
            <Stat label="Files analysed" value={c.analyzed_files} />
            <Stat label="Config files" value={c.config_files} />
            <Stat label="Manifests" value={c.manifests.length} />
          </SimpleGrid>
          <Card withBorder component="section" aria-labelledby="cg-lang-h">
            <Title order={2} size="h4" id="cg-lang-h" mb="sm">Languages</Title>
            <Table>
              <Table.Thead><Table.Tr><Table.Th>Language</Table.Th><Table.Th>Files</Table.Th><Table.Th>Lines</Table.Th><Table.Th>Share</Table.Th><Table.Th>Frameworks</Table.Th></Table.Tr></Table.Thead>
              <Table.Tbody>
                {Object.entries(c.languages).map(([k, v]) => (
                  <Table.Tr key={k}><Table.Td>{k}</Table.Td><Table.Td>{v.files}</Table.Td><Table.Td>{v.lines}</Table.Td><Table.Td style={{ minWidth: 120 }}>{v.share_pct}%<Progress value={v.share_pct} size="xs" mt={2} aria-hidden="true" /></Table.Td><Table.Td>{v.frameworks.join(", ") || "—"}</Table.Td></Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Card>
          {Object.keys(c.unsupported_source_files).length > 0 && (
            <Card withBorder component="section" aria-labelledby="cg-unsup-h">
              <Title order={2} size="h4" id="cg-unsup-h" mb="sm">Source files in languages CodeGuard does not analyse</Title>
              <List size="sm">{Object.entries(c.unsupported_source_files).map(([k, n]) => <List.Item key={k}>{k}: {n} file(s)</List.Item>)}</List>
            </Card>
          )}
          {c.skipped.length > 0 && (
            <Card withBorder component="section" aria-labelledby="cg-skip-h">
              <Title order={2} size="h4" id="cg-skip-h" mb="sm">Skipped</Title>
              <List size="sm">{c.skipped.map((x, i) => <List.Item key={i}>{x}</List.Item>)}</List>
            </Card>
          )}
        </Stack>
      )}
    </QueryState>
  );
}

function CompareResult({ projectId, base, head }: { projectId: string; base: string; head: string }) {
  const cmp = useCodeGuardCompare(projectId, base, head);
  if (!base || !head || base === head) return null;
  return (
    <QueryState query={cmp} loadingLabel="Comparing scans…">
      {(c: CodeGuardCompare) => (
        <Stack gap="sm">
          {/* Counts as text tiles (read by screen readers) plus a proportional bar. */}
          <div className="kv-diff" role="status" aria-label="Comparison summary">
            <div data-kind="new"><b>{c.summary.new}</b><span>New</span></div>
            <div data-kind="fixed"><b>{c.summary.fixed}</b><span>Fixed</span></div>
            <div data-kind="same"><b>{c.summary.unchanged}</b><span>Unchanged</span></div>
          </div>
          <StackedBar
            segments={[
              { key: "new", label: "New", value: c.summary.new, color: "var(--kv-sev-critical)" },
              { key: "fixed", label: "Fixed", value: c.summary.fixed, color: "#2f9e44" },
              { key: "same", label: "Unchanged", value: c.summary.unchanged, color: "var(--kv-sev-informational)" },
            ]}
          />
          {(["new", "fixed"] as const).map((k) => (
            <Card key={k} withBorder component="section" aria-label={`${k} findings`}>
              <Title order={3} size="h5" mb="xs">{k === "new" ? `New in this scan (${c[k].length})` : `Fixed since the base scan (${c[k].length})`}</Title>
              {c[k].length === 0 ? <Text size="sm" c="dimmed">None.</Text> : (
                <Table.ScrollContainer minWidth={420}>
                  <Table verticalSpacing={6}>
                    <Table.Thead><Table.Tr><Table.Th scope="col">Severity</Table.Th><Table.Th scope="col">Finding</Table.Th><Table.Th scope="col">Location</Table.Th></Table.Tr></Table.Thead>
                    <Table.Tbody>
                      {c[k].map((f) => (
                        <Table.Tr key={f.fingerprint}>
                          <Table.Td><SevBadge severity={f.severity} /></Table.Td>
                          <Table.Td>{f.title}</Table.Td>
                          <Table.Td><Code>{f.path}:{f.line}</Code></Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              )}
            </Card>
          ))}
        </Stack>
      )}
    </QueryState>
  );
}

export function CodeGuardCompareTab({ scan }: { scan: ScanJob }) {
  const scans = useRecords<ScanJob>("scans", { project_id: scan.project_id, limit: 200 });
  const [base, setBase] = useState<string | null>(null);
  return (
    <QueryState query={scans} loadingLabel="Loading scans…">
      {(p) => {
        const others = p.items.filter((s) => s.module === "codeguard" && s.scan_id !== scan.scan_id && s.output_refs.includes("work/codeguard_findings.json"));
        if (others.length === 0) return <EmptyState title="Nothing to compare with">Run another CodeGuard scan on this project to compare results.</EmptyState>;
        return (
          <Stack gap="md">
            <Select label="Compare this scan against (older)" placeholder="Choose a base scan" value={base} onChange={setBase}
              data={others.map((s) => ({ value: s.scan_id, label: `${s.finished_at ?? s.created_at} (${s.scan_id.slice(0, 8)})` }))} />
            {base && <CompareResult projectId={scan.project_id} base={base} head={scan.scan_id} />}
          </Stack>
        );
      }}
    </QueryState>
  );
}
