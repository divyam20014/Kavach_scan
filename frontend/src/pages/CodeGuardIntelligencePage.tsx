import { Alert, Anchor, Badge, Card, Group, Select, SimpleGrid, Stack, Table, Text, Title } from "@mantine/core";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useCodeGuardDashboard } from "../api/codeguardIntel";
import type { CodeGuardDashboard, RuntimeStatus } from "../api/codeguardIntel";
import { PageHeader } from "../components/PageHeader";
import { EmptyState, QueryState } from "../components/QueryState";
import { formatDateTime, humanize } from "../lib/format";
import { REACH_LABEL, RUNTIME_LABEL, Sev, Stat } from "./CodeGuardIntel";

const SEVS = ["critical", "high", "medium", "low"] as const;
const SEV_FILL: Record<string, string> = {
  critical: "var(--mantine-color-red-6)", high: "var(--mantine-color-orange-6)", medium: "var(--mantine-color-yellow-6)", low: "var(--mantine-color-blue-5)",
};

/** Stacked bars of findings by severity per scan. The table beneath carries the same numbers for screen readers. */
function TrendChart({ d }: { d: CodeGuardDashboard }) {
  const rows = d.trend.slice(-20);
  const max = Math.max(1, ...rows.map((r) => r.findings));
  const bw = 34, gap = 14, h = 140;
  const width = rows.length * (bw + gap) + gap;
  return (
    <Stack gap="xs">
      <svg role="img" aria-label="Findings by severity for each scan, oldest first" viewBox={`0 0 ${width} ${h + 24}`} width="100%" style={{ maxWidth: Math.max(width, 260) }}>
        {rows.map((r, i) => {
          let y = h;
          return (
            <g key={r.scan_id} transform={`translate(${gap + i * (bw + gap)},0)`}>
              {SEVS.map((s) => {
                const n = r.by_severity[s] ?? 0;
                const bh = (n / max) * h;
                y -= bh;
                return bh > 0 ? <rect key={s} x={0} y={y} width={bw} height={bh} fill={SEV_FILL[s]}><title>{`${s}: ${n}`}</title></rect> : null;
              })}
              <text x={bw / 2} y={h + 14} fontSize={10} textAnchor="middle" fill="currentColor">{r.findings}</text>
              {r.regression && <text x={bw / 2} y={12} fontSize={12} textAnchor="middle" fill="var(--mantine-color-red-6)">!</text>}
            </g>
          );
        })}
      </svg>
      <Group gap="md">{SEVS.map((s) => <Group gap={4} key={s}><span style={{ width: 10, height: 10, background: SEV_FILL[s], display: "inline-block" }} /><Text size="xs">{s}</Text></Group>)}<Text size="xs" c="dimmed">! = regression detected against the previous scan</Text></Group>
      <Table withTableBorder aria-label="Scan trend">
        <Table.Thead><Table.Tr><Table.Th>Scan</Table.Th><Table.Th>Finished</Table.Th><Table.Th>Commit</Table.Th><Table.Th>Total</Table.Th><Table.Th>New</Table.Th><Table.Th>Fixed</Table.Th><Table.Th>Reopened</Table.Th><Table.Th>Regression</Table.Th></Table.Tr></Table.Thead>
        <Table.Tbody>
          {rows.map((r) => (
            <Table.Tr key={r.scan_id}>
              <Table.Td>{r.baseline ? <Badge size="xs" mr={4}>baseline</Badge> : null}{r.scan_id.slice(-8)}</Table.Td>
              <Table.Td>{formatDateTime(r.finished_at)}</Table.Td>
              <Table.Td>{r.commit ? r.commit.slice(0, 8) : "–"}</Table.Td>
              <Table.Td>{r.findings}</Table.Td>
              <Table.Td>{r.new ?? "–"}</Table.Td><Table.Td>{r.fixed ?? "–"}</Table.Td><Table.Td>{r.reopened ?? "–"}</Table.Td>
              <Table.Td>{r.regression === null ? "–" : r.regression ? "yes" : "no"}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Stack>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <Card withBorder padding="md" component="section" aria-label={title}>
      <Stack gap="sm"><Title order={3} size="h5">{title}</Title>{children}</Stack>
    </Card>
  );
}

export function CodeGuardIntelligencePage() {
  const { projectId = "" } = useParams();
  const [scanId, setScanId] = useState("");
  const q = useCodeGuardDashboard(projectId, scanId);
  return (
    <Stack gap="lg">
      <PageHeader title="CodeGuard security intelligence" description="Every figure on this page is a count over stored scan results and finding records of this project; nothing is estimated." />
      <QueryState query={q} loadingLabel="Loading security intelligence…">
        {(d) => d.empty ? (
          <EmptyState title="No CodeGuard results yet">{d.reason ?? "Run a CodeGuard scan to populate this page."}</EmptyState>
        ) : (
          <Stack gap="lg">
            <Group>
              <Select label="Scan" value={scanId || d.scan.scan_id} onChange={(v) => setScanId(v ?? "")} w={420}
                data={d.trend.map((t) => ({ value: t.scan_id, label: `${formatDateTime(t.finished_at)} · ${t.branch}${t.commit ? ` · ${t.commit.slice(0, 8)}` : ""}` })).reverse()} />
              <Text size="sm" c="dimmed" mt={24}>Branch {d.branch}. Branches with scans: {d.branches.join(", ")}.</Text>
            </Group>
            {d.scan.completeness !== "complete" && <Alert color="orange" title="Partial scan" role="alert">An engine failed or was skipped in this scan, so the figures below are incomplete.</Alert>}

            <Section title="Repository security posture">
              <SimpleGrid cols={{ base: 2, sm: 4 }}>
                <Stat label="Routes" value={d.posture.routes} />
                <Stat label="With authentication" value={d.posture.routes_with_authentication} />
                <Stat label="No authentication detected" value={d.posture.routes_unauthenticated} />
                <Stat label="With authorization check" value={d.posture.routes_with_authorization} />
                <Stat label="Open critical + high" value={d.posture.open_critical_or_high} />
                <Stat label="Secrets" value={d.posture.secrets} />
                <Stat label="Attack paths" value={d.attack_paths.summary.total ?? 0} />
                <Stat label="Regression scans" value={d.regression_scans} />
              </SimpleGrid>
              <Text size="xs" c="dimmed">Counts, not a score: controls outside the repository (gateway, WAF) are invisible to static analysis.</Text>
            </Section>

            <Section title="Vulnerability trend">
              <TrendChart d={d} />
            </Section>

            <Section title="New versus existing findings">
              {d.vs_baseline ? (
                <SimpleGrid cols={{ base: 2, sm: 5 }}>
                  <Stat label="New since baseline" value={d.vs_baseline.new} /><Stat label="Existing" value={d.vs_baseline.existing} /><Stat label="Fixed" value={d.vs_baseline.fixed} />
                  <Stat label="Reopened" value={d.vs_baseline.reopened} /><Stat label="Not assessed" value={d.vs_baseline.not_assessed} />
                </SimpleGrid>
              ) : <Text size="sm" c="dimmed">This scan is the baseline for its branch; later scans are compared with it.</Text>}
              {d.vs_baseline && <Text size="xs" c="dimmed">Baseline {d.vs_baseline.baseline_scan} ({d.vs_baseline.baseline_reason}).</Text>}
            </Section>

            <Section title="Reachability">
              <SimpleGrid cols={{ base: 2, sm: 4 }}>
                {Object.entries(REACH_LABEL).map(([k, label]) => <Stat key={k} label={label} value={d.reachability.by_state[k] ?? 0} />)}
              </SimpleGrid>
              <Text size="xs" c="dimmed">Of the reachable findings, {d.reachability.exposure.unauthenticated ?? 0} are behind routes with no detected authentication and {d.reachability.exposure.authenticated ?? 0} behind authenticated routes.
                {" "}“Unreachable” means within the analysed scope only.</Text>
            </Section>

            <Section title="Attack paths">
              {d.attack_paths.top.length === 0 ? <Text size="sm" c="dimmed">No attack paths in this scan.</Text> : (
                <Table withTableBorder aria-label="Top attack paths">
                  <Table.Tbody>
                    {d.attack_paths.top.map((p) => (
                      <Table.Tr key={p.id}><Table.Td><Sev s={p.risk} /></Table.Td><Table.Td>{p.title}</Table.Td><Table.Td>{humanize(p.kind)}</Table.Td><Table.Td>{p.confidence}</Table.Td><Table.Td>{p.exposure}</Table.Td></Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              )}
              <Anchor component={Link} to={`/projects/${projectId}/scans/${d.scan.scan_id}`} size="sm">Open the scan for the full path graphs</Anchor>
            </Section>

            <Section title="Sensitive data exposure">
              {Object.keys(d.sensitive_data.by_category).length === 0 ? <Text size="sm" c="dimmed">No sensitive-data flows were found.</Text> : (
                <SimpleGrid cols={{ base: 2, sm: 4 }}>
                  {Object.entries(d.sensitive_data.by_category).map(([k, v]) => <Stat key={k} label={humanize(k)} value={`${v.risky} risky / ${v.flows}`} />)}
                </SimpleGrid>
              )}
              <Text size="xs" c="dimmed">Risky destinations: {Object.entries(d.sensitive_data.risky_by_sink).map(([k, v]) => `${humanize(k)} ${v}`).join(", ") || "none"}.</Text>
            </Section>

            <Section title="Dependency risk">
              <SimpleGrid cols={{ base: 2, sm: 4 }}>{SEVS.map((s) => <Stat key={s} label={humanize(s)} value={d.dependency_risk.by_severity[s] ?? 0} />)}</SimpleGrid>
              <Text size="xs" c="dimmed">{d.dependency_risk.top_packages.map(([n, c]) => `${n} (${c})`).join(", ")} {d.dependency_risk.note}</Text>
            </Section>

            <Section title="Runtime correlation">
              {d.runtime_correlation ? (
                <SimpleGrid cols={{ base: 2, sm: 5 }}>
                  {(Object.keys(RUNTIME_LABEL) as RuntimeStatus[]).map((k) => <Stat key={k} label={RUNTIME_LABEL[k]} value={d.runtime_correlation?.[k] ?? 0} />)}
                </SimpleGrid>
              ) : <Text size="sm" c="dimmed">Runtime correlation is unavailable for this scan.</Text>}
              <Text size="xs" c="dimmed">A finding that was not reproduced at runtime stays open: failing to reproduce is not proof of absence.</Text>
            </Section>

            <Section title="Remediation SLA">
              <Text size="sm">{d.sla.open} open, {d.sla.open_breaching} past target; {d.sla.fixed} fixed{d.sla.median_days_to_fix_approx !== null ? `, median ≈ ${d.sla.median_days_to_fix_approx} days to fix` : ""}.</Text>
              <Table withTableBorder aria-label="SLA by severity">
                <Table.Thead><Table.Tr><Table.Th>Severity</Table.Th><Table.Th>Target (days)</Table.Th><Table.Th>Open</Table.Th><Table.Th>Past target</Table.Th><Table.Th>Oldest (days)</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {SEVS.map((s) => (
                    <Table.Tr key={s}><Table.Td><Sev s={s} /></Table.Td><Table.Td>{d.sla.targets_days[s]}</Table.Td><Table.Td>{d.sla.by_severity[s]?.open ?? 0}</Table.Td><Table.Td>{d.sla.by_severity[s]?.breaching ?? 0}</Table.Td><Table.Td>{d.sla.by_severity[s]?.oldest_days ?? 0}</Table.Td></Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
              <Text size="xs" c="dimmed">{d.sla.note}</Text>
            </Section>
          </Stack>
        )}
      </QueryState>
    </Stack>
  );
}
