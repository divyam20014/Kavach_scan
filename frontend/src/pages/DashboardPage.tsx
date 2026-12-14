import { Alert, Anchor, Badge, Button, Card, Grid, Group, SimpleGrid, Stack, Table, Text, Title } from "@mantine/core";
import { Link } from "react-router-dom";
import { useDashboard, useRecords } from "../api/hooks";
import { CONFIDENCES, SEVERITIES, type DashboardSummary, type ScanJob } from "../api/types";
import { CodeGuardPanel } from "../components/CodeGuardPanel";
import { KpiCard } from "../components/KpiCard";
import { PageHeader } from "../components/PageHeader";
import { EmptyState, QueryState } from "../components/QueryState";
import { SeverityDonut, StackedBar } from "../components/SeverityChart";
import { ScanStateLabel, SeverityLabel } from "../components/StatusLabel";
import { formatDateTime, humanize } from "../lib/format";
import { projectLink } from "../components/ProjectLink";
import { severityToken } from "../theme/tokens";

// Triage workflow order, left (needs work) to right (done), with a fixed colour per state.
const TRIAGE: { key: keyof DashboardSummary["findings"]["by_status"]; label: string; color: string }[] = [
  { key: "new", label: "New", color: "#868e96" },
  { key: "needs_review", label: "Needs review", color: "#7950f2" },
  { key: "confirmed", label: "Confirmed", color: "#e8590c" },
  { key: "retest_needed", label: "Retest", color: "#1c7ed6" },
  { key: "fixed", label: "Fixed", color: "#2f9e44" },
  { key: "accepted_risk", label: "Accepted risk", color: "#f08c00" },
  { key: "false_positive", label: "False positive", color: "#ced4da" },
];

export function DashboardPage() {
  const query = useDashboard();
  const updated = query.dataUpdatedAt ? new Date(query.dataUpdatedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : null;
  return (
    <>
      <PageHeader
        title="Dashboard"
        description="Security posture across all projects. Every number is counted from stored records, never estimated."
        actions={
          <>
            {updated && (
              <Text size="xs" c="dimmed" aria-live="polite">
                Updated {updated}
              </Text>
            )}
            <Button variant="default" size="sm" loading={query.isFetching && !query.isPending} onClick={() => void query.refetch()}>
              Refresh
            </Button>
            <Button component={Link} to="/projects/new" size="sm">
              New project
            </Button>
          </>
        }
      />
      <QueryState query={query} loadingLabel="Loading dashboard…">
        {(data) => <DashboardBody data={data} />}
      </QueryState>
    </>
  );
}

function DashboardBody({ data }: { data: DashboardSummary }) {
  const { projects, scans, findings, assets } = data;
  return (
    <Stack gap="lg">
      {data.unreadable_records > 0 && (
        <Alert color="yellow" title="Some records could not be read" role="status">
          {data.unreadable_records} record(s) are corrupt or invalid and are excluded from these counts. See{" "}
          <Anchor component={Link} to="/settings">
            Settings &amp; storage
          </Anchor>{" "}
          to run an integrity check.
        </Alert>
      )}

      <section aria-label="Key metrics">
        <SimpleGrid cols={{ base: 1, xs: 2, md: 4 }} spacing="md">
          <KpiCard testId="kpi-critical-high" label="Critical & High findings" value={findings.by_severity.critical + findings.by_severity.high}
            to="/findings?severity=critical&severity=high" tone="danger" hint="Needs attention first" />
          <KpiCard testId="kpi-findings" label="Findings (unique records)" value={findings.total} to="/findings"
            tone="info" hint={`${findings.open} open`} />
          <KpiCard testId="kpi-active-scans" label="Active scans" value={scans.active} tone="info"
            to="/scans?state=queued&state=validating&state=running"
            hint={scans.last_scan_at ? `Last: ${humanize(scans.last_scan_state ?? "")} ${formatDateTime(scans.last_scan_at)}` : "No scans recorded"} />
          <KpiCard testId="kpi-projects" label="Projects" value={projects.total} to="/projects"
            hint={`${projects.active} active · ${projects.archived} archived`} />
        </SimpleGrid>
        <SimpleGrid cols={{ base: 2, sm: 3, md: 5 }} spacing="sm" mt="sm">
          <KpiCard variant="compact" testId="kpi-scans" label="Total scans" value={scans.total} to="/scans" />
          <KpiCard variant="compact" testId="kpi-failed-scans" label="Failed scans" value={scans.failed} to="/scans?state=failed" tone="warning" />
          <KpiCard variant="compact" testId="kpi-confirmed" label="Confirmed findings" value={findings.by_confidence.confirmed}
            to="/findings?confidence=confirmed" />
          <KpiCard variant="compact" testId="kpi-retest" label="Retest needed" value={findings.by_status.retest_needed}
            to="/findings?analyst_status=retest_needed" tone="warning" />
          <KpiCard variant="compact" testId="kpi-assets" label="Assets discovered" value={assets.total} to="/assets" />
        </SimpleGrid>
      </section>

      {projects.total === 0 && (
        <Card withBorder>
          <EmptyState
            title="No projects yet"
            action={
              <Button component={Link} to="/projects/new">
                Create a project
              </Button>
            }
          >
            Start by creating a project with its authorization record and target scope, then run a web application,
            attack-surface or API security scan — or import results from an existing tool.
          </EmptyState>
        </Card>
      )}

      <Grid gutter="md">
        <Grid.Col span={{ base: 12, lg: 8 }}>
          <Card component="section" aria-labelledby="sev-heading" h="100%">
            <Title order={2} className="kv-panel-title" id="sev-heading" mb="md">
              Findings by severity
            </Title>
            {findings.total === 0 ? (
              <Text size="sm" c="dimmed">
                No findings recorded yet. Findings appear once a scan or an import produces them.
              </Text>
            ) : (
              <Stack gap="md">
                <Group align="center" gap="xl" wrap="wrap">
                  {/* Purely visual; the rows beside it carry the real, accessible counts. */}
                  <SeverityDonut counts={findings.by_severity} />
                  <Stack gap={0} style={{ flex: 1, minWidth: 240 }}>
                    {SEVERITIES.map((s) => {
                      const t = severityToken(s);
                      const n = findings.by_severity[s];
                      return (
                        <Link key={s} to={`/findings?severity=${s}`} aria-label={`${s} findings`} className="kv-sev-row">
                          <SeverityLabel severity={s} />
                          <span className="kv-sev-track" aria-hidden="true">
                            <span style={{ width: `${(n / findings.total) * 100}%`, background: t.hex }} />
                          </span>
                          <Text ta="right" fw={600} size="sm">{n}</Text>
                        </Link>
                      );
                    })}
                  </Stack>
                </Group>
                <Stack gap={6}>
                  <Text className="kv-panel-title">Triage progress</Text>
                  <StackedBar
                    segments={TRIAGE.map((t) => ({ key: t.key, label: t.label, value: findings.by_status[t.key] ?? 0, color: t.color }))}
                  />
                </Stack>
                <Group gap="md">
                  {CONFIDENCES.map((c) => (
                    <Anchor key={c} component={Link} to={`/findings?confidence=${c}`} size="sm">
                      {humanize(c)}: {findings.by_confidence[c]}
                    </Anchor>
                  ))}
                </Group>
              </Stack>
            )}
          </Card>
        </Grid.Col>
        <Grid.Col span={{ base: 12, lg: 4 }}>
          <AttentionCard data={data} />
        </Grid.Col>
      </Grid>

      <Grid gutter="md">
        <Grid.Col span={{ base: 12, lg: 8 }}>
          <RecentScansCard />
        </Grid.Col>
        <Grid.Col span={{ base: 12, lg: 4 }}>
          <Card component="section" aria-labelledby="activity-heading" h="100%">
            <Group justify="space-between" mb="sm">
              <Title order={2} className="kv-panel-title" id="activity-heading">
                Recent activity
              </Title>
              <Anchor component={Link} to="/audit" size="sm">
                Full audit log
              </Anchor>
            </Group>
            {data.recent_activity.length === 0 ? (
              <Text size="sm" c="dimmed">
                No activity recorded yet.
              </Text>
            ) : (
              <ul className="kv-timeline">
                {data.recent_activity.map((e) => (
                  <li key={e.event_id}>
                    <Text size="sm">
                      <strong>{humanize(e.action)}</strong>
                      <br />
                      <Text span c="dimmed" size="xs">
                        {formatDateTime(e.ts)}
                      </Text>
                    </Text>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </Grid.Col>
      </Grid>

      <CodeGuardPanel />
    </Stack>
  );
}

const RECENT_SCANS_LIMIT = 5;

/** The 5 most recently updated scans across all projects (reuses the existing `/api/scans`
 * list endpoint already powering the Scans record page -- no new backend route). Shows
 * exactly what an operator needs to jump back into a scan: module, project, status, when. */
function RecentScansCard() {
  const query = useRecords<ScanJob>("scans", { limit: RECENT_SCANS_LIMIT, sort: "updated_at", order: "desc" });
  return (
    <Card component="section" aria-labelledby="recent-scans-heading" h="100%">
      <Group justify="space-between" mb="sm">
        <Title order={2} className="kv-panel-title" id="recent-scans-heading">
          Recent scans
        </Title>
        <Anchor component={Link} to="/scans" size="sm">
          All scans
        </Anchor>
      </Group>
      <QueryState query={query} loadingLabel="Loading recent scans…">
        {(page) =>
          page.total === 0 ? (
            <Text size="sm" c="dimmed">
              No scans have been run yet. Open a project and start one from its "Start a job" card.
            </Text>
          ) : (
            <Table.ScrollContainer minWidth={320}>
              <Table verticalSpacing={6}>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th scope="col">Scan</Table.Th>
                    <Table.Th scope="col">Module</Table.Th>
                    <Table.Th scope="col">Project</Table.Th>
                    <Table.Th scope="col">State</Table.Th>
                    <Table.Th scope="col">Updated</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {page.items.map((s) => (
                    <Table.Tr key={s.scan_id}>
                      <Table.Td>
                        <Anchor component={Link} to={`/projects/${s.project_id}/scans/${s.scan_id}`} size="sm">
                          {s.scan_id.slice(0, 12)}…
                        </Anchor>
                      </Table.Td>
                      <Table.Td>{humanize(s.module)}</Table.Td>
                      <Table.Td>{projectLink(s.project_id)}</Table.Td>
                      <Table.Td>
                        <ScanStateLabel state={s.state} />
                      </Table.Td>
                      <Table.Td>{formatDateTime(s.updated_at)}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          )
        }
      </QueryState>
    </Card>
  );
}

/** Work queue: only things that need an operator, each linking to the view that fixes it. */
function AttentionCard({ data }: { data: DashboardSummary }) {
  const a = data.projects.authorization;
  const f = data.findings;
  type Row = { label: string; value: number; to: string; tone: "red" | "orange" | "blue" };
  const rows: Row[] = ([
    { label: "Expired authorization windows", value: a.expired, to: "/projects", tone: "red" },
    { label: "Authorization ending within 7 days", value: a.expiring_soon, to: "/projects", tone: "orange" },
    { label: "Projects without authorization", value: a.missing, to: "/projects", tone: "orange" },
    { label: "Failed scans", value: data.scans.failed, to: "/scans?state=failed", tone: "red" },
    { label: "Findings awaiting triage", value: f.by_status.new, to: "/findings?analyst_status=new", tone: "blue" },
    { label: "Findings needing retest", value: f.by_status.retest_needed, to: "/findings?analyst_status=retest_needed", tone: "blue" },
  ] as Row[]).filter((r) => r.value > 0);
  return (
    <Card component="section" aria-labelledby="attn-heading" h="100%">
      <Title order={2} className="kv-panel-title" id="attn-heading" mb="sm">
        Needs attention
      </Title>
      {rows.length === 0 ? (
        <Text size="sm" c="dimmed" role="status">
          Nothing needs attention right now.
        </Text>
      ) : (
        <div role="status">
          {rows.map((r) => (
            <Link key={r.label} to={r.to} className="kv-attn">
              <Text size="sm">{r.label}</Text>
              <Badge color={r.tone}>{r.value}</Badge>
            </Link>
          ))}
        </div>
      )}
    </Card>
  );
}
