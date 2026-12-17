import { Alert, Anchor, Badge, Button, Card, Code, Drawer, Group, List, Modal, Progress, Stack, Table, Tabs, Text, TextInput, Title } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { lazy, Suspense, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ApiError } from "../api/client";
import { useAudit, useDashboard, useDeleteProject, useDeletionImpact, useFindings, useKillSwitch, useProject, useRecords, useScopePolicy, useUpdateProject } from "../api/hooks";
import type { Asset, ProjectOverview, ScanJob, ScopeDefinition, Severity } from "../api/types";
import { scanLabel } from "../components/RecordLabels";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { PageHeader } from "../components/PageHeader";
import { ScopePolicyCard } from "../components/ScopePolicyCard";
import { StartJobCard } from "../components/JobControls";
import { ErrorAlert, Loading, QueryState } from "../components/QueryState";
import { AuthorizationLabel, ProjectStatusLabel, ScanStateLabel, SeverityLabel } from "../components/StatusLabel";
import { formatDateTime, humanize } from "../lib/format";

const CodeGuardIntelligencePanel = lazy(() =>
  import("./CodeGuardIntelligencePage").then((m) => ({ default: m.CodeGuardIntelligencePanel })),
);

export function ProjectDetailPage() {
  const { projectId = "" } = useParams();
  const query = useProject(projectId);
  return (
    <QueryState query={query} loadingLabel="Loading project…">
      {(data) => <ProjectDetail overview={data} />}
    </QueryState>
  );
}

const PROJECT_TABS = ["overview", "scans", "findings", "assets", "reports", "code", "settings"];

function ProjectDetail({ overview }: { overview: ProjectOverview }) {
  const { project, counts, authorization_status } = overview;
  const update = useUpdateProject(project.project_id);
  const [deleting, setDeleting] = useState(false);
  const archived = project.status === "archived";
  const [params, setParams] = useSearchParams();
  const hasCode = project.scan_policy.allowed_modules.includes("codeguard");
  const requested = params.get("tab") ?? "overview";
  const tab = PROJECT_TABS.includes(requested) && (requested !== "code" || hasCode) ? requested : "overview";

  const toggleArchive = () =>
    update.mutate(
      { expected_revision: project.revision, status: archived ? "active" : "archived" },
      {
        onSuccess: () => notifications.show({ color: "green", message: archived ? "Project restored" : "Project archived" }),
        onError: (e) => notifications.show({ color: "red", title: "Update failed", message: e instanceof ApiError ? e.describe() : "Unexpected error" }),
      },
    );

  const pid = project.project_id;
  const auth = project.authorization;
  const setNewScan = (open: boolean) => {
    const next = new URLSearchParams(params);
    if (open) next.set("new", "scan");
    else next.delete("new");
    setParams(next, { replace: true });
  };

  return (
    <>
      <PageHeader
        title={project.name}
        description={`Client: ${project.client_name}`}
        crumbs={[{ label: "Dashboard", to: "/" }, { label: "Projects", to: "/projects" }, { label: project.name }]}
        actions={<Button onClick={() => setNewScan(true)}>+ New scan</Button>}
      />
      <Stack gap="md">
        <Group gap="sm" align="center">
          <ProjectStatusLabel status={project.status} />
          <AuthorizationLabel status={authorization_status} />
          {auth && (
            <Text size="sm" c="dimmed">
              {authorization_status === "expired" ? "Authorization ended" : "Authorized until"} {formatDateTime(auth.window_end)}
            </Text>
          )}
        </Group>

        <Tabs value={tab} keepMounted={false}
          onChange={(v) => setParams(v && v !== "overview" ? { tab: v } : {}, { replace: true })}>
          <Tabs.List mb="md">
            <Tabs.Tab value="overview">Overview</Tabs.Tab>
            <Tabs.Tab value="scans">Scans ({counts.scan})</Tabs.Tab>
            <Tabs.Tab value="findings">Findings ({counts.finding})</Tabs.Tab>
            <Tabs.Tab value="assets">Assets ({counts.asset})</Tabs.Tab>
            <Tabs.Tab value="reports">Reports ({counts.report})</Tabs.Tab>
            {hasCode && <Tabs.Tab value="code">Code analysis</Tabs.Tab>}
            <Tabs.Tab value="settings">Settings</Tabs.Tab>
          </Tabs.List>

          <Tabs.Panel value="overview">
            <OverviewTab overview={overview} />
          </Tabs.Panel>

          <Tabs.Panel value="scans">
            <ScansTab projectId={pid} />
          </Tabs.Panel>

          <Tabs.Panel value="findings">
            <Stack gap="md">
              <Group gap="sm">
                <Button component={Link} to={`/findings?project_id=${pid}`}>Open in findings workbench</Button>
                <Button component={Link} to={`/projects/${pid}/imports`} variant="default">
                  Import findings{counts.import > 0 ? ` (${counts.import} imported)` : ""}
                </Button>
              </Group>
              <TopFindings projectId={pid} limit={15} title="Highest-risk findings" />
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="assets">
            <AssetsTab projectId={pid} />
          </Tabs.Panel>

          <Tabs.Panel value="reports">
            <Card component="section" aria-labelledby="reports-h" maw={640}>
              <Title order={2} size="h4" id="reports-h" mb="sm">Reports</Title>
              <Text size="sm" c="dimmed" mb="sm">
                {counts.report === 0 ? "No reports have been generated for this project yet." : `${counts.report} report(s) generated.`}{" "}
                Reports export each finding as issue, evidence and solution.
              </Text>
              <Button component={Link} to={`/projects/${pid}/reports`}>Open report builder</Button>
            </Card>
          </Tabs.Panel>

          {hasCode && (
            <Tabs.Panel value="code">
              <Suspense fallback={<Loading label="Loading code analysis…" />}>
                <CodeGuardIntelligencePanel projectId={pid} />
              </Suspense>
            </Tabs.Panel>
          )}

          <Tabs.Panel value="settings">
            <Group align="flex-start" gap="md" wrap="wrap" className="kv-project-cols">
              <Stack gap="md" style={{ flex: "2 1 520px", minWidth: 0 }}>
                <Card component="section" aria-labelledby="scope-h">
                  <Group justify="space-between" mb="sm">
                    <Title order={2} size="h4" id="scope-h">Scope</Title>
                    <Button component={Link} to={`/projects/${pid}/edit`} variant="default" size="xs">Edit project</Button>
                  </Group>
                  <ScopeSummary scope={project.scope} />
                </Card>

                <Card component="section" aria-labelledby="limits-h">
                  <Title order={2} size="h4" id="limits-h" mb="sm">
                    Allowed modules & limits
                  </Title>
                  <Stack gap={6}>
                    <Group gap={4}>
                      {project.scan_policy.allowed_modules.length ? (
                        project.scan_policy.allowed_modules.map((m) => <Badge key={m} variant="light">{humanize(m)}</Badge>)
                      ) : (
                        <Text size="sm" c="dimmed">Modules: none selected</Text>
                      )}
                    </Group>
                    <Text size="sm">
                      {project.scan_policy.requests_per_second} req/s · concurrency {project.scan_policy.max_concurrency} · max{" "}
                      {project.scan_policy.max_pages} pages · depth {project.scan_policy.max_crawl_depth} · max{" "}
                      {Math.round(project.scan_policy.max_duration_seconds / 60)} min
                    </Text>
                    <Text size="sm">
                      Evidence retention:{" "}
                      {project.scan_policy.evidence_retention_days ? `${project.scan_policy.evidence_retention_days} days` : "until manually deleted"}
                    </Text>
                    <Text size="sm">
                      Active injection confirmation: SQLi{" "}
                      {project.scan_policy.active_probes.sqli_error_differential ? "on" : "off"} · XSS{" "}
                      {project.scan_policy.active_probes.xss_reflection ? "on" : "off"} · SQLi boolean{" "}
                      {project.scan_policy.active_probes.sqli_boolean_differential ? "on" : "off"} · Redirect{" "}
                      {project.scan_policy.active_probes.open_redirect ? "on" : "off"} · POST forms{" "}
                      {project.scan_policy.active_probes.form_post_probes ? "on" : "off"}
                    </Text>
                  </Stack>
                </Card>

                <ScopePolicyCard project={project} />
              </Stack>

              <Stack gap="md" style={{ flex: "1 1 300px", minWidth: 0 }}>
                <Card component="section" aria-labelledby="auth-h">
                  <Title order={2} size="h4" id="auth-h" mb="sm">
                    Authorization
                  </Title>
                  {auth ? (
                    <Table variant="vertical" layout="fixed">
                      <Table.Tbody>
                        <Row label="Organization" value={auth.organization} />
                        <Row label="Target owner" value={auth.target_owner} />
                        <Row label="Authorized by" value={auth.authorized_by} />
                        <Row label="Reference" value={auth.reference || "—"} />
                        <Row label="Window start" value={formatDateTime(auth.window_start)} />
                        <Row label="Window end" value={formatDateTime(auth.window_end)} />
                        <Row label="Attestation" value={auth.attestation_event_id ? "Recorded" : "Not recorded"} />
                      </Table.Tbody>
                    </Table>
                  ) : (
                    <Text size="sm" c="dimmed">
                      No authorization recorded. Add one by editing the project before any future scanning.
                    </Text>
                  )}
                </Card>

                <RecentChanges projectId={pid} />

                <Card component="section" aria-labelledby="danger-h" className="kv-danger">
                  <Title order={2} size="h4" id="danger-h" mb={4}>
                    Manage project
                  </Title>
                  <Text size="xs" c="dimmed" mb="sm">
                    Archiving is reversible and hides the project from the default list. Deleting removes everything stored under it.
                  </Text>
                  <Group gap="sm" mb="sm">
                    {/* Archive is reversible; delete is not (see the confirmation modal). */}
                    <Button variant="default" onClick={toggleArchive} loading={update.isPending}>
                      {archived ? "Restore" : "Archive"}
                    </Button>
                    <Button color="red" variant="light" onClick={() => setDeleting(true)}>
                      Delete…
                    </Button>
                  </Group>
                  <TechnicalDetails>
                    <Stack gap={4}>
                      <Text size="xs">Project id <Code>{pid}</Code></Text>
                      <Text size="xs">Revision {project.revision}</Text>
                      {auth?.attestation_event_id && <Text size="xs">Attestation event <Code>{auth.attestation_event_id}</Code></Text>}
                    </Stack>
                  </TechnicalDetails>
                </Card>
              </Stack>
            </Group>
          </Tabs.Panel>
        </Tabs>
      </Stack>

      <Drawer opened={params.get("new") === "scan"} onClose={() => setNewScan(false)} position="right" size="xl"
        title="New scan" keepMounted={false}>
        <StartJobCard project={project} />
      </Drawer>

      {deleting && <DeleteProjectModal projectId={pid} onClose={() => setDeleting(false)} />}
    </>
  );
}

const COUNTED: Severity[] = ["critical", "high", "medium", "low", "informational"];

function OverviewTab({ overview }: { overview: ProjectOverview }) {
  const { project, last_scan } = overview;
  const pid = project.project_id;
  const policy = useScopePolicy(pid);
  const killSwitch = useKillSwitch();
  const summary = useDashboard(pid).data?.findings;
  const untouched = summary ? (summary.by_status.new ?? 0) + (summary.by_status.needs_review ?? 0) : 0;
  const triaged = summary ? Math.max(0, summary.total - untouched) : 0;

  return (
    <Stack gap="md">
      {killSwitch.data?.engaged ? (
        <Alert color="red" variant="light" role="note" title="Scanning is blocked">
          The global kill switch is engaged. Release it from the top bar to start scans again.
        </Alert>
      ) : policy.data && !policy.data.can_start_active_work ? (
        <Alert color="red" variant="light" role="note" title="Scanning is blocked">
          <Group justify="space-between" gap="sm">
            <Text size="sm">{policy.data.authorization.message}</Text>
            <Button component={Link} to={`/projects/${pid}/edit`} size="xs" color="red">Fix this</Button>
          </Group>
        </Alert>
      ) : null}

      <Group align="flex-start" gap="md" wrap="wrap" className="kv-project-cols">
        <Stack gap="md" style={{ flex: "2 1 520px", minWidth: 0 }}>
          {summary && summary.total > 0 && (
            <Card component="section" aria-labelledby="sev-h">
              <Title order={2} size="h4" id="sev-h" mb="sm">Findings by severity</Title>
              <Group gap="md" mb="md">
                {COUNTED.map((s) => (
                  <Anchor key={s} component={Link} to={`/findings?project_id=${pid}&severity=${s}`} underline="never" c="inherit">
                    <Group gap={6}>
                      <SeverityLabel severity={s} />
                      <Text fw={700}>{summary.by_severity[s] ?? 0}</Text>
                    </Group>
                  </Anchor>
                ))}
              </Group>
              <Group justify="space-between" mb={4}>
                <Text size="sm">Triage progress</Text>
                <Text size="sm" fw={600}>{triaged}/{summary.total}</Text>
              </Group>
              <Progress value={(triaged / summary.total) * 100} aria-label="Triage progress" />
            </Card>
          )}
          <TopFindings projectId={pid} limit={5} title="Top findings" />
        </Stack>

        <Stack gap="md" style={{ flex: "1 1 300px", minWidth: 0 }}>
          <Card component="section" aria-labelledby="last-h">
            <Title order={2} size="h4" id="last-h" mb="sm">
              Last scan
            </Title>
            {last_scan ? (
              <Anchor component={Link} to={`/projects/${pid}/scans/${last_scan.scan_id}`} underline="never">
                <Group>
                  <ScanStateLabel state={last_scan.state} />
                  <Text size="sm">{formatDateTime(last_scan.at)}</Text>
                </Group>
              </Anchor>
            ) : (
              <Text size="sm" c="dimmed">
                No scans recorded for this project.
              </Text>
            )}
            <Anchor component={Link} to={`/scans?project_id=${pid}`} size="sm" display="block" mt="sm">
              View this project's scan history
            </Anchor>
          </Card>
          <ScanTrendCard projectId={pid} />
        </Stack>
      </Group>
    </Stack>
  );
}

function TopFindings({ projectId, limit, title }: { projectId: string; limit: number; title: string }) {
  const findings = useFindings({ project_id: projectId, sort: "risk_score", order: "desc", limit });
  return (
    <Card component="section" aria-labelledby="top-findings-h">
      <Title order={2} size="h4" id="top-findings-h" mb="sm">{title}</Title>
      <QueryState query={findings} loadingLabel="Loading findings…">
        {(page) =>
          page.items.length === 0 ? (
            <Text size="sm" c="dimmed">No findings recorded for this project.</Text>
          ) : (
            <Stack gap={8}>
              {page.items.map((item) => (
                <Group key={item.finding.finding_id} gap="sm" wrap="nowrap">
                  <div style={{ flex: "0 0 128px" }}><SeverityLabel severity={item.finding.severity} /></div>
                  <Anchor component={Link} to={`/projects/${projectId}/findings/${item.finding.finding_id}`} size="sm" style={{ minWidth: 0 }}>
                    {item.finding.title}
                  </Anchor>
                </Group>
              ))}
            </Stack>
          )
        }
      </QueryState>
    </Card>
  );
}

function ScansTab({ projectId }: { projectId: string }) {
  const scans = useRecords<ScanJob>("scans", { project_id: projectId, limit: 25 });
  return (
    <Stack gap="md">
      <Group gap="sm">
        <Button component={Link} to={`/scans?project_id=${projectId}`} variant="default">All scans of this project</Button>
        <Button component={Link} to={`/projects/${projectId}/api-specs`} variant="default">API specs</Button>
      </Group>
      <Card>
        <QueryState query={scans} loadingLabel="Loading scans…">
          {(page) =>
            page.items.length === 0 ? (
              <Text size="sm" c="dimmed">No scans recorded for this project. Choose New scan to start one.</Text>
            ) : (
              <Table.ScrollContainer minWidth={480}>
                <Table verticalSpacing="sm" aria-label="Project scans">
                  <Table.Thead>
                    <Table.Tr><Table.Th>Scan</Table.Th><Table.Th>State</Table.Th><Table.Th>Updated</Table.Th></Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {page.items.map((s) => (
                      <Table.Tr key={s.scan_id}>
                        <Table.Td>
                          <Anchor component={Link} to={`/projects/${projectId}/scans/${s.scan_id}`} size="sm">{scanLabel(s)}</Anchor>
                        </Table.Td>
                        <Table.Td><ScanStateLabel state={s.state} /></Table.Td>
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
    </Stack>
  );
}

function AssetsTab({ projectId }: { projectId: string }) {
  const assets = useRecords<Asset>("assets", { project_id: projectId, limit: 25 });
  return (
    <Stack gap="md">
      <Group gap="sm">
        <Button component={Link} to={`/projects/${projectId}/surface`}>Attack surface map</Button>
        <Button component={Link} to={`/assets?project_id=${projectId}`} variant="default">All assets of this project</Button>
      </Group>
      <Card>
        <QueryState query={assets} loadingLabel="Loading assets…">
          {(page) =>
            page.items.length === 0 ? (
              <Text size="sm" c="dimmed">No assets yet. They are discovered by the attack-surface mapper or produced by an import.</Text>
            ) : (
              <Table.ScrollContainer minWidth={480}>
                <Table verticalSpacing="sm" aria-label="Project assets">
                  <Table.Thead>
                    <Table.Tr><Table.Th>Locator</Table.Th><Table.Th>Type</Table.Th><Table.Th>Last seen</Table.Th></Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {page.items.map((a) => (
                      <Table.Tr key={a.asset_id}>
                        <Table.Td style={{ wordBreak: "break-all" }}>{a.locator}</Table.Td>
                        <Table.Td>{humanize(a.asset_type)}</Table.Td>
                        <Table.Td>{formatDateTime(a.last_seen)}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </Table.ScrollContainer>
            )
          }
        </QueryState>
      </Card>
    </Stack>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <Table.Tr>
      <Table.Th w={140}>{label}</Table.Th>
      <Table.Td style={{ wordBreak: "break-word" }}>{value}</Table.Td>
    </Table.Tr>
  );
}

export function ScopeSummary({ scope }: { scope: ScopeDefinition }) {
  const groups: [string, (string | number)[]][] = [
    ["Schemes", scope.schemes],
    ["Hosts", scope.hosts],
    ["Wildcard domains", scope.wildcard_domains],
    ["IP ranges", scope.ip_ranges],
    ["Ports", scope.ports],
    ["Path prefixes", scope.path_prefixes],
    ["API server URLs", scope.api_server_urls],
    ["Excluded hosts", [...scope.exclusions.hosts, ...scope.exclusions.wildcard_domains, ...scope.exclusions.ip_ranges]],
    ["Excluded ports", scope.exclusions.ports],
    ["Excluded paths", scope.exclusions.path_prefixes],
  ];
  return (
    <Stack gap={6}>
      {groups
        .filter(([, values]) => values.length > 0)
        .map(([label, values]) => (
          <div key={label}>
            <Text size="xs" c="dimmed">
              {label}
            </Text>
            <Group gap={4}>
              {values.map((v) => (
                <Code key={String(v)}>{String(v)}</Code>
              ))}
            </Group>
          </div>
        ))}
    </Stack>
  );
}

function RecentChanges({ projectId }: { projectId: string }) {
  const audit = useAudit({ project_id: projectId, limit: 10 });
  return (
    <Card withBorder component="section" aria-labelledby="changes-h">
      <Title order={2} size="h4" id="changes-h" mb="sm">
        Recent changes
      </Title>
      <QueryState query={audit}>
        {(page) =>
          page.items.length === 0 ? (
            <Text size="sm" c="dimmed">No changes recorded.</Text>
          ) : (
            <List size="sm" spacing={4}>
              {page.items.map((e) => (
                <List.Item key={e.event_id}>
                  {humanize(e.action)} — {formatDateTime(e.ts)}
                </List.Item>
              ))}
            </List>
          )
        }
      </QueryState>
    </Card>
  );
}

export function DeleteProjectModal({ projectId, onClose }: { projectId: string; onClose: () => void }) {
  const impact = useDeletionImpact(projectId, true);
  const remove = useDeleteProject(projectId);
  const navigate = useNavigate();
  const [typed, setTyped] = useState("");
  const matches = impact.data !== undefined && typed === impact.data.confirm_with;

  const confirm = () =>
    remove.mutate(typed, {
      onSuccess: (result) => {
        notifications.show({ color: "green", message: `Deleted project “${result.name}”` });
        onClose();
        navigate("/projects");
      },
    });

  return (
    <Modal opened onClose={onClose} title="Delete project permanently" centered>
      {impact.isPending ? (
        <Loading label="Counting what will be removed…" />
      ) : impact.isError || !impact.data ? (
        <ErrorAlert error={impact.error} />
      ) : (
        <Stack>
          <Text size="sm">This permanently removes the project folder and everything stored under it:</Text>
          <List size="sm">
            {Object.entries(impact.data.counts).map(([kind, n]) => (
              <List.Item key={kind}>
                {n} {humanize(kind)} record(s)
              </List.Item>
            ))}
          </List>
          <Text size="sm">The audit log keeps a record of the deletion. This cannot be undone.</Text>
          <TextInput
            label={`Type the project name to confirm: ${impact.data.confirm_with}`}
            value={typed}
            onChange={(e) => setTyped(e.currentTarget.value)}
            data-autofocus
          />
          {remove.isError && <ErrorAlert error={remove.error} title="Deletion failed" />}
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              Cancel
            </Button>
            <Button color="red" disabled={!matches} loading={remove.isPending} onClick={confirm}>
              Delete project
            </Button>
          </Group>
        </Stack>
      )}
    </Modal>
  );
}

function ScanTrendCard({ projectId }: { projectId: string }) {
  const query = useDashboard(projectId);
  if (!query.data || query.data.trend.length === 0) return null;
  return (
    <Card withBorder component="section" aria-labelledby="trend-h">
      <Title order={2} size="h4" id="trend-h" mb="sm">
        Scan trend
      </Title>
      <Text size="sm" c="dimmed" mb="sm">
        Comparing each module&apos;s two most recent completed scans. Shown only when a comparable pair exists.
      </Text>
      <Stack gap="xs">
        {query.data.trend.map((t) => (
          <Group key={t.module} justify="space-between">
            <Text size="sm">{humanize(t.module)}</Text>
            <Text size="sm" c={t.findings_delta > 0 ? "red" : t.findings_delta < 0 ? "teal" : "dimmed"}>
              {t.older_total} → {t.newer_total} finding(s) ({t.findings_delta >= 0 ? "+" : ""}{t.findings_delta})
            </Text>
          </Group>
        ))}
      </Stack>
    </Card>
  );
}
