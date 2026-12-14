import { Anchor, Badge, Button, Card, Code, Group, List, Modal, SimpleGrid, Stack, Table, Tabs, Text, TextInput, Title } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { lazy, Suspense, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ApiError } from "../api/client";
import { useAudit, useDashboard, useDeleteProject, useDeletionImpact, useProject, useUpdateProject } from "../api/hooks";
import type { ProjectOverview, ScopeDefinition } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { ScopePolicyCard } from "../components/ScopePolicyCard";
import { StartJobCard } from "../components/JobControls";
import { ErrorAlert, Loading, QueryState } from "../components/QueryState";
import { AuthorizationLabel, ProjectStatusLabel, ScanStateLabel } from "../components/StatusLabel";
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

function ProjectDetail({ overview }: { overview: ProjectOverview }) {
  const { project, counts, authorization_status, last_scan } = overview;
  const update = useUpdateProject(project.project_id);
  const [deleting, setDeleting] = useState(false);
  const archived = project.status === "archived";
  const [params, setParams] = useSearchParams();
  const hasCode = project.scan_policy.allowed_modules.includes("codeguard");
  const tab = hasCode && params.get("tab") === "code" ? "code" : "overview";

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
  const tiles: { label: string; value: number; to: string }[] = [
    { label: "Scans", value: counts.scan, to: `/scans?project_id=${pid}` },
    { label: "Findings", value: counts.finding, to: `/findings?project_id=${pid}` },
    { label: "Assets", value: counts.asset, to: `/projects/${pid}/surface` },
    { label: "Evidence", value: counts.evidence, to: `/findings?project_id=${pid}` },
    { label: "Imports", value: counts.import, to: `/projects/${pid}/imports` },
    { label: "Reports", value: counts.report, to: `/projects/${pid}/reports` },
  ];
  const tools = [
    { to: `/projects/${pid}/surface`, title: "Attack surface", text: "Map hosts, ports and web origins" },
    { to: `/projects/${pid}/api-specs`, title: "API specs", text: "Test an OpenAPI / Swagger definition" },
    { to: `/projects/${pid}/imports`, title: "Imports", text: "Bring in Nessus, Nmap, SARIF and more" },
    { to: `/projects/${pid}/reports`, title: "Reports", text: "Issue · Evidence · Solution exports" },
  ];

  return (
    <>
      <PageHeader
        title={project.name}
        description={`Client: ${project.client_name}`}
        crumbs={[{ label: "Dashboard", to: "/" }, { label: "Projects", to: "/projects" }, { label: project.name }]}
        actions={
          <Group gap="sm" wrap="wrap" justify="flex-end">
            <Button component={Link} to={`/findings?project_id=${pid}`}>
              Findings
            </Button>
            <Button component={Link} to={`/projects/${pid}/reports`} variant="filled" color="teal">
              Reports
            </Button>
            <Button component={Link} to={`/projects/${pid}/edit`} variant="default">
              Edit
            </Button>
          </Group>
        }
      />
      <Stack gap="md">
        <Group gap="sm" align="center">
          <ProjectStatusLabel status={project.status} />
          <AuthorizationLabel status={authorization_status} />
          <Badge variant="outline" color="gray">
            Revision {project.revision}
          </Badge>
          {auth && (
            <Text size="sm" c="dimmed">
              Authorized {formatDateTime(auth.window_start)} → {formatDateTime(auth.window_end)}
            </Text>
          )}
        </Group>

        <SimpleGrid cols={{ base: 2, sm: 3, md: 6 }} spacing="sm" aria-label="Project totals">
          {tiles.map((t) => (
            <Anchor component={Link} to={t.to} key={t.label} underline="never" c="inherit" aria-label={`${t.label}: ${t.value}`}>
              <Card padding="sm" className="kv-tile">
                <Text size="xs" c="dimmed" tt="uppercase" style={{ letterSpacing: "0.05em" }}>{t.label}</Text>
                <Text fw={700} fz={26} lh={1.1}>{t.value}</Text>
              </Card>
            </Anchor>
          ))}
        </SimpleGrid>

        <Tabs value={tab} onChange={(v) => setParams(v === "code" ? { tab: "code" } : {}, { replace: true })}>
          {hasCode && (
            <Tabs.List mb="md">
              <Tabs.Tab value="overview">Overview</Tabs.Tab>
              <Tabs.Tab value="code">Code analysis</Tabs.Tab>
            </Tabs.List>
          )}
          <Tabs.Panel value="overview">
        <Group align="flex-start" gap="md" wrap="wrap" className="kv-project-cols">
          <Stack gap="md" style={{ flex: "2 1 520px", minWidth: 0 }}>
            <StartJobCard project={project} />

            <Card component="section" aria-labelledby="scope-h">
              <Title order={2} size="h4" id="scope-h" mb="sm">
                Scope
              </Title>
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
              <Stack gap={2} mt="sm">
                <Anchor component={Link} to={`/scans?project_id=${pid}`} size="sm" display="block">
                  View this project's scan history
                </Anchor>
                <Anchor component={Link} to={`/findings?project_id=${pid}`} size="sm" display="block">
                  View this project's findings
                </Anchor>
              </Stack>
            </Card>

            <Card component="section" aria-labelledby="tools-h">
              <Title order={2} size="h4" id="tools-h" mb="sm">
                Project tools
              </Title>
              <Stack gap="xs">
                {tools.map((t) => (
                  <Anchor component={Link} to={t.to} key={t.title} underline="never" c="inherit">
                    <div className="kv-tool">
                      <Text size="sm" fw={600}>{t.title} →</Text>
                      <Text size="xs" c="dimmed">{t.text}</Text>
                    </div>
                  </Anchor>
                ))}
              </Stack>
            </Card>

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
                    <Row label="Attestation" value={auth.attestation_event_id ? `Recorded (${auth.attestation_event_id})` : "Not recorded"} />
                  </Table.Tbody>
                </Table>
              ) : (
                <Text size="sm" c="dimmed">
                  No authorization recorded. Add one by editing the project before any future scanning.
                </Text>
              )}
            </Card>

            <ScanTrendCard projectId={pid} />
            <RecentChanges projectId={pid} />

            <Card component="section" aria-labelledby="danger-h" className="kv-danger">
              <Title order={2} size="h4" id="danger-h" mb={4}>
                Manage project
              </Title>
              <Text size="xs" c="dimmed" mb="sm">
                Archiving is reversible and hides the project from the default list. Deleting removes everything stored under it.
              </Text>
              <Group gap="sm">
                {/* Archive is reversible; delete is not (see the confirmation modal). */}
                <Button variant="default" onClick={toggleArchive} loading={update.isPending}>
                  {archived ? "Restore" : "Archive"}
                </Button>
                <Button color="red" variant="light" onClick={() => setDeleting(true)}>
                  Delete…
                </Button>
              </Group>
            </Card>
          </Stack>
        </Group>
          </Tabs.Panel>
          {hasCode && (
            <Tabs.Panel value="code">
              <Suspense fallback={<Loading label="Loading code analysis…" />}>
                <CodeGuardIntelligencePanel projectId={pid} />
              </Suspense>
            </Tabs.Panel>
          )}
        </Tabs>
      </Stack>

      {deleting && <DeleteProjectModal projectId={pid} onClose={() => setDeleting(false)} />}
    </>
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
