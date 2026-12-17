import { Alert, Anchor, Badge, Button, Card, Checkbox, Drawer, FileInput, Group, SegmentedControl, Select, Stack, Table, Text, Textarea, TextInput, Title } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useCodeGuardCatalog, useCreateAndStartCodeGuardScan, useProjects, useRecords, useStartScan } from "../api/hooks";
import type { ProjectOverview, RepoScanProjectCreate, ScanJob, StartScanRequest } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { ProjectLink } from "../components/RecordLabels";
import { EmptyState, ErrorAlert, QueryState } from "../components/QueryState";
import { ScanStateLabel } from "../components/StatusLabel";
import { formatDateTime, isoToLocalInput, localInputToIso } from "../lib/format";

const plusDays = (d: Date, days: number) => new Date(d.getTime() + days * 86_400_000);

/** CodeGuard scan history. Portfolio KPIs live on the main Dashboard; per-repository analysis lives
 * on the project's "Code analysis" tab, linked from each row. */
function RecentScans() {
  const scans = useRecords<ScanJob>("scans", { limit: 200 });
  return (
    <QueryState query={scans} loadingLabel="Loading CodeGuard scans…">
      {(sp) => {
        const cg = sp.items.filter((s) => s.module === "codeguard");
        return (
          <Card component="section" aria-labelledby="cg-recent-h">
            <Title order={2} size="h4" id="cg-recent-h" mb="sm">Recent CodeGuard scans</Title>
            {cg.length === 0 ? (
              <EmptyState title="No CodeGuard scans yet">Choose New scan to analyse a repository.</EmptyState>
            ) : (
              <Table aria-label="Recent CodeGuard scans">
                <Table.Thead>
                  <Table.Tr><Table.Th>Started</Table.Th><Table.Th>Project</Table.Th><Table.Th>State</Table.Th><Table.Th>Stage</Table.Th><Table.Th>Warnings</Table.Th><Table.Th>Security intelligence</Table.Th></Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {cg.slice(0, 8).map((s) => (
                    <Table.Tr key={s.scan_id}>
                      <Table.Td><Anchor component={Link} to={`/projects/${s.project_id}/scans/${s.scan_id}`}>{formatDateTime(s.queued_at ?? s.created_at)}</Anchor></Table.Td>
                      <Table.Td><ProjectLink id={s.project_id} /></Table.Td>
                      <Table.Td><ScanStateLabel state={s.state} /></Table.Td>
                      <Table.Td>{s.progress.stage || "—"}</Table.Td>
                      <Table.Td>{s.warnings.length + s.errors.length}</Table.Td>
                      <Table.Td><Anchor component={Link} to={`/projects/${s.project_id}?tab=code`}>Code analysis</Anchor></Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
          </Card>
        );
      }}
    </QueryState>
  );
}

type Engine = { name: string; description: string };

function EnginePicker({ engines, selected, onChange, error }: { engines: Engine[]; selected: string[]; onChange: (v: string[]) => void; error?: string }) {
  const all = selected.length === engines.length;
  return (
    <div>
      <Text size="sm" fw={500} mb={4}>Security engines</Text>
      <details>
        <summary style={{ cursor: "pointer" }}>
          <Text span size="sm">{all ? `All engines (${engines.length})` : `${selected.length} of ${engines.length} engines`} · Customize</Text>
        </summary>
        <Stack gap={6} mt="xs" role="group" aria-label="Security engines">
          {engines.map((en) => (
            <Checkbox key={en.name} label={en.name.replace("_", " ")} description={en.description}
              checked={selected.includes(en.name)}
              onChange={(x) => onChange(x.currentTarget.checked ? [...selected, en.name] : selected.filter((e) => e !== en.name))} />
          ))}
        </Stack>
      </details>
      {error && <Text size="xs" c="red" mt={4}>{error}</Text>}
    </div>
  );
}

/** Scan a project that already exists, so the new run joins its history and can be compared
 * with, or baselined against, the earlier ones. */
function ExistingProjectForm({ engines, projects }: { engines: Engine[]; projects: ProjectOverview[] }) {
  const [params] = useSearchParams();
  const [projectId, setProjectId] = useState(() => {
    const wanted = projects.find((o) => o.project.project_id === params.get("project"));
    return (wanted ?? projects[0])?.project.project_id ?? "";
  });
  const [selected, setSelected] = useState(() => engines.map((e) => e.name));
  const [attest, setAttest] = useState(false);
  const scans = useRecords<ScanJob>("scans", { project_id: projectId, limit: 200 });
  const start = useStartScan(projectId);
  const navigate = useNavigate();
  const project = projects.find((o) => o.project.project_id === projectId)?.project;
  const previous = (scans.data?.items ?? [])
    .filter((s) => s.module === "codeguard")
    .sort((a, b) => b.created_at.localeCompare(a.created_at))[0];
  const uploadId = previous?.parameters.upload_id;
  const hasSource = Boolean(project?.repository_path || project?.repository_url || uploadId);

  const submit = () =>
    start.mutate(
      {
        module: "codeguard",
        targets: ["codeguard"],
        parameters: { ...(previous?.parameters ?? {}), engines: selected },
        confirmed: true,
      },
      {
        onSuccess: (s) => {
          notifications.show({ color: "green", message: "CodeGuard scan started" });
          navigate(`/projects/${s.project_id}/scans/${s.scan_id}`);
        },
      },
    );

  return (
    <Stack gap="md">
      <Select label="Project" searchable allowDeselect={false} value={projectId}
        onChange={(v) => { if (v) { setProjectId(v); start.reset(); } }}
        data={projects.map((o) => ({ value: o.project.project_id, label: o.project.name }))} />
      {project && (
        <Text size="sm" c="dimmed">
          {project.repository_url || project.repository_path || (uploadId ? "Uses the archive uploaded for this project's last scan." : "This project has no repository source yet. Create a new project instead.")}
          {previous ? " Exclusions and other options are taken from its last CodeGuard scan." : ""}
        </Text>
      )}
      <EnginePicker engines={engines} selected={selected} onChange={setSelected} />
      <Checkbox label="I confirm I am authorized to scan this project's source code and want to start the scan." checked={attest}
        onChange={(x) => setAttest(x.currentTarget.checked)} />
      {start.isError && <ErrorAlert error={start.error} title="The scan was not started" />}
      <Group justify="flex-end">
        <Button loading={start.isPending} disabled={!attest || !hasSource || selected.length === 0 || scans.isPending} onClick={submit}>Start scan</Button>
      </Group>
    </Stack>
  );
}

function NewScanDrawer({ opened, onClose, engines }: { opened: boolean; onClose: () => void; engines: Engine[] }) {
  const projects = useProjects({ status: "active", limit: 200 });
  const candidates = (projects.data?.items ?? []).filter((o) => o.project.scan_policy?.allowed_modules?.includes("codeguard"));
  const [mode, setMode] = useState<"existing" | "new" | null>(null);
  const effective = candidates.length === 0 ? "new" : (mode ?? "existing");
  return (
    <Drawer opened={opened} onClose={onClose} position="right" size="xl" title="New CodeGuard scan" keepMounted={false}>
      <Stack gap="md">
        {candidates.length > 0 && (
          <SegmentedControl value={effective} onChange={(x) => setMode(x as "existing" | "new")}
            data={[{ label: "Scan an existing project", value: "existing" }, { label: "New project", value: "new" }]} />
        )}
        {effective === "existing" ? <ExistingProjectForm engines={engines} projects={candidates} /> : <NewScanForm engines={engines} />}
      </Stack>
    </Drawer>
  );
}

const ARCHIVE_EXT = [".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz"];

interface FormValues {
  name: string;
  source: "path" | "url" | "zip";
  path: string;
  url: string;
  ref: string;
  alias: string;
  archive: File | null;
  organization: string;
  owner: string;
  by: string;
  start: string;
  end: string;
  attest: boolean;
  engines: string[];
  exclusions: string;
  history: boolean;
}

function initial(allEngines: string[]): FormValues {
  const now = new Date();
  return {
    name: "", source: "path", path: "", url: "", ref: "", alias: "", archive: null, organization: "", owner: "", by: "",
    start: isoToLocalInput(now.toISOString()), end: isoToLocalInput(plusDays(now, 90).toISOString()),
    attest: false, engines: allEngines, exclusions: "", history: true,
  };
}

function NewScanForm({ engines }: { engines: Engine[] }) {
  const [v, setV] = useState<FormValues>(() => initial(engines.map((e) => e.name)));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const create = useCreateAndStartCodeGuardScan();
  const navigate = useNavigate();
  const set = <K extends keyof FormValues>(k: K, val: FormValues[K]) => setV({ ...v, [k]: val });

  const submit = () => {
    const e: Record<string, string> = {};
    if (!v.name.trim()) e.name = "Name is required";
    if (v.source === "path" && !v.path.trim()) e.path = "Repository path is required";
    if (v.source === "url" && !v.url.trim()) e.url = "Repository URL is required";
    if (v.source === "zip" && !v.archive) e.archive = "Choose a source archive";
    if (v.source === "zip" && v.archive && !ARCHIVE_EXT.some((x) => v.archive!.name.toLowerCase().endsWith(x))) e.archive = "Only .zip, .tar, .tar.gz, .tgz, .tar.bz2 or .tar.xz archives are accepted";
    if (v.source === "zip" && v.archive && v.archive.size > 100 * 1024 * 1024) e.archive = "The archive is larger than the 100 MB limit";
    if (v.source === "url" && v.ref.trim() && !/^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/.test(v.ref.trim())) e.ref = "Use a branch, tag or full 40-character commit id";
    if (!v.organization.trim()) e.organization = "Organization is required";
    if (!v.owner.trim()) e.owner = "Target owner is required";
    if (!v.by.trim()) e.by = "Authorized-by is required";
    if (new Date(v.end) <= new Date(v.start)) e.end = "End must be after start";
    if (v.engines.length === 0) e.engines = "Select at least one engine";
    if (!v.attest) e.attest = "You must attest that you hold this authorization";
    setErrors(e);
    if (Object.keys(e).length > 0) return;
    const exclusions = v.exclusions.split("\n").map((x) => x.trim()).filter(Boolean);
    const project: RepoScanProjectCreate = {
      name: v.name.trim(),
      client_name: v.name.trim(),
      authorization: {
        organization: v.organization.trim(), target_owner: v.owner.trim(), authorized_by: v.by.trim(), reference: "",
        window_start: localInputToIso(v.start), window_end: localInputToIso(v.end), notes: "", attestation: v.attest,
      },
      repository_path: v.source === "path" ? v.path.trim() : "",
      repository_url: v.source === "url" ? v.url.trim() : "",
      repository_credential_alias: v.source === "url" ? v.alias.trim() : "",
      scan_policy: { allowed_modules: ["codeguard"] },
    };
    const scan: StartScanRequest = {
      module: "codeguard",
      targets: ["codeguard"],
      parameters: {
        engines: v.engines, exclude_paths: exclusions, include_git_history: v.history,
        ...(v.source === "url" && v.ref.trim() ? { git_ref: v.ref.trim() } : {}),
      },
      confirmed: true,
    };
    create.mutate({ project, scan, archive: v.source === "zip" ? (v.archive ?? undefined) : undefined }, {
      onSuccess: ({ project: p, scan: s }) => {
        notifications.show({ color: "green", message: `CodeGuard scan started for “${p.name}”` });
        navigate(`/projects/${p.project_id}/scans/${s.scan_id}`);
      },
    });
  };

  return (
      <Stack gap="md">
        <TextInput label="Name" required value={v.name} error={errors.name} onChange={(x) => set("name", x.currentTarget.value)} />
        <div>
          <Text size="sm" fw={500} mb={4}>Repository source</Text>
          <Stack gap="xs">
            <SegmentedControl value={v.source} onChange={(x) => set("source", x as "path" | "url" | "zip")}
              data={[{ label: "Local path", value: "path" }, { label: "Clone from a URL (https)", value: "url" }, { label: "Upload an archive", value: "zip" }]} />
            {v.source === "path" ? (
              <TextInput label="Repository path" required placeholder="D:\path\to\repo" value={v.path} error={errors.path}
                onChange={(x) => set("path", x.currentTarget.value)} />
            ) : v.source === "zip" ? (
              <FileInput label="Source archive (.zip, .tar, .tar.gz, .tar.bz2, .tar.xz)" required placeholder="Choose a file" accept=".zip,.tar,.tar.gz,.tgz,.tar.bz2,.tar.xz,application/zip,application/gzip,application/x-tar" clearable
                value={v.archive} error={errors.archive} onChange={(f) => set("archive", f)}
                description="Extracted as inert data (never executed). Limits: 100 MB archive, 400 MB expanded, 10 MB per file; larger files are skipped and listed." />
            ) : (
              <>
                <TextInput label="Repository URL" required placeholder="https://github.com/org/repo.git" value={v.url} error={errors.url}
                  onChange={(x) => set("url", x.currentTarget.value)} />
                <TextInput label="Branch, tag or commit (optional)" placeholder="default branch"
                  description="A branch or tag name, or a full 40-character commit id. An unknown ref fails the scan; it never falls back."
                  value={v.ref} error={errors.ref} onChange={(x) => set("ref", x.currentTarget.value)} />
                <TextInput label="Credential alias (optional)" description="e.g. env:MY_GIT_TOKEN — a reference only, never a raw secret."
                  value={v.alias} onChange={(x) => set("alias", x.currentTarget.value)} />
              </>
            )}
          </Stack>
        </div>
        <EnginePicker engines={engines} selected={v.engines} onChange={(x) => set("engines", x)} error={errors.engines} />
        <Textarea label="Exclusions (one glob or path prefix per line)" description="Matching files are skipped and listed as excluded in the coverage report."
          placeholder={"tests/*\ndocs/"} autosize minRows={2} value={v.exclusions} onChange={(x) => set("exclusions", x.currentTarget.value)} />
        <Checkbox label="Analyse git history when the repository has one" description="URL clones are shallow, so only the fetched commits are analysed."
          checked={v.history} onChange={(x) => set("history", x.currentTarget.checked)} />
        <div>
          <Text size="sm" fw={500} mb={4}>Authorization</Text>
          <Stack gap="xs">
            <Group grow>
              <TextInput label="Organization / client" required value={v.organization} error={errors.organization} onChange={(x) => set("organization", x.currentTarget.value)} />
              <TextInput label="Target owner" required value={v.owner} error={errors.owner} onChange={(x) => set("owner", x.currentTarget.value)} />
            </Group>
            <TextInput label="Authorized by" required value={v.by} error={errors.by} onChange={(x) => set("by", x.currentTarget.value)} />
            <Group grow>
              <TextInput type="datetime-local" label="Window start (local time)" required value={v.start} onChange={(x) => set("start", x.currentTarget.value)} />
              <TextInput type="datetime-local" label="Window end (local time)" required value={v.end} error={errors.end} onChange={(x) => set("end", x.currentTarget.value)} />
            </Group>
            <Checkbox label="Operator attestation: I confirm I am authorized to scan this repository's source code within this window."
              checked={v.attest} error={errors.attest} onChange={(x) => set("attest", x.currentTarget.checked)} />
          </Stack>
        </div>
        {create.isError && <ErrorAlert error={create.error} title="The scan was not started" />}
        <Alert color="blue" variant="light">
          CodeGuard reads source files only: repository code is never executed or installed, and secret values are never stored.
        </Alert>
        <Group justify="flex-end">
          <Button loading={create.isPending} onClick={submit}>Start scan</Button>
        </Group>
      </Stack>
  );
}

export function CodeGuardPage() {
  const catalog = useCodeGuardCatalog();
  const [params, setParams] = useSearchParams();
  const setOpen = (open: boolean) => {
    const next = new URLSearchParams(params);
    if (open) next.set("new", "scan");
    else {
      next.delete("new");
      next.delete("project");
    }
    setParams(next, { replace: true });
  };
  return (
    <>
      <PageHeader
        title="Kavach CodeGuard"
        description="Proprietary static analysis: source-to-sink taint, authentication and authorization analysis, API inventory, secrets, configuration and git history."
        crumbs={[{ label: "CodeGuard" }]}
        actions={
          <Group gap="sm">
            <Button component={Link} to="/codeguard/rules" variant="default">Security rules &amp; test lab</Button>
            <Button onClick={() => setOpen(true)}>New scan</Button>
          </Group>
        }
      />
      <Stack gap="lg">
        <RecentScans />
        <QueryState query={catalog} loadingLabel="Loading engines…">
          {(c) => (
            <>
              <NewScanDrawer opened={params.get("new") === "scan"} onClose={() => setOpen(false)} engines={c.engines} />
              <Card component="section" aria-labelledby="cg-lim-h">
                <Group justify="space-between" mb="xs">
                  <Title order={2} size="h4" id="cg-lim-h">Analysis limitations</Title>
                  <Badge variant="light">engine {c.engine_version} · rules {c.rule_catalog}</Badge>
                </Group>
                <Stack gap={4}>
                  {c.limitations.map((l) => <Text key={l} size="sm">• {l}</Text>)}
                </Stack>
              </Card>
            </>
          )}
        </QueryState>
      </Stack>
    </>
  );
}
