import { Alert, Anchor, Badge, Button, Card, Checkbox, FileInput, Group, SegmentedControl, SimpleGrid, Stack, Table, Text, Textarea, TextInput, Title } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useCodeGuardCatalog, useCreateAndStartCodeGuardScan, useFindings, useRecords } from "../api/hooks";
import type { RepoScanProjectCreate, ScanJob, StartScanRequest } from "../api/types";
import { KpiCard } from "../components/KpiCard";
import { PageHeader } from "../components/PageHeader";
import { EmptyState, ErrorAlert, QueryState } from "../components/QueryState";
import { ScanStateLabel } from "../components/StatusLabel";
import { isoToLocalInput, localInputToIso } from "../lib/format";

export const CODEGUARD_SOURCE = "Kavach CodeGuard";
const OPEN_STATUSES = new Set(["new", "confirmed", "needs_review", "retest_needed"]);
const PAGE = 200;

const plusDays = (d: Date, days: number) => new Date(d.getTime() + days * 86_400_000);

/** Overview KPIs. Every number is derived from backend records; when more findings exist than one
 * page holds, the panel says so rather than presenting a partial count as the total. */
function Overview() {
  const scans = useRecords<ScanJob>("scans", { limit: PAGE });
  const findings = useFindings({ source: CODEGUARD_SOURCE, limit: PAGE });
  return (
    <QueryState query={scans} loadingLabel="Loading CodeGuard overview…">
      {(sp) => (
        <QueryState query={findings}>
          {(fp) => {
            const cg = sp.items.filter((s) => s.module === "codeguard");
            const sev = (k: string) => fp.items.filter((i) => i.finding.severity === k).length;
            const open = fp.items.filter((i) => OPEN_STATUSES.has(i.finding.analyst_status)).length;
            const fixed = fp.items.filter((i) => i.finding.analyst_status === "fixed").length;
            const repos = new Set(cg.map((s) => s.project_id)).size;
            const partial = fp.total > fp.items.length;
            const byCategory = new Map<string, number>();
            const byCwe = new Map<number, number>();
            for (const i of fp.items) {
              const cat = i.finding.category ?? "uncategorized";
              byCategory.set(cat, (byCategory.get(cat) ?? 0) + 1);
              for (const c of i.finding.cwe_ids) byCwe.set(c, (byCwe.get(c) ?? 0) + 1);
            }
            const link = () => "/codeguard#cg-cat-h";
            return (
              <Stack gap="md">
                <SimpleGrid cols={{ base: 2, sm: 4 }}>
                  <KpiCard label="Repositories scanned" value={repos} to="/codeguard#cg-recent-h" />
                  <KpiCard label="CodeGuard scans" value={cg.length} to="/codeguard#cg-recent-h" />
                  <KpiCard label="Running scans" value={cg.filter((s) => ["queued", "validating", "running"].includes(s.state)).length} to="/codeguard#cg-recent-h" />
                  <KpiCard label="Failed scans" value={cg.filter((s) => ["failed", "interrupted"].includes(s.state)).length} to="/codeguard#cg-recent-h" />
                </SimpleGrid>
                <SimpleGrid cols={{ base: 2, sm: 4, lg: 6 }}>
                  <KpiCard label="Critical" value={sev("critical")} to={link()} />
                  <KpiCard label="High" value={sev("high")} to={link()} />
                  <KpiCard label="Medium" value={sev("medium")} to={link()} />
                  <KpiCard label="Low" value={sev("low")} to={link()} />
                  <KpiCard label="Open" value={open} to="/codeguard#cg-cat-h" />
                  <KpiCard label="Fixed" value={fixed} to={link()} />
                </SimpleGrid>
                {partial && (
                  <Text size="xs" c="dimmed" role="status">
                    Finding counts cover the first {fp.items.length} of {fp.total} CodeGuard findings (newest first); open the findings workbench for the full set.
                  </Text>
                )}
                <SimpleGrid cols={{ base: 1, md: 2 }}>
                  <Card component="section" aria-labelledby="cg-cat-h">
                    <Title order={2} size="h4" id="cg-cat-h" mb="sm">Findings by category</Title>
                    {byCategory.size === 0 ? (
                      <Text size="sm" c="dimmed">No CodeGuard findings yet.</Text>
                    ) : (
                      <Table aria-label="Findings by category">
                        <Table.Tbody>
                          {[...byCategory.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => (
                            <Table.Tr key={k}><Table.Td>{k.replace("codeguard_", "")}</Table.Td><Table.Td ta="right">{n}</Table.Td></Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    )}
                  </Card>
                  <Card component="section" aria-labelledby="cg-cwe-h">
                    <Title order={2} size="h4" id="cg-cwe-h" mb="sm">Findings by CWE</Title>
                    {byCwe.size === 0 ? (
                      <Text size="sm" c="dimmed">No CWE-mapped findings yet.</Text>
                    ) : (
                      <Table aria-label="Findings by CWE">
                        <Table.Tbody>
                          {[...byCwe.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k, n]) => (
                            <Table.Tr key={k}><Table.Td>CWE-{k}</Table.Td><Table.Td ta="right">{n}</Table.Td></Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    )}
                  </Card>
                </SimpleGrid>
                <Card component="section" aria-labelledby="cg-recent-h">
                  <Title order={2} size="h4" id="cg-recent-h" mb="sm">Recent CodeGuard scans</Title>
                  {cg.length === 0 ? (
                    <EmptyState title="No CodeGuard scans yet">Start one below.</EmptyState>
                  ) : (
                    <Table aria-label="Recent CodeGuard scans">
                      <Table.Thead>
                        <Table.Tr><Table.Th>Started</Table.Th><Table.Th>State</Table.Th><Table.Th>Stage</Table.Th><Table.Th>Warnings</Table.Th><Table.Th>Security intelligence</Table.Th></Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {cg.slice(0, 8).map((s) => (
                          <Table.Tr key={s.scan_id}>
                            <Table.Td><Anchor component={Link} to={`/projects/${s.project_id}/scans/${s.scan_id}`}>{s.queued_at ?? s.created_at}</Anchor></Table.Td>
                            <Table.Td><ScanStateLabel state={s.state} /></Table.Td>
                            <Table.Td>{s.progress.stage || "—"}</Table.Td>
                            <Table.Td>{s.warnings.length + s.errors.length}</Table.Td>
                            <Table.Td><Anchor component={Link} to={`/codeguard/intelligence/${s.project_id}`}>Dashboard</Anchor></Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  )}
                </Card>
              </Stack>
            );
          }}
        </QueryState>
      )}
    </QueryState>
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

function NewScanForm({ engines }: { engines: { name: string; description: string }[] }) {
  const [v, setV] = useState<FormValues>(() => initial(engines.map((e) => e.name)));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const create = useCreateAndStartCodeGuardScan();
  const navigate = useNavigate();
  const set = <K extends keyof FormValues>(k: K, val: FormValues[K]) => setV({ ...v, [k]: val });

  const toggleEngine = (name: string, on: boolean) => set("engines", on ? [...v.engines, name] : v.engines.filter((e) => e !== name));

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
    <Card component="section" aria-labelledby="cg-new-h" maw={760}>
      <Title order={2} size="h4" id="cg-new-h" mb="sm">New CodeGuard scan</Title>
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
        <div>
          <Text size="sm" fw={500} mb={4}>Security engines</Text>
          <Stack gap={6} role="group" aria-label="Security engines">
            {engines.map((en) => (
              <Checkbox key={en.name} label={en.name.replace("_", " ")} description={en.description}
                checked={v.engines.includes(en.name)} onChange={(x) => toggleEngine(en.name, x.currentTarget.checked)} />
            ))}
            {errors.engines && <Text size="xs" c="red">{errors.engines}</Text>}
          </Stack>
        </div>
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
    </Card>
  );
}

export function CodeGuardPage() {
  const catalog = useCodeGuardCatalog();
  return (
    <>
      <PageHeader
        title="Kavach CodeGuard"
        description="Proprietary static analysis: source-to-sink taint, authentication and authorization analysis, API inventory, secrets, configuration and git history."
        crumbs={[{ label: "CodeGuard" }]}
        actions={<Button component={Link} to="/codeguard/rules" variant="light">Security rules &amp; test lab</Button>}
      />
      <Stack gap="lg">
        <Overview />
        <QueryState query={catalog} loadingLabel="Loading engines…">
          {(c) => (
            <>
              <NewScanForm engines={c.engines} />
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
