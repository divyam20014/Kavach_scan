import { Alert, Anchor, Badge, Button, Card, Code, Group, List, Select, SimpleGrid, Stack, Table, Text, TextInput } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useState } from "react";
import { Link } from "react-router-dom";
import { ApiError } from "../api/client";
import {
  useCodeGuardAttackPaths,
  useCodeGuardBaseline,
  useCodeGuardDataFlow,
  useCodeGuardGraph,
  useCodeGuardReachability,
  useCodeGuardRegression,
  useCodeGuardRuntime,
  useSetCodeGuardBaseline,
} from "../api/codeguardIntel";
import type { AttackPath, AttackPathStep, BriefFinding, ReachState, RuntimeStatus } from "../api/codeguardIntel";
import type { ScanJob } from "../api/types";
import { EmptyState, QueryState } from "../components/QueryState";
import { formatDateTime, humanize } from "../lib/format";

export const SEV_COLOR: Record<string, string> = { critical: "red", high: "orange", medium: "yellow", low: "blue", informational: "gray", info: "gray" };
export const REACH_LABEL: Record<ReachState, string> = {
  confirmed_reachable: "Confirmed reachable",
  potentially_reachable: "Potentially reachable",
  unreachable_in_scope: "Unreachable within analyzed scope",
  unknown: "Unknown",
};
const REACH_COLOR: Record<ReachState, string> = { confirmed_reachable: "red", potentially_reachable: "orange", unreachable_in_scope: "gray", unknown: "violet" };
export const RUNTIME_LABEL: Record<RuntimeStatus, string> = {
  runtime_confirmed: "Runtime-confirmed",
  runtime_correlated: "Runtime-correlated",
  not_reproduced: "Not reproduced",
  inconclusive: "Inconclusive",
  static_only: "Static-only",
};
const RUNTIME_COLOR: Record<RuntimeStatus, string> = { runtime_confirmed: "red", runtime_correlated: "orange", not_reproduced: "teal", inconclusive: "violet", static_only: "gray" };

export const Sev = ({ s }: { s: string }) => <Badge color={SEV_COLOR[s] ?? "gray"} variant="light">{s}</Badge>;
const ReachBadge = ({ s }: { s: ReachState }) => <Badge color={REACH_COLOR[s]} variant="light">{REACH_LABEL[s]}</Badge>;
const RuntimeBadge = ({ s }: { s: RuntimeStatus }) => <Badge color={RUNTIME_COLOR[s]} variant="light">{RUNTIME_LABEL[s]}</Badge>;

export function Stat({ label, value, hint }: { label: string; value: number | string; hint?: string }) {
  return (
    <Card withBorder padding="sm">
      <Text size="xs" c="dimmed">{label}</Text>
      <Text fw={700} size="xl">{value}</Text>
      {hint && <Text size="xs" c="dimmed">{hint}</Text>}
    </Card>
  );
}

function Limits({ items }: { items: string[] }) {
  if (!items.length) return null;
  return (
    <Alert color="gray" variant="light" title="What this analysis does not do">
      <List size="xs" spacing={2}>{items.map((l) => <List.Item key={l}>{l}</List.Item>)}</List>
    </Alert>
  );
}

const NotReady = () => <Text size="sm" c="dimmed">Results are written when the scan finishes.</Text>;

// ------------------------------------------------------------------------------ attack-path graph

const STEP_FILL: Record<AttackPathStep["kind"], string> = { entry: "var(--mantine-color-blue-light)", call: "var(--mantine-color-gray-light)", sink: "var(--mantine-color-red-light)", asset: "var(--mantine-color-grape-light)" };
const trunc = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** Layered left-to-right diagram: entry -> calls -> sink, with the assets the chain touches below the sink.
 * Dashed edges are call links matched by name only (potential). The same facts are listed in a table beneath it. */
export function PathGraph({ path }: { path: AttackPath }) {
  const main = path.steps.filter((s) => s.kind !== "asset");
  const assets = path.steps.filter((s) => s.kind === "asset");
  const W = 150, H = 46, GAP = 34;
  const width = Math.max(main.length, 1) * (W + GAP) + 10;
  const height = assets.length ? 150 : 80;
  const x = (i: number) => 5 + i * (W + GAP);
  return (
    <svg role="img" aria-label={`Attack path graph for ${path.title}`} viewBox={`0 0 ${width} ${height}`} width="100%" style={{ maxWidth: width, minWidth: Math.min(width, 520) }}>
      {main.map((s, i) => i > 0 && (
        <line key={`e${i}`} x1={x(i - 1) + W} y1={30} x2={x(i)} y2={30} stroke="currentColor" strokeWidth={1.5} strokeDasharray={s.via?.strength === "potential" ? "5 4" : undefined} opacity={0.7} />
      ))}
      {main.map((s, i) => (
        <g key={`n${i}`}>
          <rect x={x(i)} y={8} width={W} height={H} rx={6} fill={STEP_FILL[s.kind]} stroke="currentColor" strokeWidth={s.kind === "sink" ? 2 : 1} />
          <text x={x(i) + 8} y={26} fontSize={11} fontWeight={600} fill="currentColor">{trunc(s.label, 22)}</text>
          <text x={x(i) + 8} y={41} fontSize={9.5} fill="currentColor" opacity={0.7}>{s.kind}{s.file ? ` · ${trunc(s.file.split("/").pop() ?? "", 16)}:${s.line}` : ""}</text>
        </g>
      ))}
      {assets.slice(0, 4).map((a, i) => {
        const sinkCx = x(Math.max(main.length - 1, 0)) + W / 2;
        const col = Math.max(main.length - 1 - i, 0);
        return (
          <g key={`a${i}`}>
            <line x1={sinkCx} y1={8 + H} x2={x(col) + W / 2} y2={100} stroke="currentColor" strokeWidth={1} strokeDasharray="3 3" opacity={0.6} />
            <rect x={x(col)} y={100} width={W} height={H - 6} rx={6} fill={STEP_FILL.asset} stroke="currentColor" />
            <text x={x(col) + 8} y={124} fontSize={10.5} fill="currentColor">{trunc(a.label, 24)}</text>
          </g>
        );
      })}
    </svg>
  );
}

function PathCard({ p }: { p: AttackPath }) {
  return (
    <Card withBorder padding="md" data-testid="attack-path">
      <Stack gap="sm">
        <Group justify="space-between" align="flex-start">
          <Stack gap={2}>
            <Text fw={600}>{p.title}</Text>
            <Text size="xs" c="dimmed">{p.id} · {p.kind} path · entry {p.entry.file}:{p.entry.line}</Text>
          </Stack>
          <Group gap="xs">
            <Sev s={p.risk} />
            <Badge variant="outline" title={p.confidence_basis.join("; ")}>confidence: {p.confidence}</Badge>
            <ReachBadge s={p.reachability} />
          </Group>
        </Group>
        <div style={{ overflowX: "auto" }}><PathGraph path={p} /></div>
        <Table withTableBorder aria-label={`Steps of ${p.id}`}>
          <Table.Thead><Table.Tr><Table.Th>#</Table.Th><Table.Th>Step</Table.Th><Table.Th>Location</Table.Th><Table.Th>Link / detail</Table.Th></Table.Tr></Table.Thead>
          <Table.Tbody>
            {p.steps.map((s, i) => (
              <Table.Tr key={i}>
                <Table.Td>{i + 1}</Table.Td>
                <Table.Td><Badge size="xs" variant="light" mr={6}>{s.kind}</Badge>{s.label}</Table.Td>
                <Table.Td>{s.file ? <Code>{s.file}:{s.line}</Code> : "–"}</Table.Td>
                <Table.Td><Text size="xs">{s.via ? `${s.via.kind} (${s.via.strength}${s.via.conditional ? ", conditional" : ""}) ${s.via.note}` : s.detail}</Text></Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
        <SimpleGrid cols={{ base: 1, md: 2 }}>
          <Stack gap={4}>
            <Text size="sm" fw={600}>Security boundaries</Text>
            {p.boundaries.map((b) => <Text size="xs" key={b.name}>{b.name}: <b>{b.state}</b>{b.evidence ? ` (${b.evidence})` : ""}</Text>)}
            <Text size="sm" fw={600} mt="xs">Affected assets</Text>
            {p.assets.length ? p.assets.map((a) => <Text size="xs" key={a.type + a.name}>{a.relation} {humanize(a.type)}: <b>{a.name}</b> <Text span c="dimmed">({a.strength})</Text></Text>) : <Text size="xs" c="dimmed">None identified on this path.</Text>}
          </Stack>
          <Stack gap={4}>
            <Text size="sm" fw={600}>Supporting findings</Text>
            {p.supporting.map((s) => (
              <Text size="xs" key={s.fingerprint}><Sev s={s.severity} /> {s.title} <Text span c="dimmed">[{humanize(s.role)}] {s.path}:{s.line}</Text></Text>
            ))}
          </Stack>
        </SimpleGrid>
        <Text size="sm"><b>Potential impact:</b> {p.impact}</Text>
        <Text size="xs" c="dimmed">Risk basis: {p.risk_basis}. Confidence basis: {p.confidence_basis.join("; ")}.</Text>
        {p.also_reachable_from.length > 0 && <Text size="xs" c="dimmed">{p.also_reachable_from.join("; ")}</Text>}
        <div>
          <Text size="sm" fw={600}>Remediation</Text>
          <List size="sm">{p.remediation.map((r) => <List.Item key={r}>{r}</List.Item>)}</List>
        </div>
      </Stack>
    </Card>
  );
}

export function CodeGuardAttackPathsTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const q = useCodeGuardAttackPaths(scan.project_id, scan.scan_id, ready);
  if (!ready) return <NotReady />;
  return (
    <QueryState query={q} loadingLabel="Loading attack paths…">
      {(d) => (
        <Stack gap="md">
          <SimpleGrid cols={{ base: 2, sm: 4 }}>
            <Stat label="Attack paths" value={d.total} />
            <Stat label="Critical risk" value={d.summary.by_risk?.critical ?? 0} />
            <Stat label="Chains (several related findings)" value={d.summary.by_kind?.chain ?? 0} />
            <Stat label="Probable confidence" value={d.summary.by_confidence?.probable ?? 0} />
          </SimpleGrid>
          <Alert color="blue" variant="light">
            A path links an inventoried route to a finding through the call graph and lists only findings on that call chain or the same route.
            Paths are leads for review; none is proof of exploitability and none is reported as confirmed.
          </Alert>
          {d.paths.length === 0 ? (
            <EmptyState title="No attack paths">No route was connected to an exploitable finding by the call graph in this scan. That does not mean none exists; see the limitations below.</EmptyState>
          ) : d.paths.map((p) => <PathCard key={p.id} p={p} />)}
          <Limits items={d.limitations} />
        </Stack>
      )}
    </QueryState>
  );
}

// -------------------------------------------------------------------------------------- reachability

export function CodeGuardReachabilityTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const [state, setState] = useState("");
  const q = useCodeGuardReachability(scan.project_id, scan.scan_id, state, ready);
  if (!ready) return <NotReady />;
  return (
    <QueryState query={q} loadingLabel="Loading reachability…">
      {(d) => (
        <Stack gap="md">
          <SimpleGrid cols={{ base: 2, sm: 4 }}>
            {(Object.keys(REACH_LABEL) as ReachState[]).map((k) => <Stat key={k} label={REACH_LABEL[k]} value={d.summary.by_state?.[k] ?? 0} />)}
          </SimpleGrid>
          <Text size="sm" c="dimmed">
            Call graph: {d.call_graph.functions ?? 0} functions, {d.call_graph.confirmed_edges ?? 0} confirmed and {d.call_graph.potential_edges ?? 0} potential edges,
            {" "}{d.call_graph.entry_points ?? 0} entry points, {d.call_graph.files_with_dynamic_dispatch ?? 0} file(s) with dynamic dispatch.
          </Text>
          <Select label="State" clearable placeholder="All" value={state || null} onChange={(v) => setState(v ?? "")}
            data={(Object.keys(REACH_LABEL) as ReachState[]).map((k) => ({ value: k, label: REACH_LABEL[k] }))} w={300} />
          <Table withTableBorder striped aria-label="Reachability by finding">
            <Table.Thead><Table.Tr><Table.Th>Finding</Table.Th><Table.Th>State</Table.Th><Table.Th>Entry</Table.Th><Table.Th>Why</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {d.findings.map((f) => (
                <Table.Tr key={f.fingerprint}>
                  <Table.Td><Sev s={f.severity ?? "low"} /> {f.title}<br /><Code>{f.file}:{f.line}</Code></Table.Td>
                  <Table.Td><ReachBadge s={f.state} /></Table.Td>
                  <Table.Td>{f.entry ? `${f.entry.method} ${f.entry.path}` : "–"}{f.exposure !== "unknown" && f.entry ? <Text size="xs" c="dimmed">{f.exposure}</Text> : null}</Table.Td>
                  <Table.Td><Text size="xs">{f.reason}</Text>{f.path.length > 1 && <Text size="xs" c="dimmed">{f.path.map((s) => s.function).join(" → ")}</Text>}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
          <Limits items={d.limitations} />
        </Stack>
      )}
    </QueryState>
  );
}

// ------------------------------------------------------------------------------------ security graph

export function CodeGuardGraphTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const [type, setType] = useState("");
  const [text, setText] = useState("");
  const q = useCodeGuardGraph(scan.project_id, scan.scan_id, type, text, ready);
  if (!ready) return <NotReady />;
  return (
    <QueryState query={q} loadingLabel="Loading security graph…">
      {(g) => (
        <Stack gap="md">
          {g.counts.truncated && <Alert color="orange" title="Graph truncated">The graph hit its size cap; some nodes and edges are missing.</Alert>}
          <SimpleGrid cols={{ base: 2, sm: 4 }}>
            <Stat label="Nodes" value={g.counts.nodes} />
            <Stat label="Edges" value={g.counts.edges} />
            {Object.entries(g.counts.node_types).slice(0, 2).map(([k, v]) => <Stat key={k} label={humanize(k)} value={v} />)}
          </SimpleGrid>
          <Group>
            <Select label="Entity type" clearable placeholder="All" data={g.node_types.map((t) => ({ value: t, label: humanize(t) }))} value={type || null} onChange={(v) => setType(v ?? "")} />
            <TextInput label="Search label" value={text} onChange={(e) => setText(e.currentTarget.value)} />
          </Group>
          <Text size="xs" c="dimmed">Showing {g.returned_nodes} of {g.matched_nodes} matching nodes. Relationship counts: {Object.entries(g.counts.edge_types).map(([k, v]) => `${humanize(k)} ${v}`).join(", ")}.</Text>
          <Table withTableBorder striped aria-label="Graph nodes">
            <Table.Thead><Table.Tr><Table.Th>Type</Table.Th><Table.Th>Label</Table.Th><Table.Th>Outgoing relationships</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {g.nodes.slice(0, 200).map((n) => {
                const out = g.edges.filter((e) => e.source === n.id);
                return (
                  <Table.Tr key={n.id}>
                    <Table.Td><Badge variant="light">{humanize(n.type)}</Badge></Table.Td>
                    <Table.Td>{n.label}</Table.Td>
                    <Table.Td><Text size="xs">{out.slice(0, 5).map((e) => `${humanize(e.type)}${e.strength === "potential" ? "?" : ""} → ${g.nodes.find((x) => x.id === e.target)?.label ?? ""}`).join("; ") || "–"}</Text></Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </Stack>
      )}
    </QueryState>
  );
}

// ------------------------------------------------------------------------------------- sensitive data

export function CodeGuardDataFlowTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const q = useCodeGuardDataFlow(scan.project_id, scan.scan_id, ready);
  if (!ready) return <NotReady />;
  return (
    <QueryState query={q} loadingLabel="Loading data flows…">
      {(d) => (
        <Stack gap="md">
          <SimpleGrid cols={{ base: 2, sm: 4 }}>
            {Object.entries(d.by_category).map(([k, v]) => <Stat key={k} label={humanize(k)} value={`${v.risky} risky / ${v.flows}`} />)}
          </SimpleGrid>
          <Alert color="blue" variant="light">{d.note} Flows marked “none” show movement with a protection (hashing, masking, truncation) or an expected destination.</Alert>
          {d.flows.length === 0 ? <EmptyState title="No sensitive-data flows">None of the classified identifiers reached a log, response, store or outbound call in the analysed code.</EmptyState> : (
            <Table withTableBorder striped aria-label="Sensitive data flows">
              <Table.Thead><Table.Tr><Table.Th>Data class</Table.Th><Table.Th>Identifier</Table.Th><Table.Th>Destination</Table.Th><Table.Th>Location</Table.Th><Table.Th>Risk</Table.Th></Table.Tr></Table.Thead>
              <Table.Tbody>
                {d.flows.slice(0, 300).map((f, i) => (
                  <Table.Tr key={i}>
                    <Table.Td>{f.label}</Table.Td>
                    <Table.Td><Code>{f.identifier}</Code></Table.Td>
                    <Table.Td>{humanize(f.sink)}{f.sink_target ? ` (${f.sink_target})` : ""}</Table.Td>
                    <Table.Td><Code>{f.path}:{f.sink_line}</Code></Table.Td>
                    <Table.Td>{f.risk === "finding" ? <Badge color="red" variant="light">{f.rule_id}</Badge> : <Badge color="gray" variant="light">{f.protections[0] ?? "none"}</Badge>}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )}
        </Stack>
      )}
    </QueryState>
  );
}

// ------------------------------------------------------------------------------------ runtime links

export function CodeGuardRuntimeTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const [status, setStatus] = useState("");
  const q = useCodeGuardRuntime(scan.project_id, scan.scan_id, status, ready);
  if (!ready) return <NotReady />;
  return (
    <QueryState query={q} loadingLabel="Correlating with runtime results…">
      {(d) => (
        <Stack gap="md">
          <Text size="sm" c="dimmed">
            Branch {d.repository.branch ?? "unknown"}, commit {d.repository.commit ? d.repository.commit.slice(0, 10) : "not recorded"}. {d.runtime_findings_considered} runtime finding(s) from {d.runtime_scans_available} web/API scan(s) considered.
          </Text>
          <SimpleGrid cols={{ base: 2, sm: 5 }}>
            {(Object.keys(RUNTIME_LABEL) as RuntimeStatus[]).map((k) => <Stat key={k} label={RUNTIME_LABEL[k]} value={d.summary[k]} />)}
          </SimpleGrid>
          <Alert color="yellow" variant="light">{d.notes[1]}</Alert>
          <Select label="Status" clearable placeholder="All" value={status || null} onChange={(v) => setStatus(v ?? "")} w={260}
            data={(Object.keys(RUNTIME_LABEL) as RuntimeStatus[]).map((k) => ({ value: k, label: RUNTIME_LABEL[k] }))} />
          <Table withTableBorder striped aria-label="Runtime correlation">
            <Table.Thead><Table.Tr><Table.Th>Source finding</Table.Th><Table.Th>Endpoint</Table.Th><Table.Th>Status</Table.Th><Table.Th>Evidence</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {d.findings.slice(0, 300).map((f) => (
                <Table.Tr key={f.fingerprint}>
                  <Table.Td><Sev s={f.severity} /> {f.title}<br /><Code>{f.path}:{f.line}</Code></Table.Td>
                  <Table.Td>{f.endpoint || "–"}</Table.Td>
                  <Table.Td><RuntimeBadge s={f.status} /></Table.Td>
                  <Table.Td>
                    <Text size="xs">{f.reason}</Text>
                    {f.runtime_findings.map((r) => <Text size="xs" c="dimmed" key={r.finding_id}>runtime: {r.title}{r.parameter ? ` (${r.parameter})` : ""}, {r.confidence}</Text>)}
                    {f.checks.map((c) => <Text size="xs" c="dimmed" key={c.rule_id + c.scan_id}>check {c.rule_id}: {c.outcome}</Text>)}
                    {f.caveat && <Text size="xs" c="orange">{f.caveat}</Text>}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Stack>
      )}
    </QueryState>
  );
}

// ------------------------------------------------------------------------------ baseline / regression

function FindingList({ title, items, color }: { title: string; items: BriefFinding[]; color: string }) {
  if (!items.length) return null;
  return (
    <Stack gap={4}>
      <Text fw={600}><Badge color={color} variant="light" mr={6}>{items.length}</Badge>{title}</Text>
      <Table withTableBorder aria-label={title}>
        <Table.Tbody>
          {items.slice(0, 100).map((f) => (
            <Table.Tr key={f.fingerprint}><Table.Td><Sev s={f.severity} /></Table.Td><Table.Td>{f.title}</Table.Td><Table.Td><Code>{f.path}:{f.line}</Code></Table.Td><Table.Td><Text size="xs" c="dimmed">{f.note ?? ""}</Text></Table.Td></Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Stack>
  );
}

export function RegressionView({ r }: { r: import("../api/codeguardIntel").CodeGuardRegression }) {
  return (
    <Stack gap="md">
      <Alert color={r.regression.detected ? "red" : "green"} variant="light" title={r.regression.detected ? "Security regression detected" : "No regression at this threshold"} role="status">
        {r.regression.detected
          ? `${r.regression.new_or_reopened_at_or_above_threshold.length} new/reopened finding(s) at or above ${r.regression.threshold}, ${r.regression.control_regressions.length} weakened control(s), ${r.regression.new_unauthenticated_routes.length} new route(s) without authentication.`
          : `No new or reopened finding at or above ${r.regression.threshold} and no weakened control.`}
      </Alert>
      <SimpleGrid cols={{ base: 2, sm: 5 }}>
        <Stat label="New" value={r.summary.new} /><Stat label="Existing" value={r.summary.existing} /><Stat label="Fixed" value={r.summary.fixed} />
        <Stat label="Reopened" value={r.summary.reopened} /><Stat label="Not assessed" value={r.summary.not_assessed} hint="absence is not a fix" />
      </SimpleGrid>
      <Text size="xs" c="dimmed">
        Base {r.base.scan_id} ({r.base.branch}, {r.base.commit ? r.base.commit.slice(0, 10) : "no commit"}) → head {r.head.scan_id} ({r.head.branch}, {r.head.commit ? r.head.commit.slice(0, 10) : "no commit"}). {r.caveats.join(" ")}
      </Text>
      {r.regression.control_regressions.length > 0 && (
        <Stack gap={4}><Text fw={600}>Weakened security controls</Text>
          {r.regression.control_regressions.map((c) => <Text size="sm" key={c.route + c.control}><Code>{c.route}</Code> {c.control}: {c.before || "present"} → <b>{c.after}</b> ({c.file}:{c.line})</Text>)}
        </Stack>
      )}
      {r.regression.new_unauthenticated_routes.length > 0 && (
        <Stack gap={4}><Text fw={600}>New routes without authentication</Text>
          {r.regression.new_unauthenticated_routes.map((c) => <Text size="sm" key={c.route}><Code>{c.route}</Code> {c.detail}</Text>)}
        </Stack>
      )}
      <FindingList title="New findings" items={r.new} color="red" />
      <FindingList title="Reopened findings" items={r.reopened} color="orange" />
      <FindingList title="Fixed findings (kept in the baseline record)" items={r.fixed} color="green" />
      <FindingList title="Not assessed in the head scan" items={r.not_assessed} color="violet" />
    </Stack>
  );
}

export function CodeGuardBaselineTab({ scan }: { scan: ScanJob }) {
  const baseline = useCodeGuardBaseline(scan.project_id, "");
  const [threshold, setThreshold] = useState("high");
  const reg = useCodeGuardRegression(scan.project_id, "", scan.scan_id, threshold);
  const mark = useSetCodeGuardBaseline(scan.project_id);
  const done = ["completed", "completed_with_warnings"].includes(scan.state);
  return (
    <Stack gap="md">
      <QueryState query={baseline} loadingLabel="Loading baseline…">
        {(b) => (
          <Alert color="blue" variant="light" title="Baseline">
            {b.baseline ? `Baseline for ${b.branch}: scan ${b.baseline.scan_id} from ${formatDateTime(b.baseline.finished_at)} with ${b.baseline.findings} findings (${b.baseline_reason}).` : (b.reason ?? "No baseline yet.")}
            {" "}A baseline is never edited; findings fixed later stay listed in it as fixed.
          </Alert>
        )}
      </QueryState>
      <Group>
        <Select label="Regression threshold" data={["critical", "high", "medium", "low"]} value={threshold} onChange={(v) => v && setThreshold(v)} w={200} />
        <Button mt={24} variant="light" disabled={!done || mark.isPending} onClick={() => mark.mutate(scan.scan_id, {
          onSuccess: () => notifications.show({ color: "green", message: "This scan is now the baseline for its branch." }),
          onError: (e) => notifications.show({ color: "red", title: "Could not set baseline", message: e instanceof ApiError ? e.message : "Request failed" }),
        })}>Use this scan as the baseline</Button>
      </Group>
      <QueryState query={reg} loadingLabel="Comparing with the baseline…">
        {(r) => r.base.scan_id === r.head.scan_id
          ? <Text size="sm" c="dimmed">This scan is the baseline for its branch, so there is nothing to compare it with.</Text>
          : <RegressionView r={r} />}
      </QueryState>
      <Anchor component={Link} to={`/codeguard/intelligence/${scan.project_id}`} size="sm">Open the repository security-intelligence dashboard</Anchor>
    </Stack>
  );
}

