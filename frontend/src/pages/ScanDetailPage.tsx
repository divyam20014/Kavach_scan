import { Menu, Alert, Anchor, Badge, Button, Card, Code, Group, Modal, Progress, SimpleGrid, Stack, Table, Tabs, Text, Title } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError } from "../api/client";
import { useCancelScan, useRetryScan, useScanConsole, useScanDetail, useScanEvents } from "../api/hooks";
import type { ScanDetail, ScanJob } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { ErrorAlert, QueryState } from "../components/QueryState";
import { scanLabel } from "../components/RecordLabels";
import { ScanStateLabel } from "../components/StatusLabel";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { RetestResult, WebChangesTab } from "../components/WebScanFollowUp";
import { formatDateTime, humanize } from "../lib/format";
import { ChecklistTab } from "./ChecklistTab";
import { CodeGuardReportTab } from "./CodeGuardReport";
import { CodeGuardAttackPathsTab, CodeGuardBaselineTab, CodeGuardDataFlowTab, CodeGuardGraphTab, CodeGuardReachabilityTab, CodeGuardRuntimeTab } from "./CodeGuardIntel";
import { CodeGuardContainersTab } from "./CodeGuardContainers";
import { CodeGuardContractTab } from "./CodeGuardContract";
import { CodeGuardBusinessLogicTab } from "./CodeGuardBusinessLogic";
import { CodeGuardRemediationTab } from "./CodeGuardRemediation";
import { CodeGuardIacTab } from "./CodeGuardIac";
import { CodeGuardSbomTab } from "./CodeGuardSbom";
import { CodeGuardApiTab, CodeGuardCompareTab, CodeGuardCoverageTab, CodeGuardFindingsTab, CodeGuardSummaryPanel } from "./CodeGuardResult";
import { RepoScanSummaryPanel, WebCoverageTab, WebFindingsTab, WebPagesTab, WebSummaryPanel, WebWarningsPanel } from "./ScanResultTabs";
import { SurfaceChangesTab, SurfaceCoverageTab, SurfaceFindingsTab, SurfaceHostsTab, SurfaceOriginsTab, SurfaceSummaryPanel } from "./SurfaceResultTabs";
import { ApiCoverageTab, ApiFindingsTab, ApiSummaryPanel } from "./ApiResultTabs";

/** Colour tone for the hero's left edge: running = blue, clean finish = green,
 * finished-with-caveats = amber, failed/blocked = red. Purely presentational. */
function tone(state: string, live: boolean): "running" | "ok" | "warn" | "bad" | "idle" {
  if (live) return "running";
  if (state === "completed") return "ok";
  if (state === "completed_with_warnings" || state === "cancelled" || state === "interrupted") return "warn";
  if (state === "failed" || state === "blocked_scope" || state === "expired_authorization") return "bad";
  return "idle";
}

const RETRYABLE = new Set(["failed", "interrupted", "cancelled", "expired_authorization", "blocked_scope"]);
const RERUNNABLE = new Set(["completed", "completed_with_warnings"]);

const CODE_INSIGHT_TABS: [string, string][] = [
  ["paths", "Attack paths"],
  ["dataflow", "Data flow"],
  ["reach", "Reachability"],
  ["api", "API inventory"],
  ["contract", "API contract"],
  ["iac", "Infrastructure"],
  ["containers", "Containers"],
  ["sbom", "SBOM"],
  ["logic", "Business logic"],
  ["graph", "Security graph"],
  ["runtime", "Runtime correlation"],
  ["remediation", "Fixes"],
];

/** A menu that stands in for a run of tabs: it names the open section when one of its own is. */
function TabGroupMenu({ label, items, active, onSelect }: { label: string; items: [string, string][]; active: string; onSelect: (v: string) => void }) {
  const current = items.find(([value]) => value === active)?.[1];
  return (
    <Menu position="bottom-start" withinPortal>
      <Menu.Target>
        <Button size="xs" variant={current ? "light" : "default"}>
          {current ? `${label}: ${current}` : label} <span aria-hidden="true" style={{ marginLeft: 6 }}>▾</span>
        </Button>
      </Menu.Target>
      <Menu.Dropdown>
        {items.map(([value, text]) => (
          <Menu.Item key={value} onClick={() => onSelect(value)} aria-current={value === active || undefined}>
            {text}
          </Menu.Item>
        ))}
      </Menu.Dropdown>
    </Menu>
  );
}

export function ScanDetailPage() {
  const { projectId = "", scanId = "" } = useParams();
  const detail = useScanDetail(projectId, scanId);
  return (
    <QueryState query={detail} loadingLabel="Loading job…">
      {(data) => <ScanDetailView detail={data} />}
    </QueryState>
  );
}

function ScanDetailView({ detail }: { detail: ScanDetail }) {
  const { scan } = detail;
  const live = !detail.terminal;
  const cancel = useCancelScan(scan.project_id, scan.scan_id);
  const retry = useRetryScan(scan.project_id, scan.scan_id);
  const navigate = useNavigate();
  const [confirmCancel, setConfirmCancel] = useState(false);
  const counters = Object.entries(scan.progress.counters);
  const [tab, setTab] = useState("summary");
  const [confirmRerun, setConfirmRerun] = useState(false);
  const isWeb = scan.module === "web_app";
  const isSurface = scan.module === "attack_surface";
  const isApi = scan.module === "api_security";
  const isRepoScan = scan.module === "repo_scan";
  const isCodeGuard = scan.module === "codeguard";
  const hasChecklist = isWeb && detail.terminal && scan.output_refs.includes("work/checklist.json");
  const hasResults = isWeb || isSurface || isApi || isRepoScan || isCodeGuard;
  // Outputs are written at the end of the run (also on cancellation/limits). A repo_scan
  // writes its own `repo_scan_summary.json` instead of the native engine's `summary.json`.
  const resultsReady =
    detail.terminal &&
    scan.output_refs.includes(isCodeGuard ? "work/codeguard_summary.json" : isRepoScan ? "work/repo_scan_summary.json" : "work/summary.json");

  const doRetry = () =>
    retry.mutate(undefined, {
      onSettled: () => setConfirmRerun(false),
      onSuccess: (s) => {
        notifications.show({ color: "green", message: "New job queued" });
        navigate(`/projects/${s.project_id}/scans/${s.scan_id}`);
      },
      onError: (e) => notifications.show({ color: "red", title: "The scan was not started", message: e instanceof ApiError ? e.describe() : "Unexpected error" }),
    });

  return (
    <>
      <PageHeader
        title={scanLabel(scan)}
        description={`Queued ${formatDateTime(scan.queued_at)}`}
        crumbs={[
          { label: "Dashboard", to: "/" },
          { label: "Scans", to: "/scans" },
          { label: scanLabel(scan) },
        ]}
        actions={
          <>
            <Button component={Link} to={`/projects/${scan.project_id}`} variant="default">
              Project
            </Button>
            {live && (
              <Button color="red" onClick={() => setConfirmCancel(true)} disabled={scan.cancel_requested}>
                {scan.cancel_requested ? "Cancelling…" : "Cancel job"}
              </Button>
            )}
            {!live && RERUNNABLE.has(scan.state) && (
              <Button variant="light" onClick={() => setConfirmRerun(true)} disabled={retry.isPending} loading={retry.isPending}>
                Re-run with same settings
              </Button>
            )}
            {!live && RETRYABLE.has(scan.state) && (
              <Button variant="light" onClick={doRetry} loading={retry.isPending}>
                Retry as new job
              </Button>
            )}
          </>
        }
      />
      <Modal opened={confirmRerun} onClose={() => { if (!retry.isPending) setConfirmRerun(false); }} title="Run this scan again?" centered closeOnEscape={!retry.isPending} closeOnClickOutside={!retry.isPending}>
        <Stack gap="sm">
          <Text size="sm">
            A new scan is started with the same type, targets and options. Scope and authorization are checked again first, and this scan's results are kept.
          </Text>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setConfirmRerun(false)} disabled={retry.isPending}>Cancel</Button>
            <Button loading={retry.isPending} onClick={doRetry}>Start scan</Button>
          </Group>
        </Stack>
      </Modal>
      <Stack gap="md">
        {isWeb && resultsReady && Boolean(scan.parameters.only_rule) && <RetestResult scan={scan} />}
        <Card withBorder className="kv-scan-hero" data-tone={tone(scan.state, live)}>
          <Group justify="space-between" align="flex-start" wrap="wrap" gap="md">
            <Group gap="md" wrap="wrap">
              <ScanStateLabel state={scan.state} />
              {live && <Badge variant="dot" color="blue">Live: refreshing every 1.5 s</Badge>}
              <Text size="sm">Stage: <strong>{scan.progress.stage || "—"}</strong></Text>
              <Text size="sm">Elapsed: {detail.elapsed_seconds === null ? "—" : `${detail.elapsed_seconds}s`}</Text>
              {scan.retry_of && (
                <Text size="sm">
                  Retry of{" "}
                  <Anchor component={Link} to={`/projects/${scan.project_id}/scans/${scan.retry_of}`}>
                    {scan.retry_of.slice(0, 12)}…
                  </Anchor>
                </Text>
              )}
            </Group>
            <Group gap="sm" wrap="wrap" aria-label="Job statistics">
              <div className="kv-stat"><b>{scan.authorized_targets.length}</b><span>Targets</span></div>
              <div className="kv-stat"><b>{scan.warnings.length}</b><span>Warnings</span></div>
              <div className="kv-stat"><b>{scan.errors.length}</b><span>Errors</span></div>
              <div className="kv-stat"><b>{scan.progress.percent === null ? "—" : `${scan.progress.percent}%`}</b><span>Progress</span></div>
            </Group>
          </Group>
          {scan.progress.percent !== null ? (
            <Progress value={scan.progress.percent} mt="sm" aria-label={`Progress ${scan.progress.percent}%`} />
          ) : (
            live && (
              // No measurable percentage for this module/stage -- a moving stripe signals
              // "still working", never a specific (and therefore fabricated) completion amount.
              <Progress value={100} striped animated mt="sm" aria-label="In progress (percentage not measurable for this stage)" />
            )
          )}
          {scan.final_reason && (
            <Text size="sm" mt="sm">
              Result: {scan.final_reason}
            </Text>
          )}
          {resultsReady && hasResults && (
            <Text size="xs" c="dimmed" mt="xs">
              Results are ready — open the Findings tab{isCodeGuard ? ", or Report to export" : ""}.
            </Text>
          )}
        </Card>

        {scan.errors.length > 0 && (
          <Alert color="red" title={`${scan.errors.length} error(s)`} role="alert">
            {scan.errors.slice(-5).map((e, i) => <Text size="sm" key={i}>✕ {e}</Text>)}
            {scan.errors.length > 5 && <Text size="xs" mt={4}>Showing the latest 5. All {scan.errors.length} are in the Warnings tab.</Text>}
          </Alert>
        )}
        {scan.warnings.length > 0 && (
          <Alert color="yellow" title={`${scan.warnings.length} warning(s)`} role="status">
            {scan.warnings.slice(-5).map((w, i) => <Text size="sm" key={i}>! {w}</Text>)}
            {scan.warnings.length > 5 && <Text size="xs" mt={4}>Showing the latest 5. All {scan.warnings.length} are in the Warnings tab.</Text>}
          </Alert>
        )}
        <Tabs value={tab} onChange={(v) => setTab(v ?? "summary")} keepMounted={false} className="kv-tabs-scroll">
          {isCodeGuard ? (
            <Group gap="xs" align="center" wrap="wrap">
              <Tabs.List aria-label="Job detail sections">
                <Tabs.Tab value="summary">Summary</Tabs.Tab>
                <Tabs.Tab value="findings">Findings</Tabs.Tab>
                <Tabs.Tab value="report">Report</Tabs.Tab>
              </Tabs.List>
              <TabGroupMenu label="Code insights" active={tab} onSelect={setTab} items={CODE_INSIGHT_TABS} />
              <TabGroupMenu label="Diagnostics" active={tab} onSelect={setTab} items={[
                ["logs", "Logs"],
                ["warnings", `Warnings (${scan.warnings.length + scan.errors.length})`],
                ["coverage", "Coverage"],
                ["baseline", "Baseline"],
                ["compare", "Compare"],
              ]} />
            </Group>
          ) : (
            <Tabs.List aria-label="Job detail sections">
              <Tabs.Tab value="summary">Summary</Tabs.Tab>
              {hasChecklist && <Tabs.Tab value="checklist">Checklist</Tabs.Tab>}
              {isWeb && <Tabs.Tab value="pages">Pages / endpoints</Tabs.Tab>}
              {isSurface && <Tabs.Tab value="hosts">Hosts / ports</Tabs.Tab>}
              {isSurface && <Tabs.Tab value="origins">Web origins</Tabs.Tab>}
              {hasResults && <Tabs.Tab value="findings">Findings</Tabs.Tab>}
              {isSurface && <Tabs.Tab value="changes">Changes</Tabs.Tab>}
              {isWeb && resultsReady && !scan.parameters.only_rule && <Tabs.Tab value="web-changes">What changed</Tabs.Tab>}
              <Tabs.Tab value="logs">Logs</Tabs.Tab>
              <Tabs.Tab value="warnings">Warnings ({scan.warnings.length + scan.errors.length})</Tabs.Tab>
              {hasResults && !isRepoScan && <Tabs.Tab value="coverage">Coverage</Tabs.Tab>}
            </Tabs.List>
          )}
          <Tabs.Panel value="summary" pt="md">
            <Stack gap="md">
              {isWeb && <WebSummaryPanel scan={scan} ready={resultsReady} />}
              {isSurface && <SurfaceSummaryPanel scan={scan} ready={resultsReady} />}
              {isApi && <ApiSummaryPanel scan={scan} ready={resultsReady} />}
              {isRepoScan && <RepoScanSummaryPanel scan={scan} ready={resultsReady} />}
              {isCodeGuard && <CodeGuardSummaryPanel scan={scan} ready={resultsReady} />}
        <SimpleGrid cols={{ base: 1, md: 2 }}>
          <Card withBorder component="section" aria-labelledby="targets-h">
            <Title order={2} size="h4" id="targets-h" mb="sm">Targets (scope-checked)</Title>
            <Stack gap={4}>
              {scan.authorized_targets.map((t) => <Code key={t}>{t}</Code>)}
            </Stack>
            <div style={{ marginTop: 12 }}>
              <TechnicalDetails>
                <Stack gap={4}>
                  <Text size="xs">Scan id <Code>{scan.scan_id}</Code></Text>
                  {scan.scope_hash && <Text size="xs">Scope hash <Code>{scan.scope_hash.slice(0, 16)}…</Code></Text>}
                  {scan.correlation_id && <Text size="xs">Correlation id <Code>{scan.correlation_id}</Code></Text>}
                  {scan.output_refs.length > 0 && (
                    <Text size="xs">Output files {scan.output_refs.map((o) => <Code key={o} mr={4}>{o}</Code>)}</Text>
                  )}
                </Stack>
              </TechnicalDetails>
            </div>
          </Card>
          <Card withBorder component="section" aria-labelledby="counters-h">
            <Title order={2} size="h4" id="counters-h" mb="sm">Counters</Title>
            {counters.length === 0 ? (
              <Text size="sm" c="dimmed">No counters yet.</Text>
            ) : (
              <Table>
                <Table.Tbody>
                  {counters.map(([k, v]) => (
                    <Table.Tr key={k}>
                      <Table.Th scope="row">{humanize(k)}</Table.Th>
                      <Table.Td ta="right">{v}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
          </Card>
        </SimpleGrid>

            </Stack>
          </Tabs.Panel>
          {hasChecklist && (
            <Tabs.Panel value="checklist" pt="md">
              <ChecklistTab scan={scan} />
            </Tabs.Panel>
          )}
          {isWeb && (
            <Tabs.Panel value="pages" pt="md">
              <WebPagesTab scan={scan} ready={resultsReady} />
            </Tabs.Panel>
          )}
          {isSurface && (
            <Tabs.Panel value="hosts" pt="md">
              <SurfaceHostsTab scan={scan} ready={resultsReady} />
            </Tabs.Panel>
          )}
          {isSurface && (
            <Tabs.Panel value="origins" pt="md">
              <SurfaceOriginsTab scan={scan} ready={resultsReady} />
            </Tabs.Panel>
          )}
          {hasResults && (
            <Tabs.Panel value="findings" pt="md">
              {isCodeGuard ? <CodeGuardFindingsTab scan={scan} ready={resultsReady} /> : isWeb ? <WebFindingsTab scan={scan} /> : isSurface ? <SurfaceFindingsTab scan={scan} /> : <ApiFindingsTab scan={scan} />}
            </Tabs.Panel>
          )}
          {isSurface && (
            <Tabs.Panel value="changes" pt="md">
              <SurfaceChangesTab scan={scan} ready={resultsReady} />
            </Tabs.Panel>
          )}
          {isWeb && (
            <Tabs.Panel value="web-changes" pt="md">
              <WebChangesTab scan={scan} />
            </Tabs.Panel>
          )}
          <Tabs.Panel value="logs" pt="md">
            <Stack gap="md">
              <JobLogs scan={scan} live={live} terminal={detail.terminal} />
            </Stack>
          </Tabs.Panel>
          <Tabs.Panel value="warnings" pt="md">
            <Stack gap="md">
              {scan.warnings.length + scan.errors.length === 0 && (
                <Text size="sm" c="dimmed">No warnings or errors recorded for this job.</Text>
              )}
              <MessageList title="Errors" symbol="✕" items={scan.errors} />
              <MessageList title="Warnings" symbol="!" items={scan.warnings} />
              {isWeb && <WebWarningsPanel scan={scan} ready={resultsReady} />}
            </Stack>
          </Tabs.Panel>
          {hasResults && !isRepoScan && (
            <Tabs.Panel value="coverage" pt="md">
              {isCodeGuard ? <CodeGuardCoverageTab scan={scan} ready={resultsReady} /> : isWeb ? <WebCoverageTab scan={scan} ready={resultsReady} /> : isSurface ? <SurfaceCoverageTab scan={scan} ready={resultsReady} /> : <ApiCoverageTab scan={scan} ready={resultsReady} />}
            </Tabs.Panel>
          )}
          {isCodeGuard && (<Tabs.Panel value="api" pt="md"><CodeGuardApiTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="paths" pt="md"><CodeGuardAttackPathsTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="reach" pt="md"><CodeGuardReachabilityTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="graph" pt="md"><CodeGuardGraphTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="dataflow" pt="md"><CodeGuardDataFlowTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="containers" pt="md"><CodeGuardContainersTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="contract" pt="md"><CodeGuardContractTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="logic" pt="md"><CodeGuardBusinessLogicTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="remediation" pt="md"><CodeGuardRemediationTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="iac" pt="md"><CodeGuardIacTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="sbom" pt="md"><CodeGuardSbomTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="runtime" pt="md"><CodeGuardRuntimeTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="baseline" pt="md"><CodeGuardBaselineTab scan={scan} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="compare" pt="md"><CodeGuardCompareTab scan={scan} /></Tabs.Panel>)}
          {isCodeGuard && (<Tabs.Panel value="report" pt="md"><CodeGuardReportTab scan={scan} ready={resultsReady} /></Tabs.Panel>)}
        </Tabs>
      </Stack>

      <Modal opened={confirmCancel} onClose={() => setConfirmCancel(false)} title="Cancel this job?" centered>
        <Stack>
          <Text size="sm">The job stops scheduling new work, child processes are terminated and partial results are kept.</Text>
          {cancel.isError && <ErrorAlert error={cancel.error} title="Cancel failed" />}
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setConfirmCancel(false)}>Keep running</Button>
            <Button color="red" loading={cancel.isPending}
              onClick={() => cancel.mutate(undefined, { onSuccess: () => { setConfirmCancel(false); notifications.show({ color: "orange", message: "Cancellation requested" }); } })}>
              Cancel job
            </Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}


function MessageList({ title, symbol, items }: { title: string; symbol: string; items: string[] }) {
  if (items.length === 0) return null;
  return (
    <Card withBorder component="section" aria-label={`All ${title.toLowerCase()}`}>
      <Title order={2} size="h4" mb="sm">{title} ({items.length})</Title>
      <Stack gap={4}>
        {items.map((m, i) => <Text size="sm" key={i} style={{ wordBreak: "break-word" }}>{symbol} {m}</Text>)}
      </Stack>
    </Card>
  );
}

/** Events + console. Queries live here so they re-render when this tab is shown. */
function JobLogs({ scan, live, terminal }: { scan: ScanJob; live: boolean; terminal: boolean }) {
  const events = useScanEvents(scan.project_id, scan.scan_id, live);
  const consoleLog = useScanConsole(scan.project_id, scan.scan_id, live);
  const { refetch: refetchEvents } = events;
  const { refetch: refetchConsole } = consoleLog;
  // Polling stops once the job is terminal; fetch once more so the final events/log lines
  // written at completion are shown (they land after the last live poll).
  useEffect(() => {
    if (terminal) {
      void refetchEvents();
      void refetchConsole();
    }
  }, [terminal, refetchEvents, refetchConsole]);
  return (
    <>
        <Card withBorder component="section" aria-labelledby="events-h">
          <Title order={2} size="h4" id="events-h" mb="sm">Events (newest first)</Title>
          <QueryState query={events}>
            {(page) =>
              page.items.length === 0 ? (
                <Text size="sm" c="dimmed">No events yet.</Text>
              ) : (
                <Table.ScrollContainer minWidth={640}>
                  <Table striped aria-label="Job events">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th scope="col">Time</Table.Th>
                        <Table.Th scope="col">Level</Table.Th>
                        <Table.Th scope="col">Type</Table.Th>
                        <Table.Th scope="col">Message</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {page.items.map((e) => (
                        <Table.Tr key={e.event_id}>
                          <Table.Td>{formatDateTime(e.ts)}</Table.Td>
                          <Table.Td>{e.level === "error" ? "✕ error" : e.level === "warning" ? "! warning" : e.level}</Table.Td>
                          <Table.Td>{humanize(e.type)}</Table.Td>
                          <Table.Td style={{ wordBreak: "break-word" }}>{e.message}</Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              )
            }
          </QueryState>
        </Card>

        <Card withBorder component="section" aria-labelledby="console-h">
          <Title order={2} size="h4" id="console-h" mb="sm">Console log</Title>
          <QueryState query={consoleLog}>
            {(c) => (
              <Code block style={{ maxHeight: 320, overflow: "auto", whiteSpace: "pre-wrap" }} aria-label="Console log output">
                {c.lines.length ? c.lines.join("\n") : "(empty)"}
              </Code>
            )}
          </QueryState>
        </Card>
    </>
  );
}
