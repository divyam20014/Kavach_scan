import { Anchor, Badge, Button, Card, Checkbox, CloseButton, Collapse, Group, MultiSelect, Pagination, Select, Stack, Table, Text, TextInput, UnstyledButton } from "@mantine/core";
import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useDashboard, useFindings } from "../api/hooks";
import type { AnalystStatus, Confidence, FindingListItem, Page, Severity } from "../api/types";
import { BulkStatusBar, FindingPreview } from "../components/FindingTriage";
import { PageHeader } from "../components/PageHeader";
import { EmptyState, QueryState } from "../components/QueryState";
import { SeverityTiles } from "../components/SeverityChart";
import { ProjectLink } from "../components/RecordLabels";
import { SeverityLabel } from "../components/StatusLabel";
import { severityToken } from "../theme/tokens";
import { formatDateTime, humanize } from "../lib/format";

const PAGE_SIZE = 25;
const DEFAULT_SORT = "risk_score";
const SEARCH_DEBOUNCE_MS = 300;
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "informational"];
const CONFIDENCES: Confidence[] = ["confirmed", "probable", "potential", "needs_review"];
const STATUSES: AnalystStatus[] = ["new", "confirmed", "false_positive", "accepted_risk", "fixed", "retest_needed", "needs_review"];
const MODULES = ["web_app", "attack_surface", "api_security", "codeguard", "repo_scan", "import", "unknown"];

function useWorkbenchFilters() {
  const [params, setParams] = useSearchParams();
  const page = Math.max(1, Number(params.get("page") ?? "1"));
  const get = (k: string) => params.get(k) ?? "";
  const getAll = (k: string) => params.getAll(k);
  const set = (k: string, v: string | string[] | null, options?: { replace?: boolean }) => {
    const next = new URLSearchParams(params);
    next.delete(k);
    next.delete("page");
    if (Array.isArray(v)) v.forEach((x) => next.append(k, x));
    else if (v) next.set(k, v);
    setParams(next, options);
  };
  const setPage = (p: number) => {
    const next = new URLSearchParams(params);
    next.set("page", String(p));
    setParams(next);
  };
  const query: Record<string, string | string[] | number | boolean | undefined> = {
    offset: (page - 1) * PAGE_SIZE,
    limit: PAGE_SIZE,
    sort: get("sort") || DEFAULT_SORT,
    order: get("order") || "desc",
  };
  const project_id = get("project_id");
  const scan_id = get("scan_id");
  const q = get("q");
  const severity = getAll("severity");
  const confidence = getAll("confidence");
  const analyst_status = getAll("analyst_status");
  const module = getAll("module");
  const reviewed = get("reviewed");
  if (project_id) query.project_id = project_id;
  if (scan_id) query.scan_id = scan_id;
  if (q) query.q = q;
  if (severity.length) query.severity = severity;
  if (confidence.length) query.confidence = confidence;
  if (analyst_status.length) query.analyst_status = analyst_status;
  if (module.length) query.module = module;
  if (reviewed) query.reviewed = reviewed === "true";
  const hasFilters = Boolean(
    project_id || scan_id || q || severity.length || confidence.length || analyst_status.length ||
    module.length || reviewed,
  );
  return {
    params, setParams, query, page, setPage, get, set, project_id, scan_id, severity, confidence, analyst_status,
    module, q, reviewed, hasFilters,
  };
}

const STATUS_COLOR: Record<string, string> = {
  new: "gray", confirmed: "orange", needs_review: "violet", retest_needed: "blue",
  fixed: "green", accepted_risk: "yellow", false_positive: "gray",
};

/** Risk as a small meter + number: the bar length is the internal 0-100 score, the colour is
 * the tier's severity colour. The number stays as text so it never depends on colour alone. */
function RiskMeter({ score, tier }: { score: number; tier: string }) {
  return (
    <Group gap={8} wrap="nowrap" title={`Internal risk score: ${score}/100 (not CVSS)`}>
      <div className="kv-meter" aria-hidden="true">
        <span style={{ width: `${Math.max(4, Math.min(100, score))}%`, background: severityToken(tier).hex }} />
      </div>
      <Text size="xs" fw={600}>{humanize(tier)} ({score})</Text>
    </Group>
  );
}

function SortHeader({ label, field, f }: { label: string; field: string; f: ReturnType<typeof useWorkbenchFilters> }) {
  const current = f.get("sort") || DEFAULT_SORT;
  const order = f.get("order") || "desc";
  const active = current === field;
  return (
    <Table.Th scope="col" aria-sort={active ? (order === "asc" ? "ascending" : "descending") : "none"}>
      <UnstyledButton
        className="kv-sort"
        onClick={() => {
          const next = new URLSearchParams(f.params);
          next.set("sort", field);
          next.set("order", active && order === "desc" ? "asc" : "desc");
          next.delete("page");
          f.setParams(next);
        }}
      >
        {label}
        <span aria-hidden="true">{active ? (order === "asc" ? " ↑" : " ↓") : ""}</span>
      </UnstyledButton>
    </Table.Th>
  );
}

/** Search box that writes `q` to the URL once typing pauses, replacing the current history
 * entry, so Back leaves the page instead of replaying the query one letter at a time. */
function SearchInput({ f }: { f: ReturnType<typeof useWorkbenchFilters> }) {
  const [text, setText] = useState(f.q);
  const written = useRef(f.q);
  useEffect(() => {
    // The URL changed from outside this box (Back, "Clear filters"): show its value.
    if (f.q !== written.current) {
      written.current = f.q;
      setText(f.q);
    }
  }, [f.q]);
  const { set } = f;
  useEffect(() => {
    if (text === written.current) return;
    const timer = setTimeout(() => {
      written.current = text;
      set("q", text || null, { replace: true });
    }, SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [text, set]);
  return (
    <TextInput
      label="Search" placeholder="Title, summary, URL…" value={text}
      onChange={(e) => setText(e.currentTarget.value)}
      style={{ flex: "1 1 240px", minWidth: 200 }}
    />
  );
}

/** True while the key press belongs to a form control or an open dialog, not to the list. */
function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return Boolean(target.closest('input:not([type="checkbox"]), textarea, select, [contenteditable="true"], [role="dialog"], [role="listbox"], [role="menu"]'));
}

function FindingsList({ page, f }: { page: Page<FindingListItem>; f: ReturnType<typeof useWorkbenchFilters> }) {
  const items = page.items;
  const [openId, setOpenId] = useState<string | null>(null);
  const [ticked, setTicked] = useState<Set<string>>(new Set());
  const open = items.find((i) => i.finding.finding_id === openId) ?? null;
  const chosen = items.filter((i) => ticked.has(i.finding.finding_id));

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey || isTypingTarget(e.target)) return;
      if (e.key === "Escape") return setOpenId(null);
      if (e.key !== "j" && e.key !== "k") return;
      const at = items.findIndex((i) => i.finding.finding_id === openId);
      const next = at < 0 ? 0 : Math.min(items.length - 1, Math.max(0, at + (e.key === "j" ? 1 : -1)));
      setOpenId(items[next]?.finding.finding_id ?? null);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [items, openId]);

  useEffect(() => {
    if (openId) document.querySelector(".kv-row-open")?.scrollIntoView?.({ block: "nearest" });
  }, [openId]);

  const toggle = (id: string, on: boolean) =>
    setTicked((old) => {
      const next = new Set(old);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });

  return (
    <Stack>
      {chosen.length > 0 && <BulkStatusBar items={chosen} onDone={() => setTicked(new Set())} />}
      <div className={open ? "kv-split" : undefined}>
        <Stack style={{ minWidth: 0 }}>
          <Card withBorder p={0}>
            <Table.ScrollContainer minWidth={open ? 420 : 960}>
              <Table aria-label="Findings">
                <Table.Caption>
                  {page.total} finding(s) · showing {page.offset + 1}–{Math.min(page.offset + items.length, page.total)}
                  {" · "}click a row to preview it, or use j and k to move
                </Table.Caption>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th scope="col" w={36}>
                      <Checkbox aria-label="Select all findings on this page" checked={chosen.length === items.length}
                        indeterminate={chosen.length > 0 && chosen.length < items.length}
                        onChange={(e) => setTicked(e.currentTarget.checked ? new Set(items.map((i) => i.finding.finding_id)) : new Set())} />
                    </Table.Th>
                    <SortHeader label="Severity" field="severity" f={f} />
                    <SortHeader label="Title" field="title" f={f} />
                    {!open && <SortHeader label="Risk" field="risk_score" f={f} />}
                    <SortHeader label="Status" field="analyst_status" f={f} />
                    {!open && <Table.Th scope="col">Confidence</Table.Th>}
                    {!open && <Table.Th scope="col">Module</Table.Th>}
                    {!open && <SortHeader label="Last seen" field="updated_at" f={f} />}
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {items.map((item) => (
                    <Table.Tr key={item.finding.finding_id}
                      className={item.finding.finding_id === openId ? "kv-row kv-row-open" : "kv-row"}
                      aria-selected={item.finding.finding_id === openId}
                      onClick={(e) => {
                        if ((e.target as Element).closest("a, input, label, button")) return;
                        setOpenId(item.finding.finding_id);
                      }}>
                      <Table.Td style={{ boxShadow: `inset 4px 0 0 ${severityToken(item.finding.severity).hex}` }}>
                        <Checkbox aria-label={`Select ${item.finding.title}`} checked={ticked.has(item.finding.finding_id)}
                          onChange={(e) => toggle(item.finding.finding_id, e.currentTarget.checked)} />
                      </Table.Td>
                      <Table.Td><SeverityLabel severity={item.finding.severity} /></Table.Td>
                      <Table.Td style={{ maxWidth: 420 }}>
                        <Anchor component={Link} to={`/projects/${item.finding.project_id}/findings/${item.finding.finding_id}`} size="sm" fw={600}>
                          {item.finding.title}
                        </Anchor>
                        {item.finding.merged_into && (
                          <Text size="xs" c="dimmed">Merged into another finding</Text>
                        )}
                        {item.finding.url && (
                          <Text size="xs" c="dimmed" style={{ wordBreak: "break-all" }}>{item.finding.url}</Text>
                        )}
                      </Table.Td>
                      {!open && <Table.Td><RiskMeter score={item.risk_score} tier={item.risk_tier} /></Table.Td>}
                      <Table.Td>
                        <Badge color={STATUS_COLOR[item.finding.analyst_status] ?? "gray"}>{humanize(item.finding.analyst_status)}</Badge>
                      </Table.Td>
                      {!open && <Table.Td>{humanize(item.finding.confidence)}</Table.Td>}
                      {!open && <Table.Td>{humanize(item.module)}</Table.Td>}
                      {!open && <Table.Td>{formatDateTime(item.finding.updated_at)}</Table.Td>}
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          </Card>
          {page.total > PAGE_SIZE && (
            <Pagination total={Math.ceil(page.total / PAGE_SIZE)} value={f.page} onChange={f.setPage} aria-label="Findings pages" />
          )}
        </Stack>
        {open && <FindingPreview projectId={open.finding.project_id} findingId={open.finding.finding_id} onClose={() => setOpenId(null)} />}
      </div>
    </Stack>
  );
}

export function FindingsWorkbenchPage() {
  const f = useWorkbenchFilters();
  const result = useFindings(f.query);
  const dash = useDashboard(f.project_id || undefined);
  const [moreOpen, setMoreOpen] = useState(
    f.confidence.length > 0 || f.module.length > 0 || Boolean(f.reviewed),
  );
  const chips: { key: string; label: string; clear: () => void }[] = [
    ...f.severity.map((v) => ({ key: `s-${v}`, label: `Severity: ${humanize(v)}`, clear: () => f.set("severity", f.severity.filter((x) => x !== v)) })),
    ...f.analyst_status.map((v) => ({ key: `a-${v}`, label: `Status: ${humanize(v)}`, clear: () => f.set("analyst_status", f.analyst_status.filter((x) => x !== v)) })),
    ...f.confidence.map((v) => ({ key: `c-${v}`, label: `Confidence: ${humanize(v)}`, clear: () => f.set("confidence", f.confidence.filter((x) => x !== v)) })),
    ...f.module.map((v) => ({ key: `m-${v}`, label: `Module: ${humanize(v)}`, clear: () => f.set("module", f.module.filter((x) => x !== v)) })),
    ...(f.reviewed ? [{ key: "r", label: f.reviewed === "true" ? "Reviewed" : "Not reviewed", clear: () => f.set("reviewed", null) }] : []),
  ];

  return (
    <>
      <PageHeader
        title="Findings"
        description="Every canonical finding from live scans and imports — deduplicated, with an internal risk score (not CVSS) for triage."
        crumbs={[{ label: "Dashboard", to: "/" }, { label: "Findings" }]}
        actions={f.hasFilters && (
          <Anchor component={Link} to="/findings" size="sm">
            Clear filters
          </Anchor>
        )}
      />
      <Stack gap="md">
        {(f.project_id || f.scan_id) && (
          <Group gap="xs" aria-label="Active filters">
            {f.project_id && <Text size="sm">Project: <ProjectLink id={f.project_id} /></Text>}
            {f.scan_id && <Badge variant="outline">From one scan</Badge>}
          </Group>
        )}

        {dash.data && dash.data.findings.total > 0 && (
          <section aria-label="Filter by severity">
            <SeverityTiles
              counts={dash.data.findings.by_severity}
              onSelect={(sev) => f.set("severity", f.severity.includes(sev) ? f.severity.filter((x) => x !== sev) : [...f.severity, sev])}
            />
          </section>
        )}

        <Card component="section" aria-label="Filters">
          <Group gap="sm" wrap="wrap" align="flex-end">
            <SearchInput f={f} />
            <MultiSelect
              label="Severity" data={SEVERITIES.map((s) => ({ value: s, label: humanize(s) }))}
              value={f.severity} onChange={(v) => f.set("severity", v)} clearable style={{ minWidth: 180 }}
            />
            <MultiSelect
              label="Analyst status" data={STATUSES.map((s) => ({ value: s, label: humanize(s) }))}
              value={f.analyst_status} onChange={(v) => f.set("analyst_status", v)} clearable style={{ minWidth: 200 }}
            />
            <Button variant="subtle" onClick={() => setMoreOpen((o) => !o)} aria-expanded={moreOpen} aria-controls="more-filters">
              {moreOpen ? "Fewer filters" : "More filters"}
            </Button>
          </Group>
          <Collapse in={moreOpen} id="more-filters">
            <Group gap="sm" wrap="wrap" align="flex-end" mt="sm">
              <MultiSelect
                label="Confidence" data={CONFIDENCES.map((c) => ({ value: c, label: humanize(c) }))}
                value={f.confidence} onChange={(v) => f.set("confidence", v)} clearable style={{ minWidth: 180 }}
              />
              <MultiSelect
                label="Module" data={MODULES.map((m) => ({ value: m, label: humanize(m) }))}
                value={f.module} onChange={(v) => f.set("module", v)} clearable style={{ minWidth: 180 }}
              />
              <Select
                label="Reviewed" data={[{ value: "true", label: "Reviewed" }, { value: "false", label: "Not reviewed" }]}
                value={f.reviewed || null} onChange={(v) => f.set("reviewed", v)} clearable style={{ minWidth: 150 }}
              />
              <Select
                label="Sort by"
                data={[
                  { value: "updated_at", label: "Last seen" }, { value: "created_at", label: "First seen" },
                  { value: "severity", label: "Severity" }, { value: "risk_score", label: "Risk score" },
                  { value: "title", label: "Title" }, { value: "analyst_status", label: "Analyst status" },
                ]}
                value={f.get("sort") || DEFAULT_SORT} onChange={(v) => f.set("sort", v)} style={{ minWidth: 160 }}
              />
            </Group>
          </Collapse>
          {chips.length > 0 && (
            <Group gap={6} mt="sm" aria-label="Applied filters">
              {chips.map((c) => (
                <Badge key={c.key} variant="light" size="lg" rightSection={<CloseButton size="xs" aria-label={`Remove ${c.label}`} onClick={c.clear} />}>
                  {c.label}
                </Badge>
              ))}
            </Group>
          )}
        </Card>

        <QueryState query={result} loadingLabel="Loading findings…">
          {(page) =>
            page.total === 0 ? (
              <Card withBorder>
                <EmptyState
                  title="No findings match these filters"
                  action={f.hasFilters ? <Button component={Link} to="/findings" variant="light">Reset filters</Button> : undefined}
                >
                  Findings come from live scans (web/attack-surface/API) and imports.
                </EmptyState>
              </Card>
            ) : (
              <FindingsList page={page} f={f} />
            )
          }
        </QueryState>
      </Stack>
    </>
  );
}
