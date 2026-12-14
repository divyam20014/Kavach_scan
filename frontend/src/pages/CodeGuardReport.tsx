import { Alert, Anchor, Button, Card, Checkbox, Group, List, SimpleGrid, Title, MultiSelect, Select, Stack, Table, Text, TextInput } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useState } from "react";
import { ApiError } from "../api/client";
import {
  reportDownloadUrl,
  useCodeGuardReportPreview,
  useCodeGuardReports,
  useGenerateCodeGuardReport,
} from "../api/hooks";
import type { AnalystStatus, CodeGuardReportRequest, ReportFormat, ScanJob, Severity } from "../api/types";
import { ANALYST_STATUSES, SEVERITIES } from "../api/types";
import { EmptyState, QueryState } from "../components/QueryState";
import { formatDateTime, humanize } from "../lib/format";

const FORMATS: ReportFormat[] = ["html", "pdf", "json", "csv"];

/** Dedicated CodeGuard report: preview what a report would contain, generate it, download earlier ones. */
export function CodeGuardReportTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const pid = scan.project_id;
  const reports = useCodeGuardReports(pid, scan.scan_id);
  const previewMutation = useCodeGuardReportPreview(pid, scan.scan_id);
  const generateMutation = useGenerateCodeGuardReport(pid, scan.scan_id);

  const [title, setTitle] = useState("CodeGuard Source Code Security Report");
  const [classification, setClassification] = useState("CONFIDENTIAL");
  const [minSeverity, setMinSeverity] = useState<Severity>("informational");
  // Empty selection means "everything except false positives" (the server default).
  const [statuses, setStatuses] = useState<string[]>([]);
  const [includeCode, setIncludeCode] = useState(true);
  const [formats, setFormats] = useState<string[]>(["html", "pdf", "json", "csv"]);

  if (!ready) {
    return <Text size="sm" c="dimmed">A report can be generated once the scan has produced results.</Text>;
  }

  const body = (): CodeGuardReportRequest => ({
    title: title.trim(),
    classification_label: classification.trim(),
    min_severity: minSeverity,
    statuses: statuses.length ? (statuses as AnalystStatus[]) : null,
    include_code: includeCode,
    formats: formats as ReportFormat[],
  });
  const invalid = !title.trim() || !classification.trim() || formats.length === 0;
  const fail = (heading: string) => (e: unknown) =>
    notifications.show({ color: "red", title: heading, message: e instanceof ApiError ? e.message : "Request failed" });

  const preview = previewMutation.data;
  const excluded = preview ? Object.entries(preview.excluded).filter(([, n]) => n > 0) : [];
  return (
    <Stack gap="md">
      <Card bg="var(--mantine-color-blue-0)" component="section" aria-label="Report structure">
        <Text size="sm" fw={600}>Each finding is reported as Issue → Evidence → Solution</Text>
        <Text size="xs" c="dimmed">What is wrong and its impact, the flagged code and data-flow trace, then the fix with a secure example. Turn off code snippets to share a report without source.</Text>
      </Card>
      <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md" style={{ alignItems: "start" }}>
      <Card component="section" aria-labelledby="cg-rep-opts"><Title order={3} size="h5" id="cg-rep-opts" mb="sm">Report options</Title>
      <Stack gap="sm">
        <TextInput label="Title" value={title} onChange={(e) => setTitle(e.currentTarget.value)} error={!title.trim() ? "Title is required" : undefined} />
        <TextInput label="Classification label" value={classification} onChange={(e) => setClassification(e.currentTarget.value)} />
        <Select
          label="Minimum severity"
          data={SEVERITIES.map((s) => ({ value: s, label: humanize(s) }))}
          value={minSeverity}
          onChange={(v) => v && setMinSeverity(v as Severity)}
          allowDeselect={false}
        />
        <MultiSelect
          label="Statuses to include"
          description="Leave empty to include everything except false positives."
          data={ANALYST_STATUSES.map((s) => ({ value: s, label: humanize(s) }))}
          value={statuses}
          onChange={setStatuses}
        />
        <MultiSelect label="Formats" data={FORMATS.map((f) => ({ value: f, label: f.toUpperCase() }))} value={formats} onChange={setFormats} />
        <Checkbox label="Include code snippets" checked={includeCode} onChange={(e) => setIncludeCode(e.currentTarget.checked)} />
        <Group>
          <Button variant="default" disabled={invalid} loading={previewMutation.isPending} onClick={() => previewMutation.mutate(body(), { onError: fail("Preview failed") })}>
            Preview
          </Button>
          <Button
            disabled={invalid}
            loading={generateMutation.isPending}
            onClick={() =>
              generateMutation.mutate(body(), {
                onSuccess: () => notifications.show({ color: "green", title: "Report generated", message: "Download it from the list below." }),
                onError: fail("Report failed"),
              })
            }
          >
            Generate report
          </Button>
        </Group>
      </Stack>
      </Card>

      <Stack gap="md">
      <Card component="section" aria-labelledby="cg-rep-prev"><Title order={3} size="h5" id="cg-rep-prev" mb="sm">Preview</Title>
      {!preview && <Text size="sm" c="dimmed">Choose options and press Preview to see what a report would include.</Text>}
      {preview && (
        <Stack gap="xs" aria-label="Report preview">
          {!preview.complete && (
            <Alert color="orange" title="Partial analysis" role="alert">{preview.headline}</Alert>
          )}
          <Text size="sm">
            {preview.findings_in_report} of {preview.findings_in_scan} findings will be included
            {excluded.map(([k, n]) => ` · ${n} excluded (${humanize(k)})`).join("")}
          </Text>
          <Text size="sm" c="dimmed">
            {Object.entries(preview.by_severity).map(([k, n]) => `${humanize(k)}: ${n}`).join(" · ") || "No findings"}
            {preview.endpoints === null ? " · API inventory unavailable" : ` · ${preview.endpoints} endpoints`}
          </Text>
          {preview.notes.length > 0 && <List size="sm">{preview.notes.map((n) => <List.Item key={n}>{n}</List.Item>)}</List>}
        </Stack>
      )}
      </Card>
      </Stack>
      </SimpleGrid>

      <Text fw={600}>Reports for this scan</Text>
      <QueryState query={reports} loadingLabel="Loading reports…">
        {(items) =>
          items.length === 0 ? (
            <EmptyState title="No reports yet">Generate a report to download it here.</EmptyState>
          ) : (
            <Table>
              <Table.Thead><Table.Tr><Table.Th>Title</Table.Th><Table.Th>Created</Table.Th><Table.Th>Findings</Table.Th><Table.Th>Download</Table.Th></Table.Tr></Table.Thead>
              <Table.Tbody>
                {items.map((r) => (
                  <Table.Tr key={r.report_id}>
                    <Table.Td>{r.title}</Table.Td>
                    <Table.Td>{formatDateTime(r.created_at)}</Table.Td>
                    <Table.Td>{r.finding_count}</Table.Td>
                    <Table.Td>
                      <Group gap="xs">
                        {r.formats.map((f) => (
                          <Anchor key={f} href={reportDownloadUrl(pid, r.report_id, f)}>{f.toUpperCase()}</Anchor>
                        ))}
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )
        }
      </QueryState>
    </Stack>
  );
}
