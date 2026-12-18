import { Alert, Anchor, Card, Group, Stack, Text, Title } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useScanResult } from "../api/hooks";
import type { ScanJob, Severity, WebScanChanges } from "../api/types";
import { formatDateTime } from "../lib/format";
import { QueryState } from "./QueryState";
import { StackedBar } from "./SeverityChart";
import { SeverityLabel } from "./StatusLabel";

/** New / still open / not seen again, against the previous scan of the same targets. */
export function WebChangesTab({ scan }: { scan: ScanJob }) {
  const changes = useQuery({
    queryKey: ["web-changes", scan.project_id, scan.scan_id],
    queryFn: () => api.get<WebScanChanges>(`/api/projects/${encodeURIComponent(scan.project_id)}/scans/${encodeURIComponent(scan.scan_id)}/web-changes`),
  });
  return (
    <QueryState query={changes} loadingLabel="Comparing with the previous scan…">
      {(data) =>
        !data.previous_scan_id ? (
          <Text size="sm" c="dimmed">There is no earlier completed scan of these targets to compare with.</Text>
        ) : (
          <Stack gap="md">
            <Text size="sm">
              Compared with the{" "}
              <Anchor component={Link} to={`/projects/${scan.project_id}/scans/${data.previous_scan_id}`} size="sm">
                scan from {formatDateTime(data.previous_at)}
              </Anchor>
              .
            </Text>
            <div className="kv-diff" role="status" aria-label="Comparison summary">
              <div data-kind="new"><b>{data.new.length}</b><span>New</span></div>
              <div data-kind="same"><b>{data.still_open.length}</b><span>Still open</span></div>
              <div data-kind="fixed"><b>{data.not_seen.length}</b><span>Not seen</span></div>
            </div>
            <StackedBar
              segments={[
                { key: "new", label: "New", value: data.new.length, color: "var(--kv-sev-critical)" },
                { key: "same", label: "Still open", value: data.still_open.length, color: "var(--kv-sev-informational)" },
                { key: "fixed", label: "Not seen", value: data.not_seen.length, color: "#2f9e44" },
              ]}
            />
            {([
              ["New", data.new, "Found by this scan and not by the previous one."],
              ["Still open", data.still_open, "Found by both scans."],
              ["Not seen this time", data.not_seen, "Found by the previous scan and not by this one. They may be fixed, but a page that was not crawled or a check that did not run looks the same. Retest one to be sure."],
            ] as const).map(([title, rows, hint]) => (
              <Card withBorder key={title} component="section" aria-label={title}>
                <Title order={3} size="h5">{title} ({rows.length})</Title>
                <Text size="xs" c="dimmed" mb={rows.length ? "sm" : 0}>{hint}</Text>
                <Stack gap={6}>
                  {rows.map((f) => (
                    <Group key={f.finding_id} gap="xs" wrap="nowrap" align="flex-start">
                      <SeverityLabel severity={f.severity as Severity} />
                      <Anchor component={Link} to={`/projects/${scan.project_id}/findings/${f.finding_id}`} size="sm" style={{ overflowWrap: "anywhere" }}>{f.title}</Anchor>
                    </Group>
                  ))}
                </Stack>
              </Card>
            ))}
          </Stack>
        )
      }
    </QueryState>
  );
}

/** The answer of a single-check retest, read from that scan's coverage rows. */
export function RetestResult({ scan }: { scan: ScanJob }) {
  const rule = String(scan.parameters.only_rule);
  const coverage = useScanResult<{ results: { rule_id: string; outcome: string; rationale: string }[] }>(scan.project_id, scan.scan_id, "coverage", true);
  if (!coverage.data) return null;
  const rows = coverage.data.results.filter((r) => r.rule_id === rule);
  const found = rows.find((r) => r.outcome === "finding");
  if (found) {
    return <Alert color="red" title="Retest: still present">The check found the issue again. {found.rationale}</Alert>;
  }
  const passed = rows.find((r) => r.outcome === "pass");
  if (passed) {
    return <Alert color="green" title="Retest: not reproduced">The check ran and did not find the issue. {passed.rationale}</Alert>;
  }
  return (
    <Alert color="yellow" title="Retest: inconclusive">
      The check did not reach a pass or a finding, so this is no evidence that the issue is fixed. {rows[0]?.rationale ?? ""}
    </Alert>
  );
}
