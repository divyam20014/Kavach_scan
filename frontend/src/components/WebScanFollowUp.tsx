import { Alert, Anchor, Card, Stack, Text, Title } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useScanResult } from "../api/hooks";
import type { ScanJob, WebScanChanges } from "../api/types";
import { formatDateTime, humanize } from "../lib/format";
import { QueryState } from "./QueryState";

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
                    <Text key={f.finding_id} size="sm">
                      {humanize(f.severity)} ·{" "}
                      <Anchor component={Link} to={`/projects/${scan.project_id}/findings/${f.finding_id}`} size="sm">{f.title}</Anchor>
                    </Text>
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
