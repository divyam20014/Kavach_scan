import { Anchor, Badge, Button, Card, CloseButton, Group, Select, Stack, Text, Title } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { ApiError, api } from "../api/client";
import { useFindingDetail, useUpdateFinding } from "../api/hooks";
import type { AnalystStatus, FindingListItem } from "../api/types";
import { humanize } from "../lib/format";
import { EvidenceCard } from "../pages/FindingDetailPage";
import { QueryState } from "./QueryState";
import { SeverityLabel } from "./StatusLabel";

const STATUSES: AnalystStatus[] = ["new", "confirmed", "false_positive", "accepted_risk", "fixed", "retest_needed", "needs_review"];
const STATUS_OPTIONS = STATUSES.map((s) => ({ value: s, label: humanize(s) }));

function describe(e: unknown): string {
  return e instanceof ApiError ? e.describe() : "Unexpected error";
}

/** The right-hand pane of the findings split view: issue, evidence, solution and the status. */
export function FindingPreview({ projectId, findingId, onClose }: { projectId: string; findingId: string; onClose: () => void }) {
  const detail = useFindingDetail(projectId, findingId);
  const update = useUpdateFinding(projectId, findingId);
  return (
    <Stack gap="md" component="aside" className="kv-split-detail" aria-label="Selected finding">
      <QueryState query={detail} loadingLabel="Loading finding…">
        {({ finding: f }) => (
          <>
            <Card withBorder>
              <Group justify="space-between" align="flex-start" wrap="nowrap" mb="xs">
                <Title order={2} size="h4" style={{ minWidth: 0 }}>{f.title}</Title>
                <CloseButton aria-label="Close finding preview" onClick={onClose} />
              </Group>
              <Group gap="sm" mb="sm">
                <SeverityLabel severity={f.severity} />
                <Badge variant="light">{humanize(f.confidence)}</Badge>
              </Group>
              <Select label="Status" data={STATUS_OPTIONS} value={f.analyst_status} allowDeselect={false}
                disabled={update.isPending}
                onChange={(v) => {
                  if (!v || v === f.analyst_status) return;
                  update.mutate(
                    { expected_revision: f.revision, analyst_status: v },
                    {
                      onSuccess: () => notifications.show({ color: "green", message: `Status set to ${humanize(v)}` }),
                      onError: (e) => notifications.show({ color: "red", title: "Status not changed", message: describe(e) }),
                    },
                  );
                }} />
              <Anchor component={Link} to={`/projects/${projectId}/findings/${findingId}`} size="sm" display="block" mt="sm">
                Open the full finding
              </Anchor>
            </Card>
            <Card withBorder component="section" aria-label="Issue" className="kv-block">
              <Title order={3} size="h5" mb="xs">Issue</Title>
              <Text size="sm" style={{ whiteSpace: "pre-wrap" }}>{f.summary || "No summary recorded."}</Text>
              {f.url && <Text size="xs" c="dimmed" mt="xs" style={{ wordBreak: "break-all" }}>{f.url}</Text>}
            </Card>
            {f.evidence_ids.length > 0 ? (
              <EvidenceCard projectId={projectId} findingId={findingId} />
            ) : (
              <Card withBorder component="section" aria-label="Evidence" className="kv-block kv-block-evidence">
                <Title order={3} size="h5" mb="xs">Evidence</Title>
                <Text size="sm" c="dimmed">No evidence is attached to this finding.</Text>
              </Card>
            )}
            <Card withBorder component="section" aria-label="Solution" className="kv-block">
              <Title order={3} size="h5" mb="xs">Solution</Title>
              <Text size="sm" c={f.remediation ? undefined : "dimmed"} style={{ whiteSpace: "pre-wrap" }}>
                {f.remediation || "No remediation guidance is recorded yet."}
              </Text>
            </Card>
          </>
        )}
      </QueryState>
    </Stack>
  );
}

/** Applies one analyst status to every ticked finding, one revision-checked update at a time. */
export function BulkStatusBar({ items, onDone }: { items: FindingListItem[]; onDone: () => void }) {
  const [status, setStatus] = useState<AnalystStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const client = useQueryClient();
  const apply = async () => {
    if (!status) return;
    setBusy(true);
    const failures: string[] = [];
    for (const { finding: f } of items) {
      try {
        await api.patch(`/api/projects/${encodeURIComponent(f.project_id)}/findings/${encodeURIComponent(f.finding_id)}`, {
          expected_revision: f.revision,
          analyst_status: status,
        });
      } catch (e) {
        failures.push(`${f.title}: ${describe(e)}`);
      }
    }
    await client.invalidateQueries();
    setBusy(false);
    const changed = items.length - failures.length;
    if (failures.length === 0) {
      notifications.show({ color: "green", message: `${changed} finding(s) set to ${humanize(status)}` });
    } else {
      notifications.show({ color: "red", title: `${changed} changed, ${failures.length} not changed`, message: failures.slice(0, 3).join("\n") });
    }
    onDone();
  };
  return (
    <Card withBorder padding="sm" role="region" aria-label="Bulk actions">
      <Group gap="sm" align="flex-end" wrap="wrap">
        <Text size="sm" fw={600} style={{ alignSelf: "center" }}>{items.length} selected</Text>
        <Select aria-label="New status for selected findings" placeholder="Set status to…" data={STATUS_OPTIONS}
          value={status} onChange={(v) => setStatus(v as AnalystStatus | null)} disabled={busy} />
        <Button disabled={!status} loading={busy} onClick={() => void apply()}>Apply</Button>
        <Button variant="subtle" disabled={busy} onClick={onDone}>Clear selection</Button>
      </Group>
    </Card>
  );
}
