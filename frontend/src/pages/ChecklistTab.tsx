import { Alert, Badge, Button, Card, Group, SegmentedControl, Stack, Table, Text, Title } from "@mantine/core";
import { useState } from "react";
import { useScanResult } from "../api/hooks";
import type { ChecklistResult, ChecklistStatus, ScanJob } from "../api/types";
import { QueryState } from "../components/QueryState";

const STATUS: Record<ChecklistStatus, { label: string; color: string }> = {
  pass: { label: "✓ Pass", color: "green" },
  fail: { label: "✕ Fail", color: "red" },
  na: { label: "– N/A", color: "gray" },
  pending: { label: "○ Pending", color: "yellow" },
};

export function ChecklistTab({ scan }: { scan: ScanJob }) {
  const result = useScanResult<ChecklistResult>(scan.project_id, scan.scan_id, "checklist", true);
  const [filter, setFilter] = useState<ChecklistStatus | "all">("all");
  const exportUrl = (format: "html" | "csv") =>
    `/api/projects/${encodeURIComponent(scan.project_id)}/scans/${encodeURIComponent(scan.scan_id)}/checklist/export?format=${format}`;
  return (
    <QueryState query={result} loadingLabel="Loading checklist…">
      {(data) => {
        const count = (s: ChecklistStatus) => data.counts.find((c) => c.status === s)?.count ?? 0;
        return (
          <Stack gap="md">
            {data.stopped_early && (
              <Alert color="yellow" role="status">The scan stopped early ({data.stopped_early}). This checklist is partial.</Alert>
            )}
            <Group justify="space-between" wrap="wrap">
              <SegmentedControl
                aria-label="Filter checklist by status"
                value={filter}
                onChange={(v) => setFilter(v as ChecklistStatus | "all")}
                data={[
                  { value: "all", label: `All ${data.total}` },
                  { value: "fail", label: `Fail ${count("fail")}` },
                  { value: "pending", label: `Pending ${count("pending")}` },
                  { value: "pass", label: `Pass ${count("pass")}` },
                  { value: "na", label: `N/A ${count("na")}` },
                ]}
              />
              <Group gap="xs">
                <Button component="a" href={exportUrl("html")} download variant="light">Download sign-off sheet (HTML)</Button>
                <Button component="a" href={exportUrl("csv")} download variant="default">Download CSV</Button>
              </Group>
            </Group>
            <Text size="xs" c="dimmed">
              A check is marked Pass only if it ran. Pending means it is not automated yet, had nothing to examine or could not be completed — see the details.
            </Text>
            {data.sections.map((section, index) => {
              const rows = section.rows.filter((r) => filter === "all" || r.status === filter);
              if (rows.length === 0) return null;
              return (
                <Card withBorder component="section" key={section.title}>
                  <Title order={2} size="h4" mb="sm">{index + 1}. {section.title}</Title>
                  <Table.ScrollContainer minWidth={760}>
                    <Table striped aria-label={section.title}>
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th scope="col" w={44}>No.</Table.Th>
                          <Table.Th scope="col" w="20%">Security check</Table.Th>
                          <Table.Th scope="col" w="22%">Expected result</Table.Th>
                          <Table.Th scope="col" w={120}>Status</Table.Th>
                          <Table.Th scope="col">Details</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {rows.map((r) => (
                          <Table.Tr key={r.no}>
                            <Table.Td>{r.no}</Table.Td>
                            <Table.Td>{r.name}</Table.Td>
                            <Table.Td>{r.expected}</Table.Td>
                            <Table.Td><Badge variant="light" color={STATUS[r.status].color}>{STATUS[r.status].label}</Badge></Table.Td>
                            <Table.Td><Text size="xs" style={{ wordBreak: "break-word" }}>{r.detail}</Text></Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>
                </Card>
              );
            })}
          </Stack>
        );
      }}
    </QueryState>
  );
}
