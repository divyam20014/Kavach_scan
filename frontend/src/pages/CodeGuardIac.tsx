import { Alert, Badge, Code, Group, List, Select, SimpleGrid, Stack, Table, Text, TextInput } from "@mantine/core";
import { useState } from "react";
import { useCodeGuardIac } from "../api/codeguardIntel";
import type { ScanJob } from "../api/types";
import { EmptyState, QueryState } from "../components/QueryState";
import { humanize } from "../lib/format";
import { Stat } from "./CodeGuardIntel";

const KINDS = ["kubernetes", "terraform", "cloudformation"];

/** Infrastructure files the IaC engine recognised, their resources, and the files it could not analyse. */
export function CodeGuardIacTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const [kind, setKind] = useState("");
  const [q, setQ] = useState("");
  const query = useCodeGuardIac(scan.project_id, scan.scan_id, kind, q, ready);
  if (!ready) return <EmptyState title="Scan not finished">The infrastructure inventory is available once the scan has completed.</EmptyState>;
  return (
    <QueryState query={query} loadingLabel="Loading infrastructure inventory…">
      {(d) => {
        const skipped = d.files.filter((f) => !f.parsed);
        return (
          <Stack gap="md">
            <SimpleGrid cols={{ base: 2, sm: 4 }}>
              <Stat label="Files recognised" value={d.summary.files_recognised ?? 0} />
              <Stat label="Files analysed" value={d.summary.files_parsed ?? 0} />
              <Stat label="Resources" value={Object.values(d.summary.resources ?? {}).reduce((a, b) => a + b, 0)} />
              <Stat label="IaC findings" value={d.summary.findings ?? 0} />
            </SimpleGrid>
            {skipped.length > 0 && (
              <Alert color="orange" title={`${skipped.length} infrastructure file(s) were not analysed`} role="alert">
                <List size="sm">{skipped.slice(0, 20).map((f) => <List.Item key={f.path}><Code>{f.path}</Code>: {f.note}</List.Item>)}</List>
              </Alert>
            )}
            <Alert color="blue" variant="light" title="What this covers">
              <List size="sm">{d.limitations.map((l) => <List.Item key={l}>{l}</List.Item>)}</List>
            </Alert>
            <Group>
              <Select label="Kind" clearable value={kind || null} onChange={(v) => setKind(v ?? "")} data={KINDS.map((k) => ({ value: k, label: humanize(k) }))} />
              <TextInput label="Search" value={q} onChange={(e) => setQ(e.currentTarget.value)} />
            </Group>
            {d.resources.length === 0 ? <EmptyState title="No infrastructure resources">No Kubernetes, Terraform or CloudFormation resources were found in the analysed files.</EmptyState> : (
              <Table withTableBorder striped aria-label="Infrastructure resources">
                <Table.Thead><Table.Tr><Table.Th>Kind</Table.Th><Table.Th>Type</Table.Th><Table.Th>Name</Table.Th><Table.Th>Location</Table.Th><Table.Th>Findings</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {d.resources.slice(0, 500).map((r, i) => (
                    <Table.Tr key={`${r.file}:${r.line}:${i}`}>
                      <Table.Td>{humanize(r.kind)}</Table.Td><Table.Td>{r.type}</Table.Td><Table.Td>{r.name}</Table.Td>
                      <Table.Td><Code>{r.file}:{r.line}</Code></Table.Td>
                      <Table.Td>{r.findings ? <Badge color="red" variant="light">{r.findings}</Badge> : <Text size="sm" c="dimmed">0</Text>}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
            {(d.truncated || d.resources.length > 500) && <Text size="xs" c="dimmed">Showing the first 500 resources.</Text>}
          </Stack>
        );
      }}
    </QueryState>
  );
}
