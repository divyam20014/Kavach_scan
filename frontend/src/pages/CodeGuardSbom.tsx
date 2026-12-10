import { Alert, Anchor, Badge, Code, Group, List, Select, SimpleGrid, Stack, Table, Text, TextInput } from "@mantine/core";
import { useState } from "react";
import { sbomExportUrl, useCodeGuardSbom } from "../api/codeguardIntel";
import type { ScanJob } from "../api/types";
import { EmptyState, QueryState } from "../components/QueryState";
import { Stat } from "./CodeGuardIntel";

/** Package inventory of one CodeGuard scan with CycloneDX / SPDX downloads. Only what manifests declare is listed. */
export function CodeGuardSbomTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const [q, setQ] = useState("");
  const [eco, setEco] = useState("");
  const query = useCodeGuardSbom(scan.project_id, scan.scan_id, q, eco, ready);
  if (!ready) return <EmptyState title="Scan not finished">The inventory is available once the scan has completed.</EmptyState>;
  return (
    <QueryState query={query} loadingLabel="Loading package inventory…">
      {(d) => (
        <Stack gap="md">
          <Group>
            <Anchor href={sbomExportUrl(scan.project_id, scan.scan_id, "cyclonedx")} download>Download CycloneDX 1.5 (JSON)</Anchor>
            <Anchor href={sbomExportUrl(scan.project_id, scan.scan_id, "spdx")} download>Download SPDX 2.3 (JSON)</Anchor>
          </Group>
          <SimpleGrid cols={{ base: 2, sm: 4 }}>
            <Stat label="Packages" value={d.summary.components ?? 0} />
            <Stat label="Manifests" value={d.summary.manifests ?? 0} />
            <Stat label="Licence declared" value={(d.summary.components ?? 0) - (d.summary.license_undeclared ?? 0)} />
            <Stat label="Licence not declared" value={d.summary.license_undeclared ?? 0} />
          </SimpleGrid>
          {d.warnings.length > 0 && <Alert color="orange" title="Manifest warnings">{d.warnings.slice(0, 10).map((w) => <Text key={w} size="sm">{w}</Text>)}</Alert>}
          <Alert color="blue" variant="light" title="What this inventory covers">
            <List size="sm">{d.limitations.map((l) => <List.Item key={l}>{l}</List.Item>)}</List>
          </Alert>
          <Group>
            <TextInput label="Search" value={q} onChange={(e) => setQ(e.currentTarget.value)} />
            <Select label="Ecosystem" clearable value={eco || null} onChange={(v) => setEco(v ?? "")} data={Object.keys(d.summary.by_ecosystem ?? {})} />
          </Group>
          {d.components.length === 0 ? <EmptyState title="No packages">No exactly-pinned package matched in a supported manifest.</EmptyState> : (
            <Table withTableBorder striped aria-label="Packages">
              <Table.Thead><Table.Tr><Table.Th>Package</Table.Th><Table.Th>Version</Table.Th><Table.Th>Ecosystem</Table.Th><Table.Th>Declared licence</Table.Th><Table.Th>Declared in</Table.Th></Table.Tr></Table.Thead>
              <Table.Tbody>
                {d.components.slice(0, 500).map((c) => (
                  <Table.Tr key={c.purl}>
                    <Table.Td>{c.name}</Table.Td><Table.Td>{c.version}</Table.Td><Table.Td>{c.ecosystem}</Table.Td>
                    <Table.Td>{c.licenses.length ? c.licenses.join(", ") : <Badge color="gray" variant="light">not declared</Badge>}</Table.Td>
                    <Table.Td><Code>{c.sources[0]}</Code>{c.sources.length > 1 ? ` +${c.sources.length - 1}` : ""}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )}
          {(d.truncated || d.components.length > 500) && <Text size="xs" c="dimmed">Showing the first 500 packages; the downloads contain the full inventory.</Text>}
        </Stack>
      )}
    </QueryState>
  );
}
