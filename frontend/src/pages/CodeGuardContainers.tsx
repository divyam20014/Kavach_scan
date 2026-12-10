import { Alert, Badge, Code, List, SimpleGrid, Stack, Table, Text } from "@mantine/core";
import { useCodeGuardContainers } from "../api/codeguardIntel";
import type { ScanJob } from "../api/types";
import { EmptyState, QueryState } from "../components/QueryState";
import { Stat } from "./CodeGuardIntel";

const isRoot = (u: string) => u === "" || u === "root" || u === "0";

/** Dockerfile stages and Compose services found in a scan. Definition analysis only: no image is scanned. */
export function CodeGuardContainersTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const query = useCodeGuardContainers(scan.project_id, scan.scan_id, ready);
  if (!ready) return <EmptyState title="Scan not finished">The container inventory is available once the scan has completed.</EmptyState>;
  return (
    <QueryState query={query} loadingLabel="Loading container inventory…">
      {(d) => {
        const skipped = d.files.filter((f) => !f.parsed);
        return (
          <Stack gap="md">
            <Alert color="blue" variant="light" title="Definition analysis only">
              <List size="sm">{d.limitations.map((l) => <List.Item key={l}>{l}</List.Item>)}</List>
            </Alert>
            <SimpleGrid cols={{ base: 2, sm: 4 }}>
              <Stat label="Dockerfiles" value={d.summary.dockerfiles ?? 0} />
              <Stat label="Compose services" value={d.summary.compose_services ?? 0} />
              <Stat label="Final images as root" value={d.summary.final_images_running_as_root ?? 0} />
              <Stat label="Final images pinned by digest" value={d.summary.final_images_pinned_by_digest ?? 0} />
            </SimpleGrid>
            {skipped.length > 0 && (
              <Alert color="orange" title={`${skipped.length} container file(s) were not analysed`} role="alert">
                <List size="sm">{skipped.slice(0, 20).map((f) => <List.Item key={f.path}><Code>{f.path}</Code>: {f.note}</List.Item>)}</List>
              </Alert>
            )}
            {d.images.length === 0 && d.services.length === 0 ? <EmptyState title="No container definitions">No Dockerfile or Compose file was found in the analysed files.</EmptyState> : null}
            {d.images.length > 0 && (
              <Table withTableBorder striped aria-label="Dockerfile stages">
                <Table.Thead><Table.Tr><Table.Th>Dockerfile</Table.Th><Table.Th>Stage</Table.Th><Table.Th>Base image</Table.Th><Table.Th>Digest pinned</Table.Th><Table.Th>User</Table.Th><Table.Th>Exposes</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {d.images.map((i) => (
                    <Table.Tr key={`${i.file}:${i.line}`}>
                      <Table.Td><Code>{i.file}</Code></Table.Td>
                      <Table.Td>{i.stage}{i.final ? <Badge ml={6} size="xs">final</Badge> : null}</Table.Td>
                      <Table.Td>{i.base}</Table.Td>
                      <Table.Td>{i.pinned_by_digest ? "yes" : "no"}</Table.Td>
                      <Table.Td>{i.final && isRoot(i.user) ? <Badge color="red" variant="light">{i.user || "root (no USER)"}</Badge> : (i.user || "–")}</Table.Td>
                      <Table.Td>{i.expose.join(", ") || "–"}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
            {d.services.length > 0 && (
              <Table withTableBorder striped aria-label="Compose services">
                <Table.Thead><Table.Tr><Table.Th>File</Table.Th><Table.Th>Service</Table.Th><Table.Th>Image</Table.Th><Table.Th>Ports</Table.Th><Table.Th>Privileged</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {d.services.map((s) => (
                    <Table.Tr key={`${s.file}:${s.line}`}>
                      <Table.Td><Code>{s.file}</Code></Table.Td><Table.Td>{s.service}</Table.Td>
                      <Table.Td>{s.image || (s.build ? "built locally" : "–")}</Table.Td>
                      <Table.Td>{s.ports.join(", ") || "–"}</Table.Td>
                      <Table.Td>{s.privileged ? <Badge color="red" variant="light">yes</Badge> : <Text size="sm" c="dimmed">no</Text>}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
          </Stack>
        );
      }}
    </QueryState>
  );
}
