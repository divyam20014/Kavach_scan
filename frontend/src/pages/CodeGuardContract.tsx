import { Alert, Badge, Code, List, SimpleGrid, Stack, Table, Text } from "@mantine/core";
import { useCodeGuardContract } from "../api/codeguardIntel";
import type { ScanJob } from "../api/types";
import { EmptyState, QueryState } from "../components/QueryState";
import { Stat } from "./CodeGuardIntel";

const STATE_LABEL = { matched: "matched in code", not_found_in_code: "not found in code", not_assessed: "not compared" } as const;
const STATE_COLOR = { matched: "teal", not_found_in_code: "orange", not_assessed: "gray" } as const;

/** OpenAPI/Swagger documents found in a scan, compared with the routes found in source code. The contract is a claim, not evidence. */
export function CodeGuardContractTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const query = useCodeGuardContract(scan.project_id, scan.scan_id, ready);
  if (!ready) return <EmptyState title="Scan not finished">The API contract comparison is available once the scan has completed.</EmptyState>;
  return (
    <QueryState query={query} loadingLabel="Loading API contract…">
      {(d) => {
        const skipped = d.files.filter((f) => !f.parsed);
        const notes = d.files.filter((f) => f.parsed && f.note);
        return (
          <Stack gap="md">
            <Alert color="blue" variant="light" title="A contract is a claim, not evidence">
              <List size="sm">{d.limitations.map((l) => <List.Item key={l}>{l}</List.Item>)}</List>
            </Alert>
            <SimpleGrid cols={{ base: 2, sm: 4 }}>
              <Stat label="API documents" value={d.summary.spec_files ?? 0} />
              <Stat label="Documented operations" value={d.summary.operations ?? 0} />
              <Stat label="Documented, not found in code" value={d.summary.documented_not_found ?? 0} />
              <Stat label="In code, not documented" value={d.summary.undocumented_routes ?? 0} />
            </SimpleGrid>
            {skipped.length > 0 && (
              <Alert color="orange" title={`${skipped.length} API document(s) were not analysed`} role="alert">
                <List size="sm">{skipped.slice(0, 20).map((f) => <List.Item key={f.path}><Code>{f.path}</Code>: {f.note}</List.Item>)}</List>
              </Alert>
            )}
            {notes.length > 0 && (
              <Alert color="yellow" title="Partly read">
                <List size="sm">{notes.slice(0, 20).map((f) => <List.Item key={f.path}><Code>{f.path}</Code>: {f.note}</List.Item>)}</List>
              </Alert>
            )}
            {d.specs.length === 0 ? <EmptyState title="No API document found">No OpenAPI 3.x or Swagger 2.0 file was found in the analysed files.</EmptyState> : null}
            {d.specs.length > 0 && !d.summary.drift_assessed && (
              <Alert color="gray" title="Not compared with code">No document matched a route found in source code, so differences were not assessed. The documents were still checked on their own.</Alert>
            )}
            {d.specs.length > 0 && (
              <Table withTableBorder striped aria-label="API documents">
                <Table.Thead><Table.Tr><Table.Th>File</Table.Th><Table.Th>Format</Table.Th><Table.Th>Title</Table.Th><Table.Th>Operations</Table.Th><Table.Th>Auth schemes</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {d.specs.map((s) => (
                    <Table.Tr key={s.file}>
                      <Table.Td><Code>{s.file}</Code></Table.Td><Table.Td>{s.kind === "swagger2" ? "Swagger" : "OpenAPI"} {s.version}</Table.Td>
                      <Table.Td>{s.title || "–"}</Table.Td><Table.Td>{s.operations}</Table.Td>
                      <Table.Td>{s.security_schemes.join(", ") || <Text size="sm" c="dimmed">none declared</Text>}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
            {d.undocumented.length > 0 && (
              <Table withTableBorder striped aria-label="Routes in code missing from the contract">
                <Table.Thead><Table.Tr><Table.Th>Route in code, not in the contract</Table.Th><Table.Th>Location</Table.Th><Table.Th>Auth in code</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {d.undocumented.map((u) => (
                    <Table.Tr key={`${u.method} ${u.path} ${u.file}:${u.line}`}>
                      <Table.Td><Badge variant="light" mr={6}>{u.method}</Badge><Code>{u.path}</Code>{u.path_documented_for.length > 0 ? <Text size="xs" c="dimmed">documented for {u.path_documented_for.join(", ")} only</Text> : null}</Table.Td>
                      <Table.Td><Code>{u.file}:{u.line}</Code></Table.Td><Table.Td>{u.auth}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
            {d.operations.length > 0 && (
              <Table withTableBorder striped aria-label="Documented operations">
                <Table.Thead><Table.Tr><Table.Th>Operation</Table.Th><Table.Th>Contract security</Table.Th><Table.Th>Code</Table.Th><Table.Th>Auth in code</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {d.operations.map((o) => (
                    <Table.Tr key={`${o.spec}:${o.method} ${o.path}`}>
                      <Table.Td><Badge variant="light" mr={6}>{o.method}</Badge><Code>{o.path}</Code>{o.deprecated ? <Badge ml={6} size="xs" color="gray">deprecated</Badge> : null}</Table.Td>
                      <Table.Td>{o.security}</Table.Td>
                      <Table.Td><Badge color={STATE_COLOR[o.state]} variant="light">{STATE_LABEL[o.state]}</Badge>{o.code ? <Text size="xs" c="dimmed">{o.code.file}:{o.code.line}</Text> : null}</Table.Td>
                      <Table.Td>{o.code?.auth ?? "–"}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
            {d.truncated && <Text size="sm" c="dimmed">Showing the first 2000 operations.</Text>}
          </Stack>
        );
      }}
    </QueryState>
  );
}
