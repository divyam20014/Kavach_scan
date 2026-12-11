import { Alert, Badge, Code, Group, List, SegmentedControl, SimpleGrid, Stack, Table, Text } from "@mantine/core";
import { useState } from "react";
import { useCodeGuardBusinessLogic } from "../api/codeguardIntel";
import type { ScanJob } from "../api/types";
import { EmptyState, QueryState } from "../components/QueryState";
import { Stat } from "./CodeGuardIntel";

/** Functions CodeGuard recognised as business flows, with the controls seen in each. Findings themselves are in the Findings tab. */
export function CodeGuardBusinessLogicTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const query = useCodeGuardBusinessLogic(scan.project_id, scan.scan_id, ready);
  const [show, setShow] = useState<"all" | "findings">("all");
  if (!ready) return <EmptyState title="Scan not finished">Business-logic results are available once the scan has completed.</EmptyState>;
  return (
    <QueryState query={query} loadingLabel="Loading business flows…">
      {(d) => {
        const flows = show === "findings" ? d.flows.filter((f) => f.findings > 0) : d.flows;
        const s = d.summary;
        return (
          <Stack gap="md">
            <Alert color="blue" variant="light" title="Leads, not verdicts">
              <List size="sm">{d.limitations.map((l) => <List.Item key={l}>{l}</List.Item>)}</List>
            </Alert>
            <SimpleGrid cols={{ base: 2, sm: 4 }}>
              <Stat label="Functions analysed" value={s.functions_analysed ?? 0} />
              <Stat label="Business flows" value={s.flows ?? 0} />
              <Stat label="Flows with findings" value={s.flows_with_findings ?? 0} />
              <Stat label="Routes joined to a handler" value={`${s.routes_joined_to_handler ?? 0} / ${s.routes ?? 0}`} />
            </SimpleGrid>
            {(s.routes ?? 0) > (s.routes_joined_to_handler ?? 0) && (
              <Text size="sm" c="dimmed">Routes that could not be joined to a handler function are analysed without their route context (handler parameters are not treated as request input).</Text>
            )}
            {d.flows.length === 0 ? (
              <EmptyState title="No business flow found">No route handler or function was recognised as an order, payment, wallet, coupon or stock flow.</EmptyState>
            ) : (
              <>
                <Group justify="space-between">
                  <SegmentedControl size="xs" value={show} onChange={(v) => setShow(v as "all" | "findings")}
                    data={[{ label: "All flows", value: "all" }, { label: "With findings", value: "findings" }]} aria-label="Show" />
                  {d.truncated && <Text size="sm" c="dimmed">Showing the first 2000 flows.</Text>}
                </Group>
                <Table withTableBorder striped aria-label="Business flows">
                  <Table.Thead><Table.Tr><Table.Th>Function</Table.Th><Table.Th>Route</Table.Th><Table.Th>Kind</Table.Th><Table.Th>Controls seen</Table.Th><Table.Th>Findings</Table.Th></Table.Tr></Table.Thead>
                  <Table.Tbody>
                    {flows.map((f) => (
                      <Table.Tr key={`${f.file}:${f.line}:${f.function}`}>
                        <Table.Td><Text size="sm" fw={500}>{f.function}</Text><Text size="xs" c="dimmed">{f.file}:{f.line}</Text></Table.Td>
                        <Table.Td>{f.routes.length ? f.routes.map((r) => <Code key={r} block={false} mr={4}>{r}</Code>) : <Text size="sm" c="dimmed">not a route handler</Text>}</Table.Td>
                        <Table.Td>{f.categories.map((c) => <Badge key={c} variant="light" mr={4}>{c}</Badge>)}</Table.Td>
                        <Table.Td>{f.controls.length ? f.controls.join(", ") : <Text size="sm" c="dimmed">none seen</Text>}</Table.Td>
                        <Table.Td>{f.findings > 0 ? <Badge color="orange">{f.findings}</Badge> : "0"}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </>
            )}
          </Stack>
        );
      }}
    </QueryState>
  );
}
