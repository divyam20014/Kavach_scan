import { Anchor, Card, Group, SimpleGrid, Stack, Table, Text, Title } from "@mantine/core";
import { Link } from "react-router-dom";
import { useFindings, useRecords } from "../api/hooks";
import type { ScanJob } from "../api/types";
import { KpiCard } from "./KpiCard";
import { QueryState } from "./QueryState";

export const CODEGUARD_SOURCE = "Kavach CodeGuard";
const OPEN_STATUSES = new Set(["new", "confirmed", "needs_review", "retest_needed"]);
const PAGE = 200;

/** Source-code (CodeGuard) section of the main dashboard. Every number is derived from backend
 * records; when more findings exist than one page holds, the panel says so rather than presenting
 * a partial count as the total. */
export function CodeGuardPanel() {
  const scans = useRecords<ScanJob>("scans", { limit: PAGE });
  const findings = useFindings({ source: CODEGUARD_SOURCE, limit: PAGE });
  return (
    <Card component="section" aria-labelledby="cg-panel-h">
      <Group justify="space-between" mb="sm">
        <Title order={2} className="kv-panel-title" id="cg-panel-h">Source code (CodeGuard)</Title>
        <Anchor component={Link} to="/codeguard" size="sm">Scan a repository</Anchor>
      </Group>
      <QueryState query={scans} loadingLabel="Loading CodeGuard summary…">
        {(sp) => (
          <QueryState query={findings}>
            {(fp) => {
              const cg = sp.items.filter((s) => s.module === "codeguard");
              const sev = (k: string) => fp.items.filter((i) => i.finding.severity === k).length;
              const open = fp.items.filter((i) => OPEN_STATUSES.has(i.finding.analyst_status)).length;
              const repos = new Set(cg.map((s) => s.project_id)).size;
              const partial = fp.total > fp.items.length;
              const byCategory = new Map<string, number>();
              const byCwe = new Map<number, number>();
              for (const i of fp.items) {
                const cat = i.finding.category ?? "uncategorized";
                byCategory.set(cat, (byCategory.get(cat) ?? 0) + 1);
                for (const c of i.finding.cwe_ids) byCwe.set(c, (byCwe.get(c) ?? 0) + 1);
              }
              if (cg.length === 0 && fp.total === 0) {
                return <Text size="sm" c="dimmed">No source-code scans yet. Scan a repository to see findings here.</Text>;
              }
              return (
                <Stack gap="md">
                  <SimpleGrid cols={{ base: 2, sm: 3, md: 6 }} spacing="sm">
                    <KpiCard variant="compact" label="Repositories" value={repos} to="/codeguard" />
                    <KpiCard variant="compact" label="CodeGuard scans" value={cg.length} to="/codeguard" />
                    <KpiCard variant="compact" label="Critical" value={sev("critical")} to="/findings?severity=critical" />
                    <KpiCard variant="compact" label="High" value={sev("high")} to="/findings?severity=high" />
                    <KpiCard variant="compact" label="Medium" value={sev("medium")} to="/findings?severity=medium" />
                    <KpiCard variant="compact" label="Open" value={open} to="/findings" />
                  </SimpleGrid>
                  {partial && (
                    <Text size="xs" c="dimmed" role="status">
                      Finding counts cover the first {fp.items.length} of {fp.total} CodeGuard findings (newest first); open the findings workbench for the full set.
                    </Text>
                  )}
                  <SimpleGrid cols={{ base: 1, md: 2 }}>
                    <div>
                      <Text className="kv-panel-title" mb={4}>Findings by category</Text>
                      {byCategory.size === 0 ? (
                        <Text size="sm" c="dimmed">No CodeGuard findings yet.</Text>
                      ) : (
                        <Table aria-label="Findings by category">
                          <Table.Tbody>
                            {[...byCategory.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => (
                              <Table.Tr key={k}><Table.Td>{k.replace("codeguard_", "")}</Table.Td><Table.Td ta="right">{n}</Table.Td></Table.Tr>
                            ))}
                          </Table.Tbody>
                        </Table>
                      )}
                    </div>
                    <div>
                      <Text className="kv-panel-title" mb={4}>Findings by CWE</Text>
                      {byCwe.size === 0 ? (
                        <Text size="sm" c="dimmed">No CWE-mapped findings yet.</Text>
                      ) : (
                        <Table aria-label="Findings by CWE">
                          <Table.Tbody>
                            {[...byCwe.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k, n]) => (
                              <Table.Tr key={k}><Table.Td>CWE-{k}</Table.Td><Table.Td ta="right">{n}</Table.Td></Table.Tr>
                            ))}
                          </Table.Tbody>
                        </Table>
                      )}
                    </div>
                  </SimpleGrid>
                </Stack>
              );
            }}
          </QueryState>
        )}
      </QueryState>
    </Card>
  );
}
