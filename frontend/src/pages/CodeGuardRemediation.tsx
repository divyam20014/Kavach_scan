import { Alert, Anchor, Badge, Code, Group, List, SimpleGrid, Stack, Text } from "@mantine/core";
import { useCodeGuardRemediation, type RemediationSuggestion } from "../api/codeguardIntel";
import type { ScanJob } from "../api/types";
import { EmptyState, QueryState } from "../components/QueryState";
import { Stat } from "./CodeGuardIntel";

function patchUrl(s: RemediationSuggestion): string {
  return `data:text/x-diff;charset=utf-8,${encodeURIComponent(s.diff)}`;
}

/** Validated single-token patch suggestions. Suggestions only: the scanned source is never modified by the workbench. */
export function CodeGuardRemediationTab({ scan, ready }: { scan: ScanJob; ready: boolean }) {
  const query = useCodeGuardRemediation(scan.project_id, scan.scan_id, ready);
  if (!ready) return <EmptyState title="Scan not finished">Fix suggestions are available once the scan has completed.</EmptyState>;
  return (
    <QueryState query={query} loadingLabel="Checking which findings can be fixed…">
      {(d) => (
        <Stack gap="md">
          <Alert color="blue" variant="light" title="Suggestions only">
            <List size="sm">{d.limitations.map((l) => <List.Item key={l}>{l}</List.Item>)}</List>
          </Alert>
          <SimpleGrid cols={{ base: 2, sm: 4 }}>
            <Stat label="Findings in scan" value={d.summary.findings} />
            <Stat label="Rules with an automatic fix" value={d.summary.with_automatic_fix_rule} />
            <Stat label="Validated suggestions" value={d.summary.suggestions} />
            <Stat label="Not available" value={d.summary.not_available} />
          </SimpleGrid>
          {d.suggestions.length === 0 && d.unavailable.length === 0 && (
            <EmptyState title="No automatic fixes apply">None of this scan's findings come from a rule that has a safe automatic fix. The finding detail still lists remediation guidance.</EmptyState>
          )}
          {d.suggestions.map((s) => (
            <Stack key={`${s.fingerprint}`} gap="xs" p="sm" style={{ border: "1px solid var(--mantine-color-default-border)", borderRadius: 8 }}>
              <Group gap="xs"><Badge>{s.severity}</Badge><Text fw={600}>{s.title}</Text><Code>{s.path}:{s.line}</Code></Group>
              <Text size="sm">{s.summary}</Text>
              <Text size="sm" c="orange">May change behaviour: {s.behaviour_change}</Text>
              <Group gap="xs">
                <Badge color="teal" variant="light">finding removed on re-check</Badge>
                <Badge color="teal" variant="light">no new findings in this file</Badge>
                <Badge color={s.validation.syntax === "ok" ? "teal" : "gray"} variant="light">syntax: {s.validation.syntax}</Badge>
              </Group>
              <Code block aria-label={`Diff for ${s.path}`}>{s.diff}</Code>
              {s.caveats.map((c) => <Alert key={c} color="yellow">{c}</Alert>)}
              <Text size="xs" c="dimmed">{s.validation.scope}</Text>
              <Anchor size="sm" href={patchUrl(s)} download={`${s.rule_id}-${s.path.split("/").pop() ?? "fix"}.patch`}>Download patch</Anchor>
            </Stack>
          ))}
          {d.unavailable.length > 0 && (
            <Stack gap={4}>
              <Text fw={600}>No patch offered ({d.unavailable.length})</Text>
              <List size="sm">
                {d.unavailable.slice(0, 50).map((u) => <List.Item key={u.fingerprint}><Code>{u.rule_id}</Code> <Code>{u.path}:{u.line}</Code>: {u.reason}</List.Item>)}
              </List>
            </Stack>
          )}
        </Stack>
      )}
    </QueryState>
  );
}
