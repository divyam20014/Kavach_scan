import { Alert, Checkbox, Group, NumberInput, Stack, Text } from "@mantine/core";
import type { ScanParams } from "../api/types";
import { AdvancedOptions } from "./AdvancedOptions";

export type RepoScanEngine = "secrets" | "sast" | "dependencies";

export interface RepoScanOptions {
  engines: RepoScanEngine[];
  secrets_timeout_minutes: number;
  sast_timeout_minutes: number;
  dependencies_timeout_minutes: number;
  iac_checks: boolean;
  generate_sbom: boolean;
}

export const DEFAULT_REPO_SCAN_OPTIONS: RepoScanOptions = {
  engines: ["secrets", "sast", "dependencies"],
  secrets_timeout_minutes: 5,
  sast_timeout_minutes: 5,
  dependencies_timeout_minutes: 5,
  iac_checks: false,
  generate_sbom: false,
};

const ENGINES: { value: RepoScanEngine; label: string }[] = [
  { value: "secrets", label: "Secrets — built-in pattern-based secret scanning (no external tool)" },
  { value: "sast", label: "SAST — built-in static-analysis rules (Python AST + regex for other languages)" },
  { value: "dependencies", label: "Dependencies — manifest/lockfile packages matched against the local CVE catalog" },
];

/** Only values that differ from the backend's own defaults are sent, consistent with the
 * other scan-profile components' own convention. */
export function repoScanParams(o: RepoScanOptions): ScanParams {
  const p: ScanParams = { engines: o.engines };
  if (o.secrets_timeout_minutes !== DEFAULT_REPO_SCAN_OPTIONS.secrets_timeout_minutes) p.secrets_timeout_minutes = o.secrets_timeout_minutes;
  if (o.sast_timeout_minutes !== DEFAULT_REPO_SCAN_OPTIONS.sast_timeout_minutes) p.sast_timeout_minutes = o.sast_timeout_minutes;
  if (o.dependencies_timeout_minutes !== DEFAULT_REPO_SCAN_OPTIONS.dependencies_timeout_minutes) p.dependencies_timeout_minutes = o.dependencies_timeout_minutes;
  if (o.iac_checks) p.iac_checks = true;
  if (o.generate_sbom) p.generate_sbom = true;
  return p;
}

export function RepoScanOptionsPanel({
  value,
  onChange,
  repositoryPath,
  repositoryUrl,
}: {
  value: RepoScanOptions;
  onChange: (v: RepoScanOptions) => void;
  repositoryPath: string;
  repositoryUrl?: string;
}) {
  const set = <K extends keyof RepoScanOptions>(k: K, v: RepoScanOptions[K]) => onChange({ ...value, [k]: v });
  return (
    <Stack gap="xs" aria-label="Repository scan options" role="group">
      {!repositoryPath && !repositoryUrl ? (
        <Alert color="red" variant="light" role="alert">
          This project has no repository path or URL configured. Set one via "Edit project" before starting a repository scan.
        </Alert>
      ) : repositoryUrl ? (
        <Text size="sm" c="dimmed">Cloning from: <strong>{repositoryUrl}</strong></Text>
      ) : (
        <Text size="sm" c="dimmed">Scanning: <strong>{repositoryPath}</strong></Text>
      )}
      <div>
        <Text size="sm" fw={500} mb={4}>Engines</Text>
        <Stack gap={6}>
          {ENGINES.map((e) => {
            const checked = value.engines.includes(e.value);
            return (
              <div key={e.value}>
                <Checkbox
                  label={e.label}
                  checked={checked}
                  onChange={(ev) => {
                    const on = ev.currentTarget.checked;
                    const engines = on
                      ? [...value.engines, e.value]
                      : value.engines.filter((x) => x !== e.value);
                    onChange({
                      ...value,
                      engines: (engines.length ? engines : ["secrets"]) as RepoScanEngine[],
                      iac_checks: e.value === "sast" && !on ? false : value.iac_checks,
                      generate_sbom: e.value === "dependencies" && !on ? false : value.generate_sbom,
                    });
                  }}
                />
                {checked && e.value === "sast" && (
                  <Checkbox
                    ml="xl"
                    mt={2}
                    size="xs"
                    label="Also run infrastructure-as-code checks (Dockerfile, Kubernetes YAML, a small set of Terraform patterns)"
                    checked={value.iac_checks}
                    onChange={(ev) => set("iac_checks", ev.currentTarget.checked)}
                  />
                )}
                {checked && e.value === "dependencies" && (
                  <Checkbox
                    ml="xl"
                    mt={2}
                    size="xs"
                    label="Also generate a software bill of materials (package inventory)"
                    checked={value.generate_sbom}
                    onChange={(ev) => set("generate_sbom", ev.currentTarget.checked)}
                  />
                )}
              </div>
            );
          })}
        </Stack>
      </div>
      <AdvancedOptions>
        <Group grow align="flex-start">
          {value.engines.includes("secrets") && (
            <NumberInput label="Secrets timeout (min)" min={1} max={60} value={value.secrets_timeout_minutes}
              onChange={(v) => set("secrets_timeout_minutes", Number(v) || 5)} />
          )}
          {value.engines.includes("sast") && (
            <NumberInput label="SAST timeout (min)" min={1} max={60} value={value.sast_timeout_minutes}
              onChange={(v) => set("sast_timeout_minutes", Number(v) || 5)} />
          )}
          {value.engines.includes("dependencies") && (
            <NumberInput label="Dependencies timeout (min)" min={1} max={60} value={value.dependencies_timeout_minutes}
              onChange={(v) => set("dependencies_timeout_minutes", Number(v) || 5)} />
          )}
        </Group>
      </AdvancedOptions>
    </Stack>
  );
}
