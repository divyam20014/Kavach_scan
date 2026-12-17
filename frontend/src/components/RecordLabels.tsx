import { Anchor } from "@mantine/core";
import { Link } from "react-router-dom";
import { useProjects } from "../api/hooks";
import type { ScanJob } from "../api/types";
import { humanize } from "../lib/format";

const SCAN_NAMES: Record<string, string> = {
  web_app: "Web scan",
  attack_surface: "Attack surface scan",
  api_security: "API scan",
  repo_scan: "Repository scan",
  codeguard: "CodeGuard scan",
  self_test: "Self-test",
};

/** Targets the backend stores for modules that have no network target. */
const PLACEHOLDER_TARGETS = new Set(["codeguard", "api-spec", "repo-scan"]);

function hostOf(target: string): string {
  try {
    return new URL(target).host || target;
  } catch {
    return target;
  }
}

/** What a person calls a scan: its kind and what it was pointed at. */
export function scanLabel(scan: Pick<ScanJob, "module" | "targets">): string {
  const name = SCAN_NAMES[scan.module] ?? humanize(scan.module);
  const targets = scan.targets.filter((t) => !PLACEHOLDER_TARGETS.has(t));
  const first = targets[0];
  if (!first) return name;
  return `${name} · ${hostOf(first)}${targets.length > 1 ? ` +${targets.length - 1}` : ""}`;
}

/** Link to a project by name. Falls back to the short id until the names have loaded. */
export function ProjectLink({ id }: { id: string }) {
  const projects = useProjects({ limit: 200 });
  const name = projects.data?.items.find((o) => o.project.project_id === id)?.project.name;
  return (
    <Anchor component={Link} to={`/projects/${id}`} size="sm" title={id}>
      {name ?? `${id.slice(0, 12)}…`}
    </Anchor>
  );
}

export function useProjectName(id: string): string | undefined {
  const projects = useProjects({ limit: 200 });
  return projects.data?.items.find((o) => o.project.project_id === id)?.project.name;
}
