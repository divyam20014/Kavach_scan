// Types and hooks for CodeGuard security intelligence (attack paths, reachability, graph, data flow,
// runtime correlation, baseline/regression, dashboard). Every shape mirrors backend/app/api/codeguard_intel.py.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "./client";

const enc = encodeURIComponent;

export type ReachState = "confirmed_reachable" | "potentially_reachable" | "unreachable_in_scope" | "unknown";
export type RuntimeStatus = "runtime_confirmed" | "runtime_correlated" | "not_reproduced" | "inconclusive" | "static_only";

export interface AttackPathStep {
  kind: "entry" | "call" | "sink" | "asset";
  label: string;
  file: string;
  line: number;
  detail: string;
  via: { kind: string; strength: "confirmed" | "potential"; line: number; conditional: boolean; note: string } | null;
}
export interface AttackPath {
  id: string;
  title: string;
  kind: "chain" | "direct" | "exposure";
  entry: { method: string; path: string; file: string; line: number; handler: string; auth: string; authz: string };
  exposure: string;
  reachability: ReachState;
  steps: AttackPathStep[];
  boundaries: { name: string; state: string; evidence: string }[];
  assets: { type: string; name: string; relation: string; strength: string; evidence: string; sensitivity: string }[];
  supporting: { fingerprint: string; rule_id: string; title: string; severity: string; confidence: string; role: string; path: string; line: number }[];
  impact: string;
  risk: string;
  risk_basis: string;
  confidence: string;
  confidence_basis: string[];
  remediation: string[];
  also_reachable_from: string[];
  limitations: string[];
}
export interface CodeGuardAttackPaths {
  scan_id: string;
  total: number;
  summary: { total?: number; by_kind?: Record<string, number>; by_risk?: Record<string, number>; by_confidence?: Record<string, number> };
  paths: AttackPath[];
  limitations: string[];
}
export interface CodeGuardReachabilityRow {
  fingerprint: string;
  state: ReachState;
  reason: string;
  function: string;
  entry: { method: string; path: string } | null;
  exposure: string;
  path: { function: string; file: string; line: number; via: { strength: string; note: string } | null }[];
  rule_id?: string;
  title?: string;
  severity?: string;
  file?: string;
  line?: number;
}
export interface CodeGuardReachability {
  scan_id: string;
  total: number;
  summary: { by_state?: Record<string, number>; exposure_of_reachable_findings?: Record<string, number> };
  call_graph: Record<string, number>;
  findings: CodeGuardReachabilityRow[];
  limitations: string[];
}
export interface CodeGuardGraphView {
  counts: { nodes: number; edges: number; node_types: Record<string, number>; edge_types: Record<string, number>; truncated: boolean };
  node_types: string[];
  nodes: { id: string; type: string; label: string; props: Record<string, unknown> }[];
  edges: { source: string; target: string; type: string; strength: string; evidence: string }[];
  returned_nodes: number;
  matched_nodes: number;
}
export interface CodeGuardDataFlow {
  total: number;
  flows: {
    category: string; label: string; sensitivity: string; identifier: string; function: string; path: string; source_line: number;
    sink: string; sink_line: number; sink_target: string; risk: "finding" | "none"; protections: string[]; rule_id: string;
  }[];
  by_category: Record<string, { flows: number; risky: number }>;
  note: string;
}
export interface CodeGuardRuntimeCorrelation {
  summary: Record<RuntimeStatus, number>;
  runtime_scans_available: number;
  runtime_findings_considered: number;
  repository: { branch?: string; commit?: string; kind?: string };
  notes: string[];
  total: number;
  findings: {
    fingerprint: string; status: RuntimeStatus; reason: string; endpoint: string; classes: string[]; caveat: string;
    rule_id: string; title: string; severity: string; path: string; line: number;
    runtime_findings: { finding_id: string; title: string; parameter: string; confidence: string }[];
    checks: { scan_id: string; rule_id: string; outcome: string }[];
  }[];
}
export interface ScanBrief {
  scan_id: string; finished_at: string; branch: string; commit: string; source_kind: string; completeness: string;
  findings: number; by_severity: Record<string, number>; baseline: boolean;
}
export interface BriefFinding { fingerprint: string; rule_id: string; title: string; severity: string; confidence: string; path: string; line: number; note?: string }
export interface CodeGuardRegression {
  base: ScanBrief;
  head: ScanBrief;
  mode?: string;
  kind?: string;
  summary: { new: number; existing: number; fixed: number; reopened: number; not_assessed: number; control_regressions: number; new_unauthenticated_routes: number };
  new: BriefFinding[]; existing: BriefFinding[]; fixed: BriefFinding[]; reopened: BriefFinding[]; not_assessed: BriefFinding[];
  regression: {
    threshold: string; detected: boolean;
    control_regressions: { route: string; control: string; before: string; after: string; file: string; line: number }[];
    new_unauthenticated_routes: { route: string; detail: string }[];
    new_or_reopened_at_or_above_threshold: BriefFinding[];
  };
  caveats: string[];
}
export interface CodeGuardBaseline {
  baseline: ScanBrief | null;
  baseline_reason?: string;
  reason?: string;
  branch?: string;
  latest?: ScanBrief;
  comparison?: CodeGuardRegression;
}
export interface CodeGuardDashboard {
  empty: boolean;
  reason?: string;
  scan: ScanBrief;
  branch: string;
  branches: string[];
  trend: (ScanBrief & { new: number | null; fixed: number | null; reopened: number | null; regression: boolean | null })[];
  vs_baseline: { baseline_scan: string; baseline_reason: string; new: number; existing: number; fixed: number; reopened: number; not_assessed: number } | null;
  regression_scans: number;
  reachability: { by_state: Record<string, number>; exposure: Record<string, number>; call_graph: Record<string, number> };
  attack_paths: {
    summary: { total?: number; by_risk?: Record<string, number>; by_kind?: Record<string, number> };
    top: Pick<AttackPath, "id" | "title" | "kind" | "risk" | "confidence" | "exposure" | "reachability">[];
  };
  sensitive_data: { by_category: Record<string, { flows: number; risky: number }>; risky_by_sink: Record<string, number>; findings: number };
  dependency_risk: { findings: number; by_severity: Record<string, number>; top_packages: [string, number][]; note: string };
  posture: {
    routes: number; routes_with_authentication: number; routes_unauthenticated: number; routes_public: number;
    routes_with_authorization: number; secrets: number; open_critical_or_high: number; completeness: string;
  };
  sla: {
    targets_days: Record<string, number>; open: number; open_breaching: number;
    by_severity: Record<string, { open: number; breaching: number; oldest_days: number }>;
    fixed: number; median_days_to_fix_approx: number | null; note: string;
  };
  runtime_correlation: Record<RuntimeStatus, number> | null;
}

const scanBase = (p: string, s: string) => `/api/projects/${enc(p)}/scans/${enc(s)}/codeguard`;

export function useCodeGuardAttackPaths(projectId: string, scanId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-paths", projectId, scanId],
    queryFn: () => api.get<CodeGuardAttackPaths>(`${scanBase(projectId, scanId)}/attack-paths`),
    enabled, retry: false,
  });
}
export function useCodeGuardReachability(projectId: string, scanId: string, state: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-reach", projectId, scanId, state],
    queryFn: () => api.get<CodeGuardReachability>(`${scanBase(projectId, scanId)}/reachability`, { state: state || undefined }),
    enabled, retry: false,
  });
}
export function useCodeGuardGraph(projectId: string, scanId: string, nodeType: string, q: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-graph", projectId, scanId, nodeType, q],
    queryFn: () => api.get<CodeGuardGraphView>(`${scanBase(projectId, scanId)}/graph`, { node_type: nodeType || undefined, q: q || undefined }),
    enabled, retry: false,
  });
}
export function useCodeGuardDataFlow(projectId: string, scanId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-flow", projectId, scanId],
    queryFn: () => api.get<CodeGuardDataFlow>(`${scanBase(projectId, scanId)}/dataflow`),
    enabled, retry: false,
  });
}
export function useCodeGuardRuntime(projectId: string, scanId: string, status: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-runtime", projectId, scanId, status],
    queryFn: () => api.get<CodeGuardRuntimeCorrelation>(`${scanBase(projectId, scanId)}/runtime-correlation`, { status: status || undefined }),
    enabled, retry: false,
  });
}
export function useCodeGuardBaseline(projectId: string, branch: string) {
  return useQuery({
    queryKey: ["cg-baseline", projectId, branch],
    queryFn: () => api.get<CodeGuardBaseline>(`/api/projects/${enc(projectId)}/codeguard/baseline`, { branch: branch || undefined }),
    enabled: Boolean(projectId), retry: false,
  });
}
export function useCodeGuardRegression(projectId: string, base: string, head: string, threshold: string) {
  return useQuery({
    queryKey: ["cg-regression", projectId, base, head, threshold],
    queryFn: () => api.get<CodeGuardRegression>(`/api/projects/${enc(projectId)}/codeguard/regression`, { base: base || undefined, head: head || undefined, threshold }),
    enabled: Boolean(projectId && head), retry: false,
  });
}
export function useSetCodeGuardBaseline(projectId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (scanId: string) => api.post<{ scan_id: string }>(`/api/projects/${enc(projectId)}/codeguard/baseline`, { scan_id: scanId }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["cg-baseline"] }),
  });
}
export function useCodeGuardDashboard(projectId: string, scanId: string) {
  return useQuery({
    queryKey: ["cg-dashboard", projectId, scanId],
    queryFn: () => api.get<CodeGuardDashboard>(`/api/projects/${enc(projectId)}/codeguard/intelligence`, { scan_id: scanId || undefined }),
    enabled: Boolean(projectId), retry: false,
  });
}

export interface CodeGuardSbomComponent { ecosystem: string; name: string; version: string; purl: string; licenses: string[]; sources: string[] }
export interface CodeGuardSbom {
  scan_id: string;
  summary: { components?: number; by_ecosystem?: Record<string, number>; licenses?: Record<string, number>; license_undeclared?: number; manifests?: number };
  warnings: string[];
  total: number;
  components: CodeGuardSbomComponent[];
  truncated: boolean;
  formats: string[];
  limitations: string[];
}
export const sbomExportUrl = (projectId: string, scanId: string, format: "cyclonedx" | "spdx") =>
  `${scanBase(projectId, scanId)}/sbom/export?format=${format}`;
export function useCodeGuardSbom(projectId: string, scanId: string, q: string, ecosystem: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-sbom", projectId, scanId, q, ecosystem],
    queryFn: () => api.get<CodeGuardSbom>(`${scanBase(projectId, scanId)}/sbom`, { q: q || undefined, ecosystem: ecosystem || undefined }),
    enabled, retry: false,
  });
}

export interface CodeGuardIacResource { kind: "kubernetes" | "terraform" | "cloudformation"; type: string; name: string; file: string; line: number; findings: number }
export interface CodeGuardIac {
  scan_id: string;
  summary: { files_recognised?: number; files_parsed?: number; resources?: Record<string, number>; findings?: number; rules?: number };
  total: number;
  resources: CodeGuardIacResource[];
  truncated: boolean;
  files: { path: string; kind: string; parsed: boolean; note: string; resources: number; findings: number }[];
  limitations: string[];
}
export function useCodeGuardIac(projectId: string, scanId: string, kind: string, q: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-iac", projectId, scanId, kind, q],
    queryFn: () => api.get<CodeGuardIac>(`${scanBase(projectId, scanId)}/iac`, { kind: kind || undefined, q: q || undefined }),
    enabled, retry: false,
  });
}

export interface CodeGuardContainers {
  scan_id: string;
  summary: { dockerfiles?: number; stages?: number; compose_services?: number; final_images_running_as_root?: number; final_images_pinned_by_digest?: number };
  images: { file: string; stage: string; line: number; base: string; base_is_stage: boolean; tag: string; pinned_by_digest: boolean; user: string; final: boolean; expose: string[]; healthcheck: boolean }[];
  services: { file: string; service: string; line: number; image: string; build: boolean; privileged: boolean; ports: string[] }[];
  files: { path: string; kind: string; parsed: boolean; note: string; findings: number }[];
  limitations: string[];
}
export function useCodeGuardContainers(projectId: string, scanId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-containers", projectId, scanId],
    queryFn: () => api.get<CodeGuardContainers>(`${scanBase(projectId, scanId)}/containers`),
    enabled, retry: false,
  });
}

export interface RemediationSuggestion {
  fingerprint: string; rule_id: string; title: string; severity: string; confidence: string; path: string; line: number;
  summary: string; behaviour_change: string; edits: { line: number; old: string; new: string }[];
  diff: string; diff_redacted: boolean; caveats: string[];
  validation: { syntax: string; target_finding_resolved: boolean; new_findings_introduced: string[]; scope: string };
}
export interface CodeGuardRemediation {
  scan_id: string;
  summary: { findings: number; with_automatic_fix_rule: number; suggestions: number; not_available: number; truncated: boolean };
  suggestions: RemediationSuggestion[];
  unavailable: { fingerprint: string; rule_id: string; title: string; severity: string; path: string; line: number; reason: string }[];
  limitations: string[];
}
export function useCodeGuardRemediation(projectId: string, scanId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-remediation", projectId, scanId],
    queryFn: () => api.get<CodeGuardRemediation>(`${scanBase(projectId, scanId)}/remediation`),
    enabled, retry: false,
  });
}

export interface ContractOperation {
  spec: string; method: string; path: string; line: number; operation_id: string; deprecated: boolean;
  security: "required" | "optional" | "none"; state: "matched" | "not_found_in_code" | "not_assessed";
  code: { file: string; line: number; handler: string; auth: string; authz: string } | null;
}
export interface CodeGuardContract {
  scan_id: string;
  summary: { spec_files?: number; operations?: number; matched?: number; documented_not_found?: number; undocumented_routes?: number; drift_assessed?: boolean };
  specs: { file: string; kind: string; version: string; title: string; operations: number; servers: string[]; security_schemes: string[] }[];
  total: number; truncated: boolean;
  operations: ContractOperation[];
  undocumented: { method: string; path: string; file: string; line: number; handler: string; auth: string; path_documented_for: string[] }[];
  files: { path: string; parsed: boolean; note: string; findings: number }[];
  limitations: string[];
}
export function useCodeGuardContract(projectId: string, scanId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-contract", projectId, scanId],
    queryFn: () => api.get<CodeGuardContract>(`${scanBase(projectId, scanId)}/contract`),
    enabled, retry: false,
  });
}

export type BusinessFlowCategory = "order" | "payment" | "wallet" | "coupon" | "stock";
export interface BusinessFlow {
  function: string;
  file: string;
  line: number;
  routes: string[];
  categories: BusinessFlowCategory[];
  request_input: boolean;
  controls: string[];
  findings: number;
}
export interface CodeGuardBusinessLogic {
  scan_id: string;
  summary: {
    functions_analysed?: number; flows?: number; flows_with_findings?: number; findings?: number;
    routes?: number; routes_joined_to_handler?: number; repository_rate_limiting?: boolean;
    findings_by_rule?: Record<string, number>;
  };
  total: number;
  truncated: boolean;
  flows: BusinessFlow[];
  limitations: string[];
}

export function useCodeGuardBusinessLogic(projectId: string, scanId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["cg-business-logic", projectId, scanId],
    queryFn: () => api.get<CodeGuardBusinessLogic>(`${scanBase(projectId, scanId)}/business-logic`),
    enabled, retry: false,
  });
}
