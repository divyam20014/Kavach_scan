import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api, request } from "./client";
import type {
  CodeGuardCatalog,
  CustomRuleDefinition,
  CustomRuleDetail,
  CustomRuleExport,
  CustomRuleList,
  CustomRuleSummary,
  CustomRuleValidation,
  CodeGuardCompare,
  CodeGuardReportPreview,
  CodeGuardReportRequest,
  SourceUpload,
  CodeGuardRule,
  CodeGuardRuleList,
  RuleLabResult,
  RuleTestRequest,
  RuleTestResult,
  Asset,
  EventPage,
  KillSwitchState,
  ModuleAvailability,
  ScanDetail,
  ScanParams,
  StartScanRequest,
  ApiScanPlan,
  ApiSpecDetail,
  ApiSpecSummary,
  ImportCommitResponse,
  ImportDetail,
  ImportFormats,
  ImportSummary,
  SurfaceProfilePreview,
  SurfaceView,
  WebProfilePreview,
  InternalOverrideRequest,
  ScopeCheckResponse,
  ScopePolicyView,
  AppSettings,
  AuditPage,
  BackupPreviewResponse,
  CveCatalogMetadata,
  IntegrationStatus,
  DashboardSummary,
  DeletionImpact,
  EvidenceMetadata,
  FindingDetailView,
  FindingListItem,
  Page,
  Project,
  ProjectCreate,
  ProjectOverview,
  ProjectUpdate,
  RepoScanProjectCreate,
  ReportFilterRequest,
  ReportFormat,
  ReportPreviewResponse,
  ReportSummary,
  RestoreResponse,
  ScanJob,
  ScopePreviewRequest,
  ScopePreviewResponse,
  SettingsUpdateRequest,
  StorageDiagnostics,
  VersionInfo,
} from "./types";

export interface ListParams {
  q?: string;
  status?: string;
  sort?: string;
  order?: "asc" | "desc";
  offset?: number;
  limit?: number;
}

export const keys = {
  projects: (p: ListParams) => ["projects", p] as const,
  project: (id: string) => ["project", id] as const,
  dashboard: (projectId?: string) => ["dashboard", projectId ?? "all"] as const,
};

export function useProjects(params: ListParams) {
  return useQuery({ queryKey: keys.projects(params), queryFn: () => api.get<Page<ProjectOverview>>("/api/projects", { ...params }) });
}

export function useProject(projectId: string | undefined) {
  return useQuery({
    queryKey: keys.project(projectId ?? ""),
    queryFn: () => api.get<ProjectOverview>(`/api/projects/${encodeURIComponent(projectId ?? "")}`),
    enabled: Boolean(projectId),
  });
}

export function useDashboard(projectId?: string) {
  return useQuery({
    queryKey: keys.dashboard(projectId),
    queryFn: () => api.get<DashboardSummary>("/api/dashboard/summary", { project_id: projectId }),
  });
}

export function useRecords<T extends Asset | ScanJob>(
  kind: "assets" | "scans",
  query: Record<string, string | string[] | number | undefined>,
) {
  return useQuery({ queryKey: [kind, query], queryFn: () => api.get<Page<T>>(`/api/${kind}`, query) });
}

// ---------------------------------------------------------------- Findings workbench (Phase 09)

export function useFindings(query: Record<string, string | string[] | number | boolean | undefined>) {
  return useQuery({ queryKey: ["findings", query], queryFn: () => api.get<Page<FindingListItem>>("/api/findings", query) });
}

export function useFindingDetail(projectId: string | undefined, findingId: string | undefined) {
  return useQuery({
    queryKey: ["finding", projectId, findingId],
    queryFn: () => api.get<FindingDetailView>(`/api/projects/${enc(projectId ?? "")}/findings/${enc(findingId ?? "")}`),
    enabled: Boolean(projectId && findingId),
  });
}

export function useFindingEvidence(projectId: string | undefined, findingId: string | undefined) {
  return useQuery({
    queryKey: ["finding-evidence", projectId, findingId],
    queryFn: () => api.get<EvidenceMetadata[]>(`/api/projects/${enc(projectId ?? "")}/findings/${enc(findingId ?? "")}/evidence`),
    enabled: Boolean(projectId && findingId),
  });
}

export function useUpdateFinding(projectId: string, findingId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: { expected_revision: number } & Record<string, unknown>) =>
      api.patch<FindingDetailView>(`/api/projects/${enc(projectId)}/findings/${enc(findingId)}`, body),
    onSuccess: invalidate,
  });
}

export function useAddFindingComment(projectId: string, findingId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: { text: string; expected_revision: number }) =>
      api.post<FindingDetailView>(`/api/projects/${enc(projectId)}/findings/${enc(findingId)}/comments`, body),
    onSuccess: invalidate,
  });
}

export function useMergeFinding(projectId: string, findingId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: { into_finding_id: string; expected_revision: number; note?: string }) =>
      api.post<FindingDetailView>(`/api/projects/${enc(projectId)}/findings/${enc(findingId)}/merge`, body),
    onSuccess: invalidate,
  });
}

export function useUnmergeFinding(projectId: string, findingId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: { expected_revision: number }) =>
      api.post<FindingDetailView>(`/api/projects/${enc(projectId)}/findings/${enc(findingId)}/unmerge`, body),
    onSuccess: invalidate,
  });
}

export function useAudit(query: { project_id?: string; target_id?: string; offset?: number; limit?: number }) {
  return useQuery({ queryKey: ["audit", query], queryFn: () => api.get<AuditPage>("/api/audit", query) });
}

export function useVersion() {
  return useQuery({ queryKey: ["version"], queryFn: () => api.get<VersionInfo>("/api/version"), staleTime: 60_000 });
}

export function useStorageDiagnostics() {
  return useQuery({ queryKey: ["diagnostics"], queryFn: () => api.get<StorageDiagnostics>("/api/diagnostics/storage") });
}

export function useDeletionImpact(projectId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["deletion-impact", projectId],
    queryFn: () => api.get<DeletionImpact>(`/api/projects/${encodeURIComponent(projectId)}/deletion-impact`),
    enabled,
  });
}

function useInvalidateAll() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries();
}

export function useCreateProject() {
  const invalidate = useInvalidateAll();
  return useMutation({ mutationFn: (body: ProjectCreate) => api.post<Project>("/api/projects", body), onSuccess: invalidate });
}

export function useUpdateProject(projectId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: ProjectUpdate) => api.patch<Project>(`/api/projects/${encodeURIComponent(projectId)}`, body),
    onSuccess: invalidate,
  });
}

export function useDeleteProject(projectId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (confirm: string) => api.delete<DeletionImpact>(`/api/projects/${encodeURIComponent(projectId)}`, { confirm }),
    onSuccess: () => {
      // Drop (not refetch) the deleted project's queries: refetching would 404, switch the
      // detail page to its error state and unmount the dialog before it can navigate away.
      qc.removeQueries({ queryKey: keys.project(projectId) });
      qc.removeQueries({ queryKey: ["deletion-impact", projectId] });
      return qc.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "project" && q.queryKey[0] !== "deletion-impact" });
    },
  });
}

export function useScopePreview() {
  return useMutation({ mutationFn: (body: ScopePreviewRequest) => api.post<ScopePreviewResponse>("/api/scope/preview", body) });
}

export function useScopePolicy(projectId: string) {
  return useQuery({
    queryKey: ["scope-policy", projectId],
    queryFn: () => api.get<ScopePolicyView>(`/api/projects/${encodeURIComponent(projectId)}/scope/policy`),
  });
}

export function useScopeCheck(projectId: string) {
  return useMutation({
    mutationFn: (body: { url: string; resolved_ips: string[] }) =>
      api.post<ScopeCheckResponse>(`/api/projects/${encodeURIComponent(projectId)}/scope/check`, body),
  });
}

export function useSetOverride(projectId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: InternalOverrideRequest) =>
      request<Project>("PUT", `/api/projects/${encodeURIComponent(projectId)}/internal-override`, { body }),
    onSuccess: invalidate,
  });
}

export function useRemoveOverride(projectId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (expectedRevision: number) =>
      api.delete<Project>(`/api/projects/${encodeURIComponent(projectId)}/internal-override`, { expected_revision: expectedRevision }),
    onSuccess: invalidate,
  });
}

// ---------------------------------------------------------------- jobs (Phase 04)

const enc = encodeURIComponent;

export function useModules() {
  return useQuery({ queryKey: ["modules"], queryFn: () => api.get<ModuleAvailability[]>("/api/jobs/modules") });
}

export function useKillSwitch() {
  return useQuery({ queryKey: ["kill-switch"], queryFn: () => api.get<KillSwitchState>("/api/kill-switch"), refetchInterval: 5000 });
}

export function useSetKillSwitch() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: { engaged: boolean; reason: string }) => request<KillSwitchState>("PUT", "/api/kill-switch", { body }),
    onSuccess: invalidate,
  });
}

/** The standalone "Repository Scan" page's one-step flow (security/reliability/scope
 * roadmap follow-up): creates a scope-less repo_scan-only project, then immediately starts
 * the scan on it, so the operator never sees the generic network-scope wizard at all. */
export function useCreateAndStartRepoScan() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: async (args: { project: RepoScanProjectCreate; scan: StartScanRequest }) => {
      const project = await api.post<Project>("/api/projects", args.project);
      const scan = await api.post<ScanJob>(`/api/projects/${enc(project.project_id)}/scans`, args.scan);
      return { project, scan };
    },
    onSuccess: invalidate,
  });
}

export function useStartScan(projectId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: StartScanRequest) => api.post<ScanJob>(`/api/projects/${enc(projectId)}/scans`, body),
    onSuccess: invalidate,
  });
}

/** Polls every 1.5 s while the job is not in a terminal state. */
export function useScanDetail(projectId: string, scanId: string) {
  return useQuery({
    queryKey: ["scan", projectId, scanId],
    queryFn: () => api.get<ScanDetail>(`/api/projects/${enc(projectId)}/scans/${enc(scanId)}`),
    refetchInterval: (q) => (q.state.data && q.state.data.terminal ? false : 1500),
  });
}

export function useScanEvents(projectId: string, scanId: string, live: boolean) {
  return useQuery({
    queryKey: ["scan-events", projectId, scanId],
    queryFn: () => api.get<EventPage>(`/api/projects/${enc(projectId)}/scans/${enc(scanId)}/events`, { limit: 200 }),
    refetchInterval: live ? 1500 : false,
  });
}

export function useScanConsole(projectId: string, scanId: string, live: boolean) {
  return useQuery({
    queryKey: ["scan-console", projectId, scanId],
    queryFn: () => api.get<{ lines: string[] }>(`/api/projects/${enc(projectId)}/scans/${enc(scanId)}/console`, { lines: 300 }),
    refetchInterval: live ? 1500 : false,
  });
}

export function useCancelScan(projectId: string, scanId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: () => api.post<ScanJob>(`/api/projects/${enc(projectId)}/scans/${enc(scanId)}/cancel`),
    onSuccess: invalidate,
  });
}

export function useRetryScan(projectId: string, scanId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: () => api.post<ScanJob>(`/api/projects/${enc(projectId)}/scans/${enc(scanId)}/retry`, { confirmed: true }),
    onSuccess: invalidate,
  });
}

// ---------------------------------------------------------------- web scanner (Phase 05)

/** Live preview of the web scan profile for the start dialog (read-only). */
export function useWebScanProfile(projectId: string, params: ScanParams, enabled: boolean) {
  return useQuery({
    queryKey: ["web-profile", projectId, params],
    queryFn: () => api.get<WebProfilePreview>(`/api/projects/${enc(projectId)}/web-scan-profile`, params as Record<string, string | number | undefined>),
    enabled,
  });
}

/** Web scanner outputs (summary / coverage / pages); available once the job wrote them. */
export function useScanResult<T>(projectId: string, scanId: string, kind: "summary" | "repo_scan_summary" | "coverage" | "pages" | "changes" | "sbom" | "codeguard_summary" | "codeguard_findings" | "codeguard_api_inventory" | "codeguard_coverage", enabled: boolean) {
  return useQuery({
    queryKey: ["scan-result", projectId, scanId, kind],
    queryFn: () => api.get<T>(`/api/projects/${enc(projectId)}/scans/${enc(scanId)}/results/${kind}`),
    enabled,
    retry: false,
  });
}

// ---------------------------------------------------------------- attack surface (Phase 06)

export function useSurfaceProfile(projectId: string, params: Record<string, string | number | boolean | string[] | undefined>, enabled: boolean) {
  return useQuery({
    queryKey: ["surface-profile", projectId, params],
    queryFn: () => api.get<SurfaceProfilePreview>(`/api/projects/${enc(projectId)}/surface-scan-profile`, params),
    enabled,
  });
}

export function useSurface(projectId: string, query: Record<string, string | string[] | undefined>) {
  return useQuery({
    queryKey: ["surface", projectId, query],
    queryFn: () => api.get<SurfaceView>(`/api/projects/${enc(projectId)}/surface`, query),
  });
}

export function useSetCriticality(projectId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: ({ assetId, expectedRevision, criticality }: { assetId: string; expectedRevision: number; criticality: string | null }) =>
      request("PATCH", `/api/projects/${enc(projectId)}/assets/${enc(assetId)}`, { body: { expected_revision: expectedRevision, criticality } }),
    onSuccess: invalidate,
  });
}

export function useApproveAsset(projectId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: ({ assetId, expectedProjectRevision }: { assetId: string; expectedProjectRevision: number }) =>
      api.post(`/api/projects/${enc(projectId)}/assets/${enc(assetId)}/approve`, { expected_project_revision: expectedProjectRevision, confirmed: true }),
    onSuccess: invalidate,
  });
}

// ---------------------------------------------------------------- API security (Phase 07)

export function useApiSpecs(projectId: string) {
  return useQuery({ queryKey: ["api-specs", projectId], queryFn: () => api.get<ApiSpecSummary[]>(`/api/projects/${enc(projectId)}/api-specs`) });
}

export function useApiSpecDetail(projectId: string, importId: string | null) {
  return useQuery({
    queryKey: ["api-spec", projectId, importId],
    queryFn: () => api.get<ApiSpecDetail>(`/api/projects/${enc(projectId)}/api-specs/${enc(importId ?? "")}`),
    enabled: Boolean(importId),
  });
}

export function useUploadApiSpec(projectId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: async (file: File) => {
      const form = new FormData();
      form.append("file", file);
      const res = await fetch(`/api/projects/${enc(projectId)}/api-specs`, { method: "POST", body: form });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        const err = (body as { error?: { code?: string; message?: string } } | null)?.error;
        throw new ApiError(res.status, err?.code ?? "http_error", err?.message ?? `Upload failed (${res.status})`);
      }
      return body as ApiSpecDetail;
    },
    onSuccess: invalidate,
  });
}

export function useApiScanPlan(projectId: string, body: Record<string, unknown>, enabled: boolean) {
  return useQuery({
    queryKey: ["api-plan", projectId, body],
    queryFn: () => request<ApiScanPlan>("POST", `/api/projects/${enc(projectId)}/api-security-plan`, { body }),
    enabled,
  });
}

// ---------------------------------------------------------------- Import Center (Phase 08)

export function useImportFormats() {
  return useQuery({ queryKey: ["import-formats"], queryFn: () => api.get<ImportFormats>("/api/imports/formats") });
}

export function useImports(projectId: string) {
  return useQuery({ queryKey: ["imports", projectId], queryFn: () => api.get<ImportSummary[]>(`/api/projects/${enc(projectId)}/imports`) });
}

export function useImportDetail(projectId: string, importId: string | null) {
  return useQuery({
    queryKey: ["import", projectId, importId],
    queryFn: () => api.get<ImportDetail>(`/api/projects/${enc(projectId)}/imports/${enc(importId ?? "")}`),
    enabled: Boolean(importId),
  });
}

export function useUploadImport(projectId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: async (args: { file: File; sourceType?: string; optionsJson?: string }) => {
      const form = new FormData();
      form.append("file", args.file);
      if (args.sourceType) form.append("source_type", args.sourceType);
      if (args.optionsJson) form.append("options_json", args.optionsJson);
      const res = await fetch(`/api/projects/${enc(projectId)}/imports`, { method: "POST", body: form });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        const err = (body as { error?: { code?: string; message?: string } } | null)?.error;
        throw new ApiError(res.status, err?.code ?? "http_error", err?.message ?? `Upload failed (${res.status})`);
      }
      return body as ImportDetail;
    },
    onSuccess: invalidate,
  });
}

export function useCommitImport(projectId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: ({ importId, expectedRevision }: { importId: string; expectedRevision: number }) =>
      api.post<ImportCommitResponse>(`/api/projects/${enc(projectId)}/imports/${enc(importId)}/commit`, {
        confirmed: true, expected_revision: expectedRevision,
      }),
    onSuccess: invalidate,
  });
}

// ---------------------------------------------------------------- Reports & backup (Phase 10)

export function usePreviewReport(projectId: string) {
  return useMutation({
    mutationFn: (body: ReportFilterRequest) =>
      api.post<ReportPreviewResponse>(`/api/projects/${enc(projectId)}/reports/preview`, body),
  });
}

export function useGenerateReport(projectId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: ReportFilterRequest & { formats: ReportFormat[] }) =>
      api.post<ReportSummary>(`/api/projects/${enc(projectId)}/reports`, body),
    onSuccess: invalidate,
  });
}

export function useReports(projectId: string) {
  return useQuery({
    queryKey: ["reports", projectId],
    queryFn: () => api.get<ReportSummary[]>(`/api/projects/${enc(projectId)}/reports`),
    enabled: Boolean(projectId),
  });
}

const cgReportBase = (projectId: string, scanId: string) =>
  `/api/projects/${enc(projectId)}/scans/${enc(scanId)}/codeguard`;

export function useCodeGuardReportPreview(projectId: string, scanId: string) {
  return useMutation({
    mutationFn: (body: CodeGuardReportRequest) =>
      api.post<CodeGuardReportPreview>(`${cgReportBase(projectId, scanId)}/report/preview`, body),
  });
}

export function useGenerateCodeGuardReport(projectId: string, scanId: string) {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: CodeGuardReportRequest) =>
      api.post<ReportSummary>(`${cgReportBase(projectId, scanId)}/report`, body),
    onSuccess: invalidate,
  });
}

export function useCodeGuardReports(projectId: string, scanId: string) {
  return useQuery({
    queryKey: ["reports", projectId, "codeguard", scanId],
    queryFn: () => api.get<ReportSummary[]>(`${cgReportBase(projectId, scanId)}/reports`),
  });
}

export function reportDownloadUrl(projectId: string, reportId: string, fmt: ReportFormat): string {
  return `/api/projects/${enc(projectId)}/reports/${enc(reportId)}/download/${fmt}`;
}

export function exportUrl(projectId: string, kind: "findings" | "assets", fmt: "json" | "csv"): string {
  return `/api/projects/${enc(projectId)}/export/${kind}.${fmt}`;
}

export function backupExportUrl(projectId: string, includeEvidenceBlobs: boolean, includeSources = false): string {
  const sources = includeSources ? "&include_sources=true" : "";
  return `/api/projects/${enc(projectId)}/backup/export?include_evidence_blobs=${includeEvidenceBlobs}${sources}`;
}

async function _uploadMultipart<T>(url: string, file: File): Promise<T> {
  const form = new FormData();
  form.append("file", file);
  const res = await fetch(url, { method: "POST", body: form });
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    const err = (body as { error?: { code?: string; message?: string } } | null)?.error;
    throw new ApiError(res.status, err?.code ?? "http_error", err?.message ?? `Upload failed (${res.status})`);
  }
  return body as T;
}

export function useBackupPreview() {
  return useMutation({
    mutationFn: (file: File) => _uploadMultipart<BackupPreviewResponse>("/api/backup/preview", file),
  });
}

export function useBackupRestore() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: ({ file, confirmed, overwrite }: { file: File; confirmed: boolean; overwrite: boolean }) =>
      _uploadMultipart<RestoreResponse>(
        `/api/backup/restore?confirmed=${confirmed}&overwrite=${overwrite}`, file,
      ),
    onSuccess: invalidate,
  });
}

// ---------------------------------------------------------------- Settings & integrations (Phase 11)

export function useSettings() {
  return useQuery({ queryKey: ["settings"], queryFn: () => api.get<AppSettings>("/api/settings") });
}

export function useUpdateSettings() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: SettingsUpdateRequest) => api.patch<AppSettings>("/api/settings", body),
    onSuccess: invalidate,
  });
}

export function useIntegrations() {
  return useQuery({
    queryKey: ["integrations"],
    queryFn: () => api.get<IntegrationStatus[]>("/api/integrations"),
  });
}

export function useIntegrationSelftest() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (toolId: string) =>
      api.post<IntegrationStatus>(`/api/integrations/${enc(toolId)}/selftest`),
    onSuccess: invalidate,
  });
}

export function useCveCatalog() {
  return useQuery({
    queryKey: ["cve-catalog"],
    queryFn: () => api.get<CveCatalogMetadata | null>("/api/cve-catalog"),
  });
}

export function useImportCveCatalog() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (file: File) =>
      _uploadMultipart<CveCatalogMetadata>("/api/cve-catalog/import", file),
    onSuccess: invalidate,
  });
}

export function useDeleteCveCatalog() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: () => api.delete<void>("/api/cve-catalog"),
    onSuccess: invalidate,
  });
}


// ---------------------------------------------------------------- CodeGuard

export function useCodeGuardCatalog() {
  return useQuery({ queryKey: ["codeguard-catalog"], queryFn: () => api.get<CodeGuardCatalog>("/api/codeguard/engines") });
}

export function useCodeGuardRules(query: Record<string, string | undefined>) {
  return useQuery({ queryKey: ["codeguard-rules", query], queryFn: () => api.get<CodeGuardRuleList>("/api/codeguard/rules", query) });
}

export function useCodeGuardRule(ruleId: string | null) {
  return useQuery({
    queryKey: ["codeguard-rule", ruleId],
    queryFn: () => api.get<CodeGuardRule>(`/api/codeguard/rules/${enc(ruleId ?? "")}`),
    enabled: Boolean(ruleId),
  });
}

export function useRunRuleLab() {
  return useMutation({ mutationFn: (ruleId?: string) => api.post<RuleLabResult>("/api/codeguard/rules/lab", ruleId ? { rule_id: ruleId } : {}) });
}

export function useTestRule() {
  return useMutation({ mutationFn: (body: RuleTestRequest) => api.post<RuleTestResult>("/api/codeguard/rules/test", body) });
}

export function useCodeGuardCompare(projectId: string, base: string, head: string) {
  return useQuery({
    queryKey: ["codeguard-compare", projectId, base, head],
    queryFn: () => api.get<CodeGuardCompare>(`/api/projects/${enc(projectId)}/codeguard/compare`, { base, head }),
    enabled: Boolean(base && head && base !== head),
    retry: false,
  });
}

export function useCreateAndStartCodeGuardScan() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: async (args: { project: RepoScanProjectCreate; scan: StartScanRequest; archive?: File }) => {
      const project = await api.post<Project>("/api/projects", args.project);
      let scanRequest = args.scan;
      if (args.archive) {
        // The archive is extracted server-side as inert data; the scan then names it by id.
        const upload = await _uploadMultipart<SourceUpload>(`/api/projects/${enc(project.project_id)}/sources`, args.archive);
        scanRequest = { ...args.scan, parameters: { ...args.scan.parameters, upload_id: upload.upload_id } };
      }
      const scan = await api.post<ScanJob>(`/api/projects/${enc(project.project_id)}/scans`, scanRequest);
      return { project, scan };
    },
    onSuccess: invalidate,
  });
}


const CUSTOM_RULES = "/api/codeguard/custom-rules";

/** Custom-rule edits change what the rule browser, lab and future scans see. */
function useInvalidateRules() {
  const qc = useQueryClient();
  return () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: ["codeguard-custom-rules"] }),
      qc.invalidateQueries({ queryKey: ["codeguard-custom-rule"] }),
      qc.invalidateQueries({ queryKey: ["codeguard-rules"] }),
      qc.invalidateQueries({ queryKey: ["codeguard-rule"] }),
    ]);
}

export function useCustomRules() {
  return useQuery({ queryKey: ["codeguard-custom-rules"], queryFn: () => api.get<CustomRuleList>(CUSTOM_RULES) });
}

export function useCustomRule(ruleId: string | null) {
  return useQuery({
    queryKey: ["codeguard-custom-rule", ruleId],
    queryFn: () => api.get<CustomRuleDetail>(`${CUSTOM_RULES}/${enc(ruleId ?? "")}`),
    enabled: Boolean(ruleId),
  });
}

export function useSaveCustomRule() {
  const invalidate = useInvalidateRules();
  return useMutation({
    mutationFn: (args: { definition: CustomRuleDefinition; enabled: boolean; note: string; expectedRevision?: number }) =>
      request<CustomRuleSummary>("PUT", `${CUSTOM_RULES}/${enc(args.definition.id)}`, {
        body: { definition: args.definition, enabled: args.enabled, note: args.note, expected_revision: args.expectedRevision },
      }),
    onSuccess: invalidate,
  });
}

export function useValidateCustomRule() {
  return useMutation({
    mutationFn: (definition: CustomRuleDefinition) => api.post<CustomRuleValidation>(`${CUSTOM_RULES}/validate`, { definition }),
  });
}

export function useSetCustomRuleEnabled() {
  const invalidate = useInvalidateRules();
  return useMutation({
    mutationFn: (args: { id: string; enabled: boolean; expectedRevision?: number }) =>
      api.post<CustomRuleSummary>(`${CUSTOM_RULES}/${enc(args.id)}/enabled`, { enabled: args.enabled, expected_revision: args.expectedRevision }),
    onSuccess: invalidate,
  });
}

export function useRollbackCustomRule() {
  const invalidate = useInvalidateRules();
  return useMutation({
    mutationFn: (args: { id: string; version: number; expectedRevision?: number }) =>
      api.post<CustomRuleSummary>(`${CUSTOM_RULES}/${enc(args.id)}/rollback`, { version: args.version, expected_revision: args.expectedRevision }),
    onSuccess: invalidate,
  });
}

export function useDeleteCustomRule() {
  const invalidate = useInvalidateRules();
  return useMutation({
    mutationFn: (args: { id: string; expectedRevision?: number }) =>
      api.delete<{ revision: number; deleted: string }>(`${CUSTOM_RULES}/${enc(args.id)}`, { expected_revision: args.expectedRevision }),
    onSuccess: invalidate,
  });
}

export function useImportCustomRules() {
  const invalidate = useInvalidateRules();
  return useMutation({
    mutationFn: (args: { rules: CustomRuleDefinition[]; replace: boolean; expectedRevision?: number }) =>
      api.post<{ revision: number; imported: CustomRuleSummary[] }>(`${CUSTOM_RULES}/import`, {
        rules: args.rules, replace: args.replace, expected_revision: args.expectedRevision,
      }),
    onSuccess: invalidate,
  });
}

export function fetchCustomRuleExport() {
  return api.get<CustomRuleExport>(`${CUSTOM_RULES}/export`);
}
