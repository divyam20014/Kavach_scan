import { createTheme, MantineProvider } from "@mantine/core";
import { Notifications } from "@mantine/notifications";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Navigate, Route, Routes, useParams } from "react-router-dom";
import { ApiError } from "./api/client";
import { TYPE, Z } from "./theme/tokens";
import { AppLayout } from "./layouts/AppLayout";
import { DashboardPage } from "./pages/DashboardPage";
import { lazyPage } from "./lib/lazyPage";

// Every page except the landing dashboard is split into its own chunk and fetched on first
// visit (or earlier, when the user hovers its navigation link -- see `preloadRoute`). The
// initial download is the shell + dashboard instead of the whole application.
const ProjectDetailPage = lazyPage(() => import("./pages/ProjectDetailPage"), "ProjectDetailPage");
const ProjectsPage = lazyPage(() => import("./pages/ProjectsPage"), "ProjectsPage");
const ScanDetailPage = lazyPage(() => import("./pages/ScanDetailPage"), "ScanDetailPage");
const SurfacePage = lazyPage(() => import("./pages/SurfacePage"), "SurfacePage");
const ApiSpecPage = lazyPage(() => import("./pages/ApiSpecPage"), "ApiSpecPage");
const FindingDetailPage = lazyPage(() => import("./pages/FindingDetailPage"), "FindingDetailPage");
const FindingsWorkbenchPage = lazyPage(() => import("./pages/FindingsWorkbenchPage"), "FindingsWorkbenchPage");
const ImportsPage = lazyPage(() => import("./pages/ImportsPage"), "ImportsPage");
const IntegrationsPage = lazyPage(() => import("./pages/IntegrationsPage"), "IntegrationsPage");
const ProjectWizardPage = lazyPage(() => import("./pages/ProjectWizardPage"), "ProjectWizardPage");
const ReportBuilderPage = lazyPage(() => import("./pages/ReportBuilderPage"), "ReportBuilderPage");
const CodeGuardPage = lazyPage(() => import("./pages/CodeGuardPage"), "CodeGuardPage");
const CodeGuardRulesPage = lazyPage(() => import("./pages/CodeGuardRulesPage"), "CodeGuardRulesPage");
const AssetsPage = lazyPage(() => import("./pages/RecordPages"), "AssetsPage");
const ScansPage = lazyPage(() => import("./pages/RecordPages"), "ScansPage");
const AuditPage = lazyPage(() => import("./pages/SystemPages"), "AuditPage");
const HelpPage = lazyPage(() => import("./pages/SystemPages"), "HelpPage");
const NotFoundPage = lazyPage(() => import("./pages/SystemPages"), "NotFoundPage");
const SettingsPage = lazyPage(() => import("./pages/SystemPages"), "SettingsPage");

/** The per-project CodeGuard dashboard now lives on the project page ("Code analysis" tab). */
function CodeGuardIntelligenceRedirect() {
  const { projectId = "" } = useParams();
  return <Navigate to={`/projects/${projectId}?tab=code`} replace />;
}

export const theme = createTheme({
  primaryColor: "blue",
  defaultRadius: "md",
  fontFamily: "Inter, system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif",
  fontFamilyMonospace: "ui-monospace, 'Cascadia Code', Consolas, monospace",
  focusRing: "always",
  // Type scale and spacing come from `theme/tokens.ts` so pages never pick their own sizes.
  fontSizes: { xs: TYPE.caption, sm: TYPE.small, md: TYPE.body, lg: TYPE.lead, xl: TYPE.h3 },
  spacing: { xs: "0.5rem", sm: "0.75rem", md: "1rem", lg: "1.5rem", xl: "2rem" },
  headings: {
    fontWeight: "650",
    sizes: {
      h1: { fontSize: TYPE.h1, lineHeight: "1.25" },
      h2: { fontSize: TYPE.h2, lineHeight: "1.3" },
      h3: { fontSize: TYPE.h3, lineHeight: "1.35" },
      h4: { fontSize: TYPE.h4, lineHeight: "1.4" },
      h5: { fontSize: TYPE.body, lineHeight: "1.4" },
      h6: { fontSize: TYPE.small, lineHeight: "1.4" },
    },
  },
  // Standardised components: every button, badge, card, table and field in the app starts
  // from these defaults instead of each page choosing its own look.
  components: {
    Button: { defaultProps: { fw: 600 } },
    ActionIcon: { defaultProps: { variant: "subtle" } },
    Badge: { defaultProps: { variant: "light", radius: "sm", fw: 600, tt: "none" } },
    Card: { defaultProps: { shadow: "xs", withBorder: true, padding: "md" } },
    Alert: { defaultProps: { radius: "md" } },
    Table: { defaultProps: { verticalSpacing: "xs", highlightOnHover: true } },
    Tabs: { defaultProps: { keepMounted: false } },
    TextInput: { defaultProps: { size: "sm" } },
    Select: { defaultProps: { size: "sm" } },
    Textarea: { defaultProps: { size: "sm" } },
    Tooltip: { defaultProps: { openDelay: 200, withArrow: true } },
  },
});

export function makeQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        // Never retry client errors (4xx); retry transient failures once.
        retry: (count, error) => !(error instanceof ApiError && error.status >= 400 && error.status < 500) && count < 1,
        refetchOnWindowFocus: false,
        // Data seen in the last 20 s is shown instantly on navigation instead of being
        // refetched (and spinner-flashed) every time a page remounts; mutations invalidate
        // their own keys, and live views (scans, jobs) poll with their own refetchInterval.
        staleTime: 20_000,
        gcTime: 10 * 60_000,
      },
    },
  });
}

export function Providers({ children, client }: { children: ReactNode; client: QueryClient }) {
  return (
    <QueryClientProvider client={client}>
      <MantineProvider theme={theme} defaultColorScheme="light">
        <Notifications position="top-right" zIndex={Z.toast} limit={4} />
        {children}
      </MantineProvider>
    </QueryClientProvider>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route index element={<DashboardPage />} />
        <Route path="projects" element={<ProjectsPage />} />
        <Route path="projects/new" element={<ProjectWizardPage />} />
        <Route path="codeguard" element={<CodeGuardPage />} />
        <Route path="codeguard/rules" element={<CodeGuardRulesPage />} />
        <Route path="codeguard/intelligence/:projectId" element={<CodeGuardIntelligenceRedirect />} />
        <Route path="projects/:projectId" element={<ProjectDetailPage />} />
        <Route path="projects/:projectId/edit" element={<ProjectWizardPage />} />
        <Route path="projects/:projectId/scans/:scanId" element={<ScanDetailPage />} />
        <Route path="projects/:projectId/surface" element={<SurfacePage />} />
        <Route path="projects/:projectId/api-specs" element={<ApiSpecPage />} />
        <Route path="projects/:projectId/imports" element={<ImportsPage />} />
        <Route path="projects/:projectId/reports" element={<ReportBuilderPage />} />
        <Route path="projects/:projectId/findings/:findingId" element={<FindingDetailPage />} />
        <Route path="findings" element={<FindingsWorkbenchPage />} />
        <Route path="assets" element={<AssetsPage />} />
        <Route path="scans" element={<ScansPage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="integrations" element={<IntegrationsPage />} />
        <Route path="help" element={<HelpPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
