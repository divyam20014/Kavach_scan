import { Alert, Badge, Group, List, NumberInput, Select, SimpleGrid, Stack, Switch, Table, Text, TextInput, Textarea, Title } from "@mantine/core";
import type { ScanParams, WebProfilePreview, WebScanProfile } from "../api/types";
import { AdvancedOptions } from "./AdvancedOptions";
import { humanize } from "../lib/format";

export interface WebOptions {
  checklist: boolean;
  checklist_write_methods: boolean;
  checklist_api_urls: string;
  checklist_private_urls: string;
  checklist_admin_urls: string;
  checklist_user_a_ref: string;
  checklist_user_b_ref: string;
  checklist_user_b_url: string;
  checklist_api_methods: string;
  checklist_rate_limits: boolean;
  checklist_rate_api_url: string;
  checklist_login_url: string;
  checklist_login_body: string;
  checklist_ip_access: "" | "allowed" | "denied";
  checklist_upload_url: string;
  checklist_upload_field: string;
  checklist_upload_max_mb: number | "";
  respect_robots: boolean;
  tls_verify: boolean;
  check_cors: boolean;
  run_tls_tool: boolean;
  max_pages: number | "";
  max_depth: number | "";
  seed_paths: string;
  auth_scheme: "none" | "bearer" | "header" | "cookie" | "basic" | "form";
  auth_header_name: string;
  auth_secret_ref: string;
  auth_login_url: string;
  auth_username_ref: string;
  auth_password_ref: string;
}

export const DEFAULT_WEB_OPTIONS: WebOptions = {
  checklist: false,
  checklist_write_methods: false,
  checklist_api_urls: "",
  checklist_private_urls: "",
  checklist_admin_urls: "",
  checklist_user_a_ref: "",
  checklist_user_b_ref: "",
  checklist_user_b_url: "",
  checklist_api_methods: "",
  checklist_rate_limits: false,
  checklist_rate_api_url: "",
  checklist_login_url: "",
  checklist_login_body: "",
  checklist_ip_access: "",
  checklist_upload_url: "",
  checklist_upload_field: "",
  checklist_upload_max_mb: "",
  respect_robots: true,
  tls_verify: true,
  check_cors: true,
  run_tls_tool: true,
  max_pages: "",
  max_depth: "",
  seed_paths: "",
  auth_scheme: "none",
  auth_header_name: "Authorization",
  auth_secret_ref: "",
  auth_login_url: "/login",
  auth_username_ref: "",
  auth_password_ref: "",
};

const CHECKLIST_TEXT_OPTIONS = [
  "checklist_api_urls", "checklist_private_urls", "checklist_admin_urls", "checklist_user_a_ref",
  "checklist_user_b_ref", "checklist_user_b_url", "checklist_api_methods",
  "checklist_rate_api_url", "checklist_login_url", "checklist_login_body", "checklist_ip_access",
  "checklist_upload_url", "checklist_upload_field",
] as const;

/** Start-request parameters: only values that differ from defaults are sent. */
export function webParams(o: WebOptions): ScanParams {
  const p: ScanParams = {};
  if (o.checklist) p.checklist = true;
  if (o.checklist && o.checklist_write_methods) p.checklist_write_methods = true;
  if (o.checklist) {
    CHECKLIST_TEXT_OPTIONS.forEach((k) => {
      if (o[k].trim()) p[k] = o[k].trim();
    });
    if (o.checklist_rate_limits) p.checklist_rate_limits = true;
    if (o.checklist_upload_max_mb !== "") p.checklist_upload_max_mb = o.checklist_upload_max_mb;
  }
  (["respect_robots", "tls_verify", "check_cors", "run_tls_tool"] as const).forEach((k) => {
    if (!o[k]) p[k] = false;
  });
  if (o.max_pages !== "") p.max_pages = o.max_pages;
  if (o.max_depth !== "") p.max_depth = o.max_depth;
  if (o.seed_paths.trim()) p.seed_paths = o.seed_paths.trim();
  if (o.auth_scheme !== "none") {
    p.auth_scheme = o.auth_scheme;
    if (o.auth_scheme === "form") {
      p.auth_login_url = o.auth_login_url.trim();
      p.auth_username_ref = o.auth_username_ref.trim();
      p.auth_password_ref = o.auth_password_ref.trim();
      return p;
    }
    if (o.auth_header_name.trim() && o.auth_header_name.trim() !== "Authorization") {
      p.auth_header_name = o.auth_header_name.trim();
    }
    if (o.auth_secret_ref.trim()) p.auth_secret_ref = o.auth_secret_ref.trim();
  }
  return p;
}

export function WebScanOptions({ value, onChange, limits }: { value: WebOptions; onChange: (v: WebOptions) => void; limits: { pages: number; depth: number } }) {
  const set = <K extends keyof WebOptions>(k: K, v: WebOptions[K]) => onChange({ ...value, [k]: v });
  return (
    <Stack gap="xs" aria-label="Web scan options" role="group">
      <Switch
        label="Security inspection checklist (82 points)"
        description="Fills in the sign-off checklist. Sends extra requests: sensitive paths (/.env, /.git/config, backups, …), TRACE, a CORS preflight, an unknown Host name and weak-cipher handshakes. Also downloads the site's scripts and opens the first page in a headless browser."
        checked={value.checklist}
        onChange={(e) => set("checklist", e.currentTarget.checked)}
      />
      {value.checklist && (
        <Switch
          ml="xl"
          label="Also test POST, PUT and DELETE"
          description="Sends each with an empty body to a random path that does not exist, to see whether it is refused. Use against UAT unless you know how production handles them."
          checked={value.checklist_write_methods}
          onChange={(e) => set("checklist_write_methods", e.currentTarget.checked)}
        />
      )}
      {value.checklist && (
        <details style={{ marginLeft: "var(--mantine-spacing-xl)" }}>
          <summary><Text span size="sm" fw={500}>API and access checks (optional)</Text></summary>
          <Stack gap="xs" mt="xs">
            <Text size="xs" c="dimmed">
              Only the URLs you enter here are requested, with GET and OPTIONS. They must be in the project's scope. Anything left empty shows as Pending in the checklist.
            </Text>
            <Textarea label="API URLs that should require a login" description="One per line. Tried with no login and with a made-up token. A URL with a query (?id=42) is also tried with invalid values." autosize minRows={2}
              value={value.checklist_api_urls} onChange={(e) => set("checklist_api_urls", e.currentTarget.value)} placeholder="https://uat.example.com/api/orders?page=1" />
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
              <TextInput label="User A login" description="Environment variable holding one header line, e.g. Authorization: Bearer …" value={value.checklist_user_a_ref}
                onChange={(e) => set("checklist_user_a_ref", e.currentTarget.value)} placeholder="env:VAPT_USER_A" />
              <TextInput label="User B login" description="A second, ordinary user, in the same format" value={value.checklist_user_b_ref}
                onChange={(e) => set("checklist_user_b_ref", e.currentTarget.value)} placeholder="env:VAPT_USER_B" />
            </SimpleGrid>
            <Textarea label="Records that belong to user A" description="One URL per line. User B must not be able to read them (IDOR)." autosize minRows={2}
              value={value.checklist_private_urls} onChange={(e) => set("checklist_private_urls", e.currentTarget.value)} placeholder="https://uat.example.com/api/orders/1001" />
            <Textarea label="URLs only user A's role may open" description="One per line, e.g. admin endpoints. User B must be refused (roles)." autosize minRows={2}
              value={value.checklist_admin_urls} onChange={(e) => set("checklist_admin_urls", e.currentTarget.value)} placeholder="https://uat.example.com/api/admin/users" />
            <TextInput label="A URL user B can open" description="Proves user B's login works, so that a refusal above means something." value={value.checklist_user_b_url}
              onChange={(e) => set("checklist_user_b_url", e.currentTarget.value)} placeholder="https://uat.example.com/api/me" />
            <Textarea label="Methods each endpoint should allow" description="One per line: methods, a space, the URL. Read with OPTIONS; PUT and DELETE are not sent." autosize minRows={2}
              value={value.checklist_api_methods} onChange={(e) => set("checklist_api_methods", e.currentTarget.value)} placeholder="GET,POST https://uat.example.com/api/orders" />
          </Stack>
        </details>
      )}
      {value.checklist && (
        <details style={{ marginLeft: "var(--mantine-spacing-xl)" }}>
          <summary><Text span size="sm" fw={500}>Rate limits, login, IP and upload (optional, UAT)</Text></summary>
          <Stack gap="xs" mt="xs">
            <Text size="xs" c="dimmed">
              These can affect the target. Each one runs only if you turn it on or fill it in. Use a UAT environment.
            </Text>
            <Switch label="Test rate limits" description="Sends up to 130 requests in short bursts, faster than the project's request rate, and stops at the first 429 or 503."
              checked={value.checklist_rate_limits} onChange={(e) => set("checklist_rate_limits", e.currentTarget.checked)} />
            {value.checklist_rate_limits && (
              <TextInput label="API URL for the rate-limit test" description="A GET endpoint. The first target is used for the frontend limit." value={value.checklist_rate_api_url}
                onChange={(e) => set("checklist_rate_api_url", e.currentTarget.value)} placeholder="https://uat.example.com/api/health" />
            )}
            <TextInput label="Login endpoint" description="12 sign-ins with a random wrong password. This can lock the account, so use a throwaway one." value={value.checklist_login_url}
              onChange={(e) => set("checklist_login_url", e.currentTarget.value)} placeholder="https://uat.example.com/api/login" />
            <TextInput label="Login request body" description="JSON or form data, with {password} where the password goes. Do not type a real password." value={value.checklist_login_body}
              onChange={(e) => set("checklist_login_body", e.currentTarget.value)} placeholder='{"email":"throwaway@example.com","password":"{password}"}' />
            <Select label="IP restriction" description="What should happen when this machine opens the first target?"
              data={[
                { value: "", label: "Do not test" },
                { value: "allowed", label: "This machine should be allowed" },
                { value: "denied", label: "This machine should be blocked" },
              ]}
              value={value.checklist_ip_access} onChange={(v) => set("checklist_ip_access", (v ?? "") as WebOptions["checklist_ip_access"])} allowDeselect={false} />
            <TextInput label="Upload endpoint" description="Uploads a few small text files as user A, including one named .php. Files the server accepts stay there." value={value.checklist_upload_url}
              onChange={(e) => set("checklist_upload_url", e.currentTarget.value)} placeholder="https://uat.example.com/api/files" />
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
              <TextInput label="Upload form field" value={value.checklist_upload_field}
                onChange={(e) => set("checklist_upload_field", e.currentTarget.value)} placeholder="file" />
              <NumberInput label="Upload size limit (MB)" description="One file slightly over this is sent" min={0} max={25} allowDecimal={false} value={value.checklist_upload_max_mb}
                onChange={(v) => set("checklist_upload_max_mb", typeof v === "number" ? v : "")} placeholder="5" />
            </SimpleGrid>
          </Stack>
        </details>
      )}
      <AdvancedOptions>
        <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
          <Switch label="Respect robots.txt while crawling" checked={value.respect_robots} onChange={(e) => set("respect_robots", e.currentTarget.checked)} />
          <Switch label="Verify TLS certificates while crawling" checked={value.tls_verify} onChange={(e) => set("tls_verify", e.currentTarget.checked)} />
          <Switch label="CORS check (1 request per origin)" checked={value.check_cors} onChange={(e) => set("check_cors", e.currentTarget.checked)} />
          <Switch label="Probe TLS protocol support (built-in, no external tool)" checked={value.run_tls_tool} onChange={(e) => set("run_tls_tool", e.currentTarget.checked)} />
          <NumberInput label={`Max pages (project limit ${limits.pages})`} min={1} max={limits.pages} value={value.max_pages} allowDecimal={false}
            onChange={(v) => set("max_pages", typeof v === "number" ? v : "")} placeholder={String(limits.pages)} />
          <NumberInput label={`Max depth (project limit ${limits.depth})`} min={0} max={limits.depth} value={value.max_depth} allowDecimal={false}
            onChange={(v) => set("max_depth", typeof v === "number" ? v : "")} placeholder={String(limits.depth)} />
        </SimpleGrid>
        <TextInput label="Extra start paths (comma separated, e.g. /app/, /docs/)" value={value.seed_paths} onChange={(e) => set("seed_paths", e.currentTarget.value)} />
        <Select
          label="Authenticated crawling"
          description="Crawl with a session credential already obtained outside this app. Form login signs in once through the target's own login form with the account you name; it never guesses credentials. The secret is never typed here either — only the environment alias it's stored under."
          data={[
            { value: "none", label: "None (unauthenticated)" },
            { value: "bearer", label: "Bearer token" },
            { value: "header", label: "Custom header" },
            { value: "cookie", label: "Session cookie" },
            { value: "basic", label: "HTTP Basic" },
            { value: "form", label: "Form login (username and password)" },
          ]}
          value={value.auth_scheme}
          onChange={(v) => v && set("auth_scheme", v as WebOptions["auth_scheme"])}
          allowDeselect={false}
        />
        {value.auth_scheme === "form" && (
          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="xs">
            <TextInput label="Login page" description="A path such as /login (must be in scope)" value={value.auth_login_url}
              onChange={(e) => set("auth_login_url", e.currentTarget.value)} placeholder="/login" />
            <TextInput label="Username environment alias" value={value.auth_username_ref}
              onChange={(e) => set("auth_username_ref", e.currentTarget.value)} placeholder="env:VAPT_APP_USER" />
            <TextInput label="Password environment alias" value={value.auth_password_ref}
              onChange={(e) => set("auth_password_ref", e.currentTarget.value)} placeholder="env:VAPT_APP_PASSWORD" />
          </SimpleGrid>
        )}
        {value.auth_scheme !== "none" && value.auth_scheme !== "form" && (
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
            {value.auth_scheme !== "basic" && (
              <TextInput
                label={value.auth_scheme === "cookie" ? "Cookie name" : "Header name"}
                value={value.auth_header_name}
                onChange={(e) => set("auth_header_name", e.currentTarget.value)}
                placeholder="Authorization"
              />
            )}
            <TextInput
              label="Credential environment alias"
              description="e.g. env:VAPT_SESSION_TOKEN — the backend's own env var, never the secret value"
              value={value.auth_secret_ref}
              onChange={(e) => set("auth_secret_ref", e.currentTarget.value)}
              placeholder="env:VAPT_SESSION_TOKEN"
            />
          </SimpleGrid>
        )}
      </AdvancedOptions>
    </Stack>
  );
}

export function WebProfileSummary({ preview }: { preview: WebProfilePreview }) {
  const { profile, problems } = preview;
  return (
    <Stack gap="xs">
      {problems.length > 0 && (
        <Alert color="red" title="These options are not valid" role="alert">
          {problems.map((p) => <Text size="sm" key={p}>✕ {p}</Text>)}
        </Alert>
      )}
      <ProfileView profile={profile} />
    </Stack>
  );
}

export function ProfileView({ profile }: { profile: WebScanProfile }) {
  const enabled = profile.checks.filter((c) => c.enabled);
  const disabled = profile.checks.filter((c) => !c.enabled);
  const b = profile.budgets;
  return (
    <Stack gap="xs" aria-label="Web scan profile details">
      <Group gap="xs">
        <Badge color={profile.safe_mode ? "green" : "red"} variant="light">{profile.safe_mode ? "Safe mode: on" : "Safe mode: off"}</Badge>
        <Badge variant="outline">Rule catalog {profile.catalog_version}</Badge>
        <Badge variant="outline">
          Authentication: {profile.auth_scheme === "none" ? "none (unauthenticated)" : `${profile.auth_scheme} (${profile.auth_header_name})`}
        </Badge>
        <Badge variant="outline">robots.txt {profile.respect_robots ? "respected" : "ignored"}</Badge>
        <Badge variant="outline">TLS verify {profile.tls_verify ? "on" : "off"}</Badge>
      </Group>
      <Text size="sm">
        Budgets: {b.max_pages} pages · depth {b.max_depth} · {b.requests_per_second} req/s · concurrency {b.max_concurrency} ·{" "}
        {b.max_requests_per_target} requests per target · {Math.round(b.max_duration_seconds / 60)} min · {Math.round(b.max_response_bytes / 1024)} KB per response ·{" "}
        {b.max_redirects} redirects
      </Text>
      <SimpleGrid cols={{ base: 1, md: 2 }} spacing="sm">
        <div>
          <Title order={3} size="h6">Enabled checks ({enabled.length})</Title>
          <Table aria-label="Enabled checks">
            <Table.Tbody>
              {enabled.map((c) => (
                <Table.Tr key={c.group}>
                  <Table.Td>✓ {c.label}</Table.Td>
                  <Table.Td><Badge size="xs" variant="outline">{humanize(c.kind)}</Badge></Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
        <div>
          <Title order={3} size="h6">Disabled / not run ({disabled.length})</Title>
          <Table aria-label="Disabled checks">
            <Table.Tbody>
              {disabled.map((c) => (
                <Table.Tr key={c.group}>
                  <Table.Td>✕ {c.label}<Text size="xs" c="dimmed">{c.reason}</Text></Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      </SimpleGrid>
      {profile.limitations.length > 0 && (
        <details>
          <summary><Text span size="sm">Limitations ({profile.limitations.length})</Text></summary>
          <List size="sm">{profile.limitations.map((l) => <List.Item key={l}>{l}</List.Item>)}</List>
        </details>
      )}
    </Stack>
  );
}
