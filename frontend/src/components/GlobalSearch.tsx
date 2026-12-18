import { Anchor, Button, Modal, Skeleton, Stack, Text, TextInput } from "@mantine/core";
import { useDebouncedValue, useMediaQuery } from "@mantine/hooks";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { Asset, FindingListItem, Page, ProjectOverview } from "../api/types";
import { humanize } from "../lib/format";

const SHOWN = 6;

function Section({ title, children }: { title: string; children: ReactNode[] }) {
  if (children.length === 0) return null;
  return (
    <section aria-label={title}>
      <Text size="xs" fw={700} c="dimmed" tt="uppercase" mb={4}>{title}</Text>
      <Stack gap={2}>{children}</Stack>
    </section>
  );
}

function Hit({ to, label, detail, onGo }: { to: string; label: string; detail?: string; onGo: () => void }) {
  return (
    <Anchor component={Link} to={to} onClick={onGo} underline="never" c="inherit" className="kv-search-hit">
      <Text size="sm" fw={500} style={{ wordBreak: "break-word" }}>{label}</Text>
      {detail && <Text size="xs" c="dimmed" style={{ wordBreak: "break-all" }}>{detail}</Text>}
    </Anchor>
  );
}

function Results({ term, onGo }: { term: string; onGo: () => void }) {
  const projects = useQuery({
    queryKey: ["search", "projects", term],
    queryFn: () => api.get<Page<ProjectOverview>>("/api/projects", { q: term, limit: SHOWN }),
  });
  const findings = useQuery({
    queryKey: ["search", "findings", term],
    queryFn: () => api.get<Page<FindingListItem>>("/api/findings", { q: term, sort: "risk_score", order: "desc", limit: SHOWN }),
  });
  const assets = useQuery({
    queryKey: ["search", "assets"],
    queryFn: () => api.get<Page<Asset>>("/api/assets", { sort: "last_seen", order: "desc", limit: 200 }),
    staleTime: 30_000,
  });
  const needle = term.toLowerCase();
  const hosts = (assets.data?.items ?? []).filter((a) => a.locator.toLowerCase().includes(needle)).slice(0, SHOWN);
  const pending = projects.isPending || findings.isPending || assets.isPending;
  const failed = projects.isError || findings.isError || assets.isError;
  const empty = !projects.data?.items.length && !findings.data?.items.length && hosts.length === 0;
  return (
    <Stack gap="md" mt="md" aria-live="polite">
      <Section title="Projects">
        {(projects.data?.items ?? []).map((o) => (
          <Hit key={o.project.project_id} to={`/projects/${o.project.project_id}`} label={o.project.name} detail={o.project.client_name} onGo={onGo} />
        ))}
      </Section>
      <Section title="Findings">
        {(findings.data?.items ?? []).map(({ finding: f }) => (
          <Hit key={f.finding_id} to={`/projects/${f.project_id}/findings/${f.finding_id}`} label={f.title} detail={`${humanize(f.severity)}${f.url ? ` · ${f.url}` : ""}`} onGo={onGo} />
        ))}
      </Section>
      <Section title="Hosts and assets">
        {hosts.map((a) => (
          <Hit key={a.asset_id} to={`/projects/${a.project_id}?tab=assets`} label={a.locator} detail={humanize(a.asset_type)} onGo={onGo} />
        ))}
      </Section>
      {!pending && failed && <Text size="sm" c="red.7" role="alert">Some results could not be loaded. Check the connection and try again.</Text>}
      {!pending && !failed && empty && <Text size="sm" c="dimmed">Nothing matches “{term}”.</Text>}
      {pending && <Stack gap={6} aria-label="Searching" role="status"><Skeleton height={14} width="60%" /><Skeleton height={14} width="80%" /><Skeleton height={14} width="45%" /></Stack>}
    </Stack>
  );
}

/** Search across projects, findings (including rule ids and CVE references) and assets. */
export function GlobalSearch() {
  const [opened, setOpened] = useState(false);
  const [text, setText] = useState("");
  const [term] = useDebouncedValue(text.trim(), 250);
  // Full-screen sheet on phones so results never sit under the on-screen keyboard.
  const phone = useMediaQuery("(max-width: 30em)");
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpened(true);
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);
  const close = () => {
    setOpened(false);
    setText("");
  };
  return (
    <>
      <Button size="xs" variant="default" onClick={() => setOpened(true)} aria-label="Search" aria-keyshortcuts="Control+K">
        Search<Text span size="xs" c="dimmed" ml={8} visibleFrom="md" aria-hidden="true">Ctrl K</Text>
      </Button>
      <Modal opened={opened} onClose={close} title="Search" size="lg" fullScreen={phone} returnFocus>
        <TextInput aria-label="Search projects, findings, hosts and CVEs" placeholder="Project, finding, host or CVE id…"
          value={text} onChange={(e) => setText(e.currentTarget.value)} data-autofocus autoComplete="off" enterKeyHint="search" />
        {term.length >= 2 ? <Results term={term} onGo={close} /> : <Text size="sm" c="dimmed" mt="md">Type at least two characters.</Text>}
      </Modal>
    </>
  );
}
