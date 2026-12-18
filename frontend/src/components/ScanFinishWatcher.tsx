import { Anchor, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client";
import type { Page, ScanJob, ScanState } from "../api/types";
import { humanize } from "../lib/format";
import { newlyFinished } from "../lib/scanFinish";
import { scanLabel } from "./RecordLabels";

const POLL_MS = 5000;
const TITLE_MS = 8000;

/** Watches recent scans from anywhere in the app: a toast, and a mark in the browser tab. */
export function ScanFinishWatcher() {
  const scans = useQuery({
    queryKey: ["scan-finish-watch"],
    queryFn: () => api.get<Page<ScanJob>>("/api/scans", { sort: "updated_at", order: "desc", limit: 30 }),
    refetchInterval: POLL_MS,
    refetchIntervalInBackground: true,
    retry: false,
  });
  const states = useRef<Map<string, ScanState> | null>(null);
  const since = useRef(Date.now());
  const restore = useRef<(() => void) | null>(null);
  const navigate = useNavigate();
  const go = useRef(navigate);
  useEffect(() => {
    go.current = navigate;
  }, [navigate]);

  useEffect(() => {
    const items = scans.data?.items;
    if (!items) return;
    const finished = states.current ? newlyFinished(states.current, items, since.current) : [];
    states.current = new Map(items.map((s) => [s.scan_id, s.state]));
    for (const s of finished) {
      const ok = s.state === "completed";
      notifications.show({
        color: ok ? "green" : s.state === "completed_with_warnings" ? "yellow" : "red",
        // Outcome is also an icon, not colour alone.
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d={ok ? "m5 12.5 4.5 4.5L19 7.5" : s.state === "completed_with_warnings" ? "M12 6v8M12 18v.1" : "M6 6l12 12M18 6 6 18"} stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        ),
        title: `${scanLabel(s)}: ${humanize(s.state).toLowerCase()}`,
        message: (
          <Text size="sm">
            {/* Toasts render outside the router, so this cannot be a <Link>. */}
            <Anchor size="sm" href={`/projects/${s.project_id}/scans/${s.scan_id}`}
              onClick={(e) => {
                e.preventDefault();
                go.current(`/projects/${s.project_id}/scans/${s.scan_id}`);
              }}>
              View the scan
            </Anchor>
          </Text>
        ),
        autoClose: 10000,
      });
    }
    if (finished.length === 0) return;
    restore.current?.();
    const original = document.title;
    document.title = `(${finished.length}) Scan finished · ${original}`;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const reset = () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
      document.title = original;
      restore.current = null;
    };
    // In a background tab the mark stays until the tab is looked at.
    const onVisible = () => {
      if (!document.hidden) timer = setTimeout(reset, TITLE_MS);
    };
    document.addEventListener("visibilitychange", onVisible);
    onVisible();
    restore.current = reset;
  }, [scans.data]);

  useEffect(() => () => restore.current?.(), []);
  return null;
}
