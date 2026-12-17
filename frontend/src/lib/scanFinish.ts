import type { ScanJob, ScanState } from "../api/types";

const FINISHED: ReadonlySet<ScanState> = new Set<ScanState>([
  "completed", "completed_with_warnings", "failed", "cancelled", "interrupted", "blocked_scope", "expired_authorization",
]);

/** Scans that reached a final state between two polls. A scan first seen already finished
 * counts only if it finished after `since`, so opening the app does not replay history. */
export function newlyFinished(previous: Map<string, ScanState>, scans: ScanJob[], since: number): ScanJob[] {
  return scans.filter((s) => {
    if (!FINISHED.has(s.state)) return false;
    const before = previous.get(s.scan_id);
    if (before !== undefined) return !FINISHED.has(before);
    return s.finished_at != null && Date.parse(s.finished_at) > since;
  });
}
