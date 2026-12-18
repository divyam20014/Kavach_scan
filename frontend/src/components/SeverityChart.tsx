import { SimpleGrid, Stack, Text } from "@mantine/core";
import { SEVERITY_ORDER, SEVERITY_TOKENS, severityToken } from "../theme/tokens";

/** Severity visualisations shared by the dashboard, scan results and finding lists, so a
 * Critical is the same colour and shape everywhere. All are decorative duplicates of data
 * that is also present as text/tables, so the graphics are hidden from assistive tech. */

type Counts = Record<string, number | undefined>;

const GLYPH: Record<string, JSX.Element> = {
  critical: <path d="M6 1 11 6 6 11 1 6z" fill="currentColor" />,
  high: <path d="M6 1.2 11 10.5H1z" fill="currentColor" />,
  medium: <rect x="1.5" y="1.5" width="9" height="9" rx="1" fill="currentColor" />,
  low: <circle cx="6" cy="6" r="4.6" fill="currentColor" />,
  informational: <circle cx="6" cy="6" r="4" fill="none" stroke="currentColor" strokeWidth="1.6" />,
};

/** Severity shape as an SVG (not a text glyph): the same four-shape cue in every font and
 * in dark mode, so severity never depends on colour alone. Decorative; the label carries the name. */
export function SeverityGlyph({ severity, size = 12 }: { severity: string; size?: number }) {
  const key = severity === "info" ? "informational" : severity;
  return (
    <svg className="kv-glyph" width={size} height={size} viewBox="0 0 12 12" aria-hidden="true" focusable="false">
      {GLYPH[key] ?? GLYPH.informational}
    </svg>
  );
}

function normalise(counts: Counts): Record<string, number> {
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(counts)) {
    const key = k === "info" ? "informational" : k;
    out[key] = (out[key] ?? 0) + (v ?? 0);
  }
  return out;
}

/** One tile per severity: count + coloured top edge + shape symbol. */
export function SeverityTiles({ counts, onSelect }: { counts: Counts; onSelect?: (severity: string) => void }) {
  const c = normalise(counts);
  return (
    <SimpleGrid cols={{ base: 3, sm: 5 }} spacing="xs">
      {SEVERITY_ORDER.map((k) => {
        const t = SEVERITY_TOKENS[k];
        const inner = (
          <>
            <b data-sev={(c[k] ?? 0) > 0 ? k : undefined}>{c[k] ?? 0}</b>
            <span><SeverityGlyph severity={k} size={10} /> {t.label}</span>
          </>
        );
        return onSelect ? (
          <button key={k} type="button" className="kv-stat kv-stat-btn" style={{ borderTop: `4px solid ${t.hex}` }} onClick={() => onSelect(k)} aria-label={`${t.label}: ${c[k] ?? 0}. Filter by this severity`}>
            {inner}
          </button>
        ) : (
          <div key={k} className="kv-stat" style={{ borderTop: `4px solid ${t.hex}` }}>
            {inner}
          </div>
        );
      })}
    </SimpleGrid>
  );
}

export interface Segment {
  key: string;
  label: string;
  value: number;
  color: string;
}

/** Proportional bar with a legend underneath. */
export function StackedBar({ segments, height = 12 }: { segments: Segment[]; height?: number }) {
  const total = segments.reduce((n, s) => n + s.value, 0);
  if (total === 0) return null;
  return (
    <Stack gap={6} aria-hidden="true">
      <div className="kv-bar" style={{ height }}>
        {segments.filter((s) => s.value > 0).map((s) => (
          <span key={s.key} style={{ width: `${(s.value / total) * 100}%`, background: s.color }} title={`${s.label}: ${s.value}`} />
        ))}
      </div>
      <div className="kv-legend">
        {segments.filter((s) => s.value > 0).map((s) => (
          <span key={s.key}><i style={{ background: s.color }} />{s.label} {s.value}</span>
        ))}
      </div>
    </Stack>
  );
}

export function SeverityBar({ counts }: { counts: Counts }) {
  const c = normalise(counts);
  return (
    <StackedBar
      segments={SEVERITY_ORDER.map((k) => ({ key: k, label: SEVERITY_TOKENS[k].label, value: c[k] ?? 0, color: SEVERITY_TOKENS[k].hex }))}
    />
  );
}

/** Donut of the severity mix with the total in the centre. */
export function SeverityDonut({ counts, size = 148 }: { counts: Counts; size?: number }) {
  const c = normalise(counts);
  const total = SEVERITY_ORDER.reduce((n, k) => n + (c[k] ?? 0), 0);
  const r = size / 2 - 12;
  const circ = 2 * Math.PI * r;
  let offset = 0;
  return (
    <div style={{ position: "relative", width: size, height: size }} aria-hidden="true">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} style={{ transform: "rotate(-90deg)" }}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--kv-track)" strokeWidth={16} />
        {total > 0 &&
          SEVERITY_ORDER.filter((k) => (c[k] ?? 0) > 0).map((k) => {
            const len = ((c[k] ?? 0) / total) * circ;
            const el = (
              <circle
                key={k}
                cx={size / 2}
                cy={size / 2}
                r={r}
                fill="none"
                stroke={severityToken(k).hex}
                strokeWidth={16}
                strokeDasharray={`${len} ${circ - len}`}
                strokeDashoffset={-offset}
              />
            );
            offset += len;
            return el;
          })}
      </svg>
      <div style={{ position: "absolute", inset: 0, display: "grid", placeItems: "center", textAlign: "center" }}>
        <div>
          <Text fw={700} fz={26} lh={1}>{total}</Text>
          <Text size="xs" c="dimmed">findings</Text>
        </div>
      </div>
    </div>
  );
}
