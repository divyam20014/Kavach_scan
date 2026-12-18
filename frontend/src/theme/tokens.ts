/** Kavach design tokens: the one place sizes, spacing, type and severity colours are defined.
 * CSS mirrors the same values as custom properties in `styles.css` (--kv-*), and the exported
 * HTML/PDF reports use the same severity palette, so a Critical is the same red everywhere. */

export const LAYOUT = {
  headerHeight: 56,
  sidebarWidth: 248,
  sidebarCollapsedWidth: 64,
  contentMaxWidth: 1280,
} as const;

/** 4-pt spacing scale (px). Mantine's xs..xl map onto 8/12/16/24/32. */
export const SPACE = { xs: 4, sm: 8, md: 12, lg: 16, xl: 24, xxl: 32 } as const;

/** Type scale (rem). Body is 14px-equivalent, dense but readable for data-heavy screens. */
export const TYPE = {
  caption: "0.75rem",
  small: "0.8125rem",
  body: "0.875rem",
  lead: "1rem",
  h4: "1rem",
  h3: "1.125rem",
  h2: "1.25rem",
  h1: "1.5rem",
} as const;

export type SeverityKey = "critical" | "high" | "medium" | "low" | "informational";

export interface SeverityToken {
  /** Mantine palette name, for `<Badge color>` etc. */
  mantine: string;
  /** Solid colour for bars, edges and charts. */
  hex: string;
  /** Soft tint for backgrounds. */
  soft: string;
  /** Text colour for labels on `soft` (>= 4.5:1; `hex` alone is not safe for small text). */
  ink: string;
  /** Shape cue so severity never depends on colour alone. */
  symbol: string;
  label: string;
}

export const SEVERITY_TOKENS: Record<SeverityKey, SeverityToken> = {
  critical: { mantine: "red", hex: "#c92a2a", soft: "#fff5f5", ink: "#a61e1e", symbol: "◆", label: "Critical" },
  high: { mantine: "orange", hex: "#e8590c", soft: "#fff4e6", ink: "#b43c00", symbol: "▲", label: "High" },
  medium: { mantine: "yellow", hex: "#f08c00", soft: "#fff9db", ink: "#7a4f00", symbol: "■", label: "Medium" },
  low: { mantine: "blue", hex: "#1c7ed6", soft: "#e7f5ff", ink: "#1864ab", symbol: "●", label: "Low" },
  informational: { mantine: "gray", hex: "#868e96", soft: "#f1f3f5", ink: "#495057", symbol: "○", label: "Informational" },
};

/** Accepts CodeGuard's short "info" as well as the platform's "informational". */
export function severityToken(severity: string): SeverityToken {
  const key = (severity === "info" ? "informational" : severity) as SeverityKey;
  return SEVERITY_TOKENS[key] ?? SEVERITY_TOKENS.informational;
}

export const SEVERITY_ORDER: SeverityKey[] = ["critical", "high", "medium", "low", "informational"];

/** Stacking scale shared with `styles.css` (--kv-z-*): sticky table headers < sticky bars <
 * app chrome < modals (incl. global search) < toasts < skip link. Mantine's own layers
 * (header 100, modal 200, notifications 400) sit inside the same order. */
export const Z = { stickyHead: 1, stickyBar: 10, chrome: 100, modal: 200, toast: 400, skip: 1000 } as const;
