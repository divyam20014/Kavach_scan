import { Text } from "@mantine/core";
import type { ReactNode } from "react";

/** Identifiers and hashes: useful for support and audit, noise everywhere else. */
export function TechnicalDetails({ children }: { children: ReactNode }) {
  return (
    <details className="kv-technical">
      <summary>
        <Text span size="xs" c="dimmed">Technical details</Text>
      </summary>
      <div style={{ marginTop: 6 }}>{children}</div>
    </details>
  );
}
