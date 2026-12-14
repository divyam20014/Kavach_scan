import { Group, Stack, Text, UnstyledButton } from "@mantine/core";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

export type KpiTone = "neutral" | "danger" | "warning" | "info" | "success";

/** A clickable KPI that opens a pre-filtered view. The value always comes from the API.
 * `primary` tiles are the large headline numbers; `compact` tiles are the secondary strip. */
export function KpiCard({
  label,
  value,
  to,
  hint,
  testId,
  variant = "primary",
  tone = "neutral",
}: {
  label: string;
  value: number;
  to: string;
  hint?: ReactNode;
  testId?: string;
  variant?: "primary" | "compact";
  tone?: KpiTone;
}) {
  return (
    <UnstyledButton
      component={Link}
      to={to}
      aria-label={`${label}: ${value}. Open filtered view`}
      data-testid={testId}
      className="kv-kpi"
      data-variant={variant}
      data-tone={value > 0 || tone === "neutral" ? tone : "neutral"}
    >
      <Stack gap={variant === "primary" ? 6 : 2}>
        <Text className="kv-kpi-label">{label}</Text>
        <Group justify="space-between" align="baseline" wrap="nowrap">
          <span className="kv-kpi-value">{value.toLocaleString()}</span>
          {variant === "primary" && (
            <Text size="xs" c="dimmed" aria-hidden="true">
              View →
            </Text>
          )}
        </Group>
        {hint && variant === "primary" && (
          <Text size="xs" c="dimmed">
            {hint}
          </Text>
        )}
      </Stack>
    </UnstyledButton>
  );
}
