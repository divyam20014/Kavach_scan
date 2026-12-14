import { Alert, Button, Center, Loader, Skeleton, Stack, Text, Title } from "@mantine/core";
import type { ReactNode } from "react";
import { ApiError } from "../api/client";

export function ErrorAlert({ error, onRetry, title = "Something went wrong" }: { error: unknown; onRetry?: () => void; title?: string }) {
  const message = error instanceof ApiError ? error.describe() : "Unexpected error.";
  const correlation = error instanceof ApiError ? error.correlationId : null;
  return (
    <Alert color="red" title={title} role="alert" variant="light" icon={<span aria-hidden="true">✕</span>} className="kv-error">
      <Stack gap="xs">
        <Text size="sm">{message}</Text>
        {correlation && (
          <Text size="xs" c="dimmed">
            Reference: {correlation}
          </Text>
        )}
        {onRetry && (
          <Button size="xs" variant="light" color="red" onClick={onRetry} w="fit-content">
            Retry
          </Button>
        )}
      </Stack>
    </Alert>
  );
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return (
    <Center py="xl" role="status" aria-live="polite" className="kv-state">
      <Stack align="center" gap="xs" w="100%" maw={520}>
        <Loader size="sm" />
        <Text size="sm" c="dimmed">
          {label}
        </Text>
        {/* Placeholder rows hint at the incoming layout and stop the page jumping. */}
        <Stack gap={6} w="100%" aria-hidden="true">
          <Skeleton height={10} radius="sm" />
          <Skeleton height={10} radius="sm" width="85%" />
          <Skeleton height={10} radius="sm" width="60%" />
        </Stack>
      </Stack>
    </Center>
  );
}

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <Center py="xl" className="kv-state">
      <Stack align="center" gap="xs" maw={520} ta="center">
        <span className="kv-state-icon" aria-hidden="true">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none">
            <path d="M3 7a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
          </svg>
        </span>
        <Title order={2} size="h4">
          {title}
        </Title>
        {children && (
          <Text size="sm" c="dimmed">
            {children}
          </Text>
        )}
        {action}
      </Stack>
    </Center>
  );
}

/** Standard loading / error / content switch for a TanStack query. */
export function QueryState<T>({
  query,
  children,
  loadingLabel,
}: {
  query: { isPending: boolean; isError: boolean; error: unknown; data: T | undefined; refetch: () => unknown };
  children: (data: T) => ReactNode;
  loadingLabel?: string;
}) {
  if (query.isPending) return <Loading label={loadingLabel} />;
  if (query.isError || query.data === undefined) return <ErrorAlert error={query.error} onRetry={() => void query.refetch()} />;
  return <>{children(query.data)}</>;
}
