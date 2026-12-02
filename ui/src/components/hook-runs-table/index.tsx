import { keepPreviousData } from "@tanstack/react-query";
import {
  DataTable,
  SearchInput,
  Section,
  SectionProps,
  SortableHeader,
  StatusBadge,
} from "mogh_ui";
import {
  Badge,
  Group,
  MantineStyleProps,
  Select,
  SimpleGrid,
  Stack,
  Text,
  Tooltip,
} from "@mantine/core";
import { Types } from "cicada_client";
import { useMemo, useState } from "react";
import { TablePagination } from "@/components/pagination";
import { requestErrorBody, useRead } from "@/lib/hooks";
import { useListPage } from "@/lib/list";
import { ICONS } from "@/lib/icons";

/** `950 ms`, `1.2 s`, `45 s`. */
function fmtDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  return s >= 10 ? `${Math.round(s)} s` : `${s.toFixed(1)} s`;
}

/** The change hook runs a device reported, newest first: one row
 * per attempt with the trigger, the changed mounts, the duration,
 * what the action reported and what it failed with. Server-side
 * paged and sorted (`ListHookRuns`). */
export function HookRunsTable({
  device,
  mah,
}: {
  /** The device id the listing is pinned to. */
  device: string;
  mah?: MantineStyleProps["mah"];
}) {
  // Failed or successful runs only; anything else is no filter.
  const [status, setStatus] = useState<string | null>(null);
  const failed =
    status === "true" ? true : status === "false" ? false : undefined;
  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListPage({
      tableKey: "hook-runs-table-v1",
      sortKeys: Object.values(Types.HookRunSortBy),
      deps: [device, failed],
    });
  const { data, error } = useRead(
    "ListHookRuns",
    { device, failed, ...params },
    { placeholderData: keepPreviousData },
  );

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when the
  // rows change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="hook-runs-table-v1"
        mah={mah}
        data={data ?? []}
        // Keyed by record: new runs shift the rows, which must not
        // hand a row's cells (an open tooltip) to another record.
        getRowId={(run) => run.id}
        {...tableSortProps}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Time" sortDescFirst />
            ),
            id: Types.HookRunSortBy.CreatedAt,
            accessorKey: "created_at",
            sortDescFirst: true,
            cell: ({ row }) => (
              <Text fz="sm">
                {new Date(row.original.created_at).toLocaleString()}
              </Text>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Hook" />
            ),
            id: Types.HookRunSortBy.Hook,
            accessorKey: "hook",
            cell: ({ row }) => (
              <Tooltip
                label={row.original.hook}
                maw={500}
                multiline
                openDelay={500}
              >
                <Stack gap={2} w="fit-content">
                  <Text
                    ff="monospace"
                    fz="sm"
                    className="text-ellipsis"
                    maw={{ base: 150, lg: 250 }}
                  >
                    {row.original.hook}
                  </Text>
                  <Text
                    fz="xs"
                    c="dimmed"
                    className="text-ellipsis"
                    maw={{ base: 150, lg: 250 }}
                  >
                    {row.original.action}
                  </Text>
                </Stack>
              </Tooltip>
            ),
          },
          {
            id: "trigger",
            header: "Trigger",
            accessorKey: "trigger",
            cell: ({ row }) => (
              <Tooltip
                label={
                  row.original.trigger === Types.HookTrigger.Sync
                    ? "A sync pass found different contents for the mount."
                    : "Core pushed a change event for a FUSE mount."
                }
                openDelay={500}
              >
                <Badge variant="light" color="gray" tt="none">
                  {row.original.trigger}
                </Badge>
              </Tooltip>
            ),
          },
          {
            id: "mounts",
            header: "Mounts",
            accessorFn: (run) => run.mounts.join(","),
            cell: ({ row }) => (
              <Group gap={4} wrap="nowrap">
                {row.original.mounts.map((mount, i) => (
                  <Tooltip
                    key={i}
                    label={row.original.mountpoints[i] ?? mount}
                    openDelay={500}
                  >
                    <Badge variant="light" size="sm" tt="none">
                      {mount}
                    </Badge>
                  </Tooltip>
                ))}
              </Group>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Duration" sortDescFirst />
            ),
            id: Types.HookRunSortBy.Duration,
            accessorKey: "duration_ms",
            sortDescFirst: true,
            cell: ({ row }) => (
              <Text fz="sm">{fmtDuration(row.original.duration_ms)}</Text>
            ),
          },
          // The failure's message is in the row, cut to the column,
          // whole on hover; a retried attempt says which of how
          // many it was.
          {
            id: "status",
            header: "Status",
            accessorFn: (run) => run.error ?? "",
            cell: ({ row }) => {
              const run = row.original;
              const attempt =
                run.max_attempts > 1 || run.attempt > 1 ? (
                  <Tooltip
                    label={`Attempt ${run.attempt} of at most ${run.max_attempts}: failed runs are retried with backoff.`}
                    openDelay={500}
                  >
                    <Text fz="sm" c="dimmed">
                      {run.attempt}/{run.max_attempts}
                    </Text>
                  </Tooltip>
                ) : null;
              return run.error ? (
                <Group gap="xs" wrap="nowrap" w="fit-content">
                  <StatusBadge text="Failed" intent="Critical" />
                  {attempt}
                  <Tooltip
                    label={run.error}
                    maw={400}
                    multiline
                    openDelay={200}
                  >
                    <Text
                      fz="sm"
                      className="text-ellipsis"
                      maw={{ base: 150, lg: 300 }}
                    >
                      {run.error}
                    </Text>
                  </Tooltip>
                </Group>
              ) : (
                <Group gap="xs" wrap="nowrap" w="fit-content">
                  <StatusBadge text="Success" intent="Good" />
                  {attempt}
                </Group>
              );
            },
          },
          // What the action reported while it ran (an exec's
          // output, an http response, the containers acted on),
          // whole on hover.
          {
            id: "output",
            header: "Output",
            accessorFn: (run) => run.output ?? "",
            cell: ({ row }) =>
              row.original.output ? (
                <Tooltip
                  label={
                    <Text
                      ff="monospace"
                      fz="xs"
                      style={{ whiteSpace: "pre-wrap" }}
                    >
                      {row.original.output}
                    </Text>
                  }
                  maw={600}
                  multiline
                  openDelay={200}
                >
                  <Text
                    ff="monospace"
                    fz="sm"
                    c="dimmed"
                    className="text-ellipsis"
                    maw={{ base: 150, lg: 300 }}
                  >
                    {row.original.output}
                  </Text>
                </Tooltip>
              ) : (
                <Text c="dimmed" fz="sm">
                  —
                </Text>
              ),
          },
        ]}
      />
    ),
    [data, tableSortProps, mah],
  );

  return (
    <>
      <SimpleGrid minColWidth="200px" autoFlow="auto-fit">
        <Select
          data={[
            { value: "true", label: "Failed" },
            { value: "false", label: "Succeeded" },
          ]}
          value={status}
          onChange={setStatus}
          placeholder="All statuses"
          clearable
        />
        <SearchInput value={search} onSearch={setSearch} />
        <TablePagination
          page={page}
          setPage={setPage}
          count={data?.length}
          fitGridColumns
        />
      </SimpleGrid>
      {error ? (
        <Text c="red" fz="sm">
          {requestErrorBody(error).error ?? "Failed to load hook runs."}
        </Text>
      ) : null}
      {Table}
    </>
  );
}

export interface HookRunsSectionProps extends SectionProps {
  device: Types.DeviceRecord;
  /** device:read reaches the device: the runs are its read, so the
   * section renders nothing for the other clients. */
  readable: boolean;
}

/** The device's hook run log, as a section of its page. */
export default function HookRunsSection({
  device,
  readable,
  ...props
}: HookRunsSectionProps) {
  if (!readable) return null;
  return (
    <Section
      title="Hook Runs"
      icon={<ICONS.HookRun size="1.2rem" />}
      description="The change hook runs the device reported, newest first."
      {...props}
    >
      <HookRunsTable device={device.id} mah="max(250px, calc(100vh - 400px))" />
    </Section>
  );
}
