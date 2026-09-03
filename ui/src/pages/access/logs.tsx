import { keepPreviousData } from "@tanstack/react-query";
import {
  ColorIntention,
  DataTable,
  fmtUpperCamelcase,
  SearchInput,
  SortableHeader,
  StatusBadge,
} from "mogh_ui";
import { Badge, Group, MultiSelect, Text, Tooltip } from "@mantine/core";
import { Types } from "cicada_client";
import { useMemo } from "react";
import { Link, useSearchParams } from "react-router-dom";
import DeviceMultiSelector from "@/components/device-multi-selector";
import FilesystemMultiSelector from "@/components/filesystem-multi-selector";
import UserMultiSelector from "@/components/user-multi-selector";
import { TablePagination } from "@/components/pagination";
import { useRead, useSetTitle } from "@/lib/hooks";
import { useListPage } from "@/lib/list";
import { ICONS } from "@/lib/icons";

const OPERATION_COLORS: Record<Types.LogOperation, ColorIntention> = {
  Read: "Neutral",
  Create: "Good",
  Update: "Unknown",
  Archive: "Warning",
  Delete: "Critical",
};

const ACTOR_ICONS: Record<Types.ClientType, typeof ICONS.User> = {
  User: ICONS.User,
  Device: ICONS.Device,
  OnboardingKey: ICONS.OnboardingKey,
};

const TARGET_ICONS: Record<Types.LogTargetKind, typeof ICONS.User> = {
  Filesystem: ICONS.Filesystem,
  Node: ICONS.File,
  Secret: ICONS.Secret,
  Environment: ICONS.Environment,
  SecretProvider: ICONS.SecretProvider,
  SecretMapping: ICONS.SecretMapping,
  FilesystemProvider: ICONS.FilesystemProvider,
  KeyProvider: ICONS.KeyProvider,
  EncryptionKey: ICONS.EncryptionKey,
  Checkpoint: ICONS.Checkpoint,
  Policy: ICONS.Policy,
  User: ICONS.User,
  Device: ICONS.Device,
  OnboardingKey: ICONS.OnboardingKey,
  ApiKey: ICONS.Access,
};

/** Where a target links: the resource's own page. Targets without
 * an id (creates recorded by name, failed finds) can't be routed —
 * node targets fall back to their owning filesystem, the rest
 * don't link. The resource may be deleted since; its page then
 * 404s. */
function targetLink(target: Types.LogTarget): string | undefined {
  const { id, name, filesystem } = target;
  switch (target.kind) {
    case Types.LogTargetKind.Filesystem:
      return id ? `/filesystems/${id}` : undefined;
    case Types.LogTargetKind.Node:
      return id
        ? `/nodes/${id}`
        : filesystem
          ? `/filesystems/${filesystem}`
          : undefined;
    case Types.LogTargetKind.Secret:
      return id ? `/secrets/${id}` : undefined;
    case Types.LogTargetKind.Environment:
      // GetEnvironment resolves by id or name, so either routes.
      return id
        ? `/environments/${id}`
        : name
          ? `/environments/${encodeURIComponent(name)}`
          : undefined;
    case Types.LogTargetKind.SecretProvider:
      return id ? `/secret-providers/${id}` : undefined;
    case Types.LogTargetKind.SecretMapping:
      return id ? `/secret-mappings/${id}` : undefined;
    case Types.LogTargetKind.FilesystemProvider:
      return id ? `/filesystem-providers/${id}` : undefined;
    case Types.LogTargetKind.KeyProvider:
      return id ? `/key-providers/${id}` : undefined;
    case Types.LogTargetKind.EncryptionKey:
      return id ? `/encryption-keys/${id}` : undefined;
    case Types.LogTargetKind.Checkpoint:
      return id ? `/checkpoints/${id}` : undefined;
    // Policies and users have no per-resource page; link the tab.
    case Types.LogTargetKind.Policy:
      return "/access?tab=policies";
    case Types.LogTargetKind.User:
      return "/access?tab=users";
    case Types.LogTargetKind.Device:
      return id ? `/devices/${id}` : undefined;
    case Types.LogTargetKind.OnboardingKey:
      return id ? `/onboarding-keys/${id}` : undefined;
    // Api keys only appear on their owner's profile.
    case Types.LogTargetKind.ApiKey:
      return undefined;
  }
}

/** A multi-value filter synced to the url query (`?key=a,b`).
 * Empty means no filter. */
function useUrlList(key: string): [string[], (values: string[]) => void] {
  const [searchParams, setSearchParams] = useSearchParams();
  const values = useMemo(
    () => searchParams.get(key)?.split(",").filter(Boolean) ?? [],
    [searchParams, key],
  );
  const setValues = (values: string[]) =>
    setSearchParams(
      (params) => {
        if (values.length) {
          params.set(key, values.join(","));
        } else {
          params.delete(key);
        }
        return params;
      },
      { replace: true },
    );
  return [values, setValues];
}

export default function LogsPage() {
  useSetTitle("Logs");

  const [operations, setOperations] = useUrlList("operations");
  const [users, setUsers] = useUrlList("users");
  const [devices, setDevices] = useUrlList("devices");
  const [filesystems, setFilesystems] = useUrlList("filesystems");
  const [kinds, setKinds] = useUrlList("kinds");

  const actors = useMemo(() => [...users, ...devices], [users, devices]);

  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListPage({
      tableKey: "logs-table-v2",
      sortKeys: Object.values(Types.LogSortBy),
      deps: [operations, actors, filesystems, kinds],
    });
  const { data } = useRead(
    "ListLogs",
    {
      operations: operations as Types.LogOperation[],
      actors,
      targets: filesystems,
      target_kinds: kinds as Types.LogTargetKind[],
      ...params,
    },
    { placeholderData: keepPreviousData },
  );

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when the
  // rows change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="logs-table-v2"
        data={data ?? []}
        {...tableSortProps}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Time" sortDescFirst />
            ),
            id: Types.LogSortBy.CreatedAt,
            accessorKey: "created_at",
            sortDescFirst: true,
            cell: ({ row }) => (
              <Group gap="xs" wrap="nowrap">
                <Text fz="sm">
                  {new Date(row.original.created_at).toLocaleString()}
                </Text>
                {row.original.count > 1 && (
                  <Tooltip
                    label={`${row.original.count} requests, latest at ${new Date(
                      row.original.updated_at,
                    ).toLocaleString()}`}
                    openDelay={200}
                  >
                    <Badge variant="light" color="gray">
                      ×{row.original.count}
                    </Badge>
                  </Tooltip>
                )}
              </Group>
            ),
          },
          {
            header: "Operation",
            accessorKey: "operation",
            cell: ({ row }) => (
              <StatusBadge
                variant="light"
                color={
                  row.original.error
                    ? "red"
                    : OPERATION_COLORS[row.original.operation]
                }
                intent={
                  row.original.error
                    ? "Critical"
                    : OPERATION_COLORS[row.original.operation]
                }
                text={row.original.operation}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Method" />
            ),
            id: Types.LogSortBy.Method,
            accessorKey: "method",
            cell: ({ row }) => (
              <Text ff="monospace" fz="sm">
                {row.original.method}
              </Text>
            ),
          },
          {
            id: "target",
            header: "Target",
            accessorFn: (log) => log.target?.name ?? log.target?.id ?? "",
            cell: ({ row }) => {
              const target = row.original.target;
              if (!target) {
                return (
                  <Text c="dimmed" fz="sm">
                    —
                  </Text>
                );
              }
              const Icon = TARGET_ICONS[target.kind];
              const link = targetLink(target);
              return (
                <Tooltip
                  label={`${target.kind}${target.id ? ` (${target.id})` : ""}`}
                  openDelay={500}
                >
                  <Group
                    gap="xs"
                    wrap="nowrap"
                    w="fit-content"
                    className={link ? "hover-underline" : undefined}
                    renderRoot={
                      link
                        ? (props) => <Link to={link} {...props} />
                        : undefined
                    }
                  >
                    <Icon size="1rem" />
                    <Text
                      className="text-ellipsis"
                      maw={{ base: 150, lg: 250 }}
                    >
                      {target.name ?? target.id}
                    </Text>
                  </Group>
                </Tooltip>
              );
            },
          },
          {
            id: "actor",
            header: "Actor",
            accessorFn: (log) => log.actor.name,
            cell: ({ row }) => {
              const Icon = ACTOR_ICONS[row.original.actor.kind];
              return (
                <Tooltip label={row.original.actor.id} openDelay={500}>
                  <Group gap="0.5rem" wrap="nowrap" w="fit-content">
                    <Icon size="1rem" />
                    <Text>{row.original.actor.name}</Text>
                  </Group>
                </Tooltip>
              );
            },
          },
          {
            id: "status",
            header: "Status",
            accessorFn: (log) => log.error ?? "",
            cell: ({ row }) =>
              row.original.error ? (
                <Tooltip
                  label={row.original.error}
                  maw={400}
                  multiline
                  openDelay={200}
                >
                  <StatusBadge text="Error" intent="Critical" />
                </Tooltip>
              ) : (
                <StatusBadge text="OK" intent="Good">
                  OK
                </StatusBadge>
              ),
          },
        ]}
      />
    ),
    [data, tableSortProps],
  );

  return (
    <>
      <Group>
        <MultiSelect
          data={Object.values(Types.LogOperation)
            .toSorted()
            .map((value) => ({
              value,
              label: fmtUpperCamelcase(value),
            }))}
          value={operations}
          onChange={setOperations}
          placeholder="All operations"
          clearable
          styles={{
            pillsList: {
              flexWrap: "nowrap",
              overflowX: "auto",
              scrollbarWidth: "none",
            },
            pill: { flexShrink: 0 },
            inputField: { width: 160 },
          }}
          maw={{ base: "100%", xs: 300 }}
        />
        <UserMultiSelector
          value={users}
          onChange={setUsers}
          placeholder="All users"
          maw={{ base: "100%", xs: 300 }}
        />
        <DeviceMultiSelector
          value={devices}
          onChange={setDevices}
          placeholder="All devices"
          maw={{ base: "100%", xs: 300 }}
        />
        <FilesystemMultiSelector
          value={filesystems}
          onChange={setFilesystems}
          placeholder="All filesystems"
          maw={{ base: "100%", xs: 300 }}
        />
        <MultiSelect
          data={Object.values(Types.LogTargetKind)
            .toSorted()
            .map((value) => ({
              value,
              label: fmtUpperCamelcase(value),
            }))}
          value={kinds}
          onChange={setKinds}
          placeholder="All target kinds"
          searchable
          clearable
          styles={{
            pillsList: {
              flexWrap: "nowrap",
              overflowX: "auto",
              scrollbarWidth: "none",
            },
            pill: { flexShrink: 0 },
            inputField: { width: 160 },
          }}
          maw={{ base: "100%", xs: 300 }}
        />
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
}
