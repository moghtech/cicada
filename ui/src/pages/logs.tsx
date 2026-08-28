import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, Page, SearchInput, SortableHeader } from "mogh_ui";
import {
  Badge,
  Group,
  MultiSelect,
  Select,
  Text,
  Tooltip,
} from "@mantine/core";
import { Types } from "cicada_client";
import { useMemo } from "react";
import { useSearchParams } from "react-router-dom";
import DeviceMultiSelector from "@/components/device-multi-selector";
import FilesystemMultiSelector from "@/components/filesystem-multi-selector";
import UserMultiSelector from "@/components/user-multi-selector";
import { TablePagination } from "@/components/pagination";
import { useListParams, useRead, useSetTitle } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";

const ACTOR_ICONS: Record<Types.ClientType, typeof ICONS.User> = {
  User: ICONS.User,
  Device: ICONS.Device,
  OnboardingKey: ICONS.OnboardingKey,
};

const TARGET_ICONS: Record<Types.LogTargetKind, typeof ICONS.User> = {
  Filesystem: ICONS.Filesystem,
  Node: ICONS.File,
  Secret: ICONS.Secret,
  Environment: ICONS.Interpolation,
  SecretProvider: ICONS.SecretProvider,
  FilesystemProvider: ICONS.FilesystemProvider,
  EncryptionKey: ICONS.EncryptionKey,
  Checkpoint: ICONS.Checkpoint,
  Policy: ICONS.Policy,
  User: ICONS.User,
  Device: ICONS.Device,
  OnboardingKey: ICONS.OnboardingKey,
  ApiKey: ICONS.Access,
};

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

  const { search, setSearch, page, setPage, params } = useListParams([
    operations,
    actors,
    filesystems,
    kinds,
  ]);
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
        tableKey="logs-table-v1"
        data={data ?? []}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Time" />
            ),
            accessorKey: "created_at",
            cell: ({ row }) =>
              new Date(row.original.created_at).toLocaleString(),
          },
          {
            header: "Operation",
            accessorKey: "operation",
            cell: ({ row }) => (
              <Badge
                variant="light"
                color={
                  row.original.error
                    ? "red"
                    : row.original.operation === Types.LogOperation.Write
                      ? "orange"
                      : "blue"
                }
              >
                {row.original.operation}
              </Badge>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Method" />
            ),
            accessorKey: "method",
            cell: ({ row }) => (
              <Text ff="monospace" fz="sm">
                {row.original.method}
              </Text>
            ),
          },
          {
            id: "actor",
            header: "Actor",
            accessorFn: (log) => log.actor.name,
            cell: ({ row }) => {
              const Icon = ACTOR_ICONS[row.original.actor.kind];
              return (
                <Tooltip label={row.original.actor.id} openDelay={500}>
                  <Group gap="xs" wrap="nowrap" w="fit-content">
                    <Icon size="1rem" />
                    <Text>{row.original.actor.name}</Text>
                  </Group>
                </Tooltip>
              );
            },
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
              return (
                <Tooltip
                  label={`${target.kind}${target.id ? ` (${target.id})` : ""}`}
                  openDelay={500}
                >
                  <Group gap="xs" wrap="nowrap" w="fit-content">
                    <Icon size="1rem" />
                    <Text className="text-ellipsis" maw={{ base: 150, lg: 250 }}>
                      {target.name ?? target.id}
                    </Text>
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
                  <Badge variant="light" color="red">
                    Error
                  </Badge>
                </Tooltip>
              ) : (
                <Badge variant="light" color="green">
                  OK
                </Badge>
              ),
          },
        ]}
      />
    ),
    [data],
  );

  return (
    <Page
      title="Logs"
      icon={ICONS.Log}
      actions={
        <>
          <Select
            data={Object.values(Types.LogOperation)}
            value={operations[0] ?? null}
            onChange={(operation) =>
              setOperations(operation ? [operation] : [])
            }
            placeholder="All operations"
            clearable
            w={{ base: "100%", sm: 150 }}
          />
          <UserMultiSelector
            value={users}
            onChange={setUsers}
            placeholder="All users"
            w={{ base: "100%", sm: 180 }}
          />
          <DeviceMultiSelector
            value={devices}
            onChange={setDevices}
            placeholder="All devices"
            w={{ base: "100%", sm: 180 }}
          />
          <FilesystemMultiSelector
            value={filesystems}
            onChange={setFilesystems}
            placeholder="All filesystems"
            w={{ base: "100%", sm: 180 }}
          />
          <MultiSelect
            data={Object.values(Types.LogTargetKind)}
            value={kinds}
            onChange={setKinds}
            placeholder="All target kinds"
            clearable
            w={{ base: "100%", sm: 180 }}
          />
          <SearchInput value={search} onSearch={setSearch} />

          <TablePagination page={page} setPage={setPage} count={data?.length} />
        </>
      }
    >
      {Table}
    </Page>
  );
}
