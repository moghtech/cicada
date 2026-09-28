import { keepPreviousData } from "@tanstack/react-query";
import {
  ColorIntention,
  DataTable,
  fmtUpperCamelcase,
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
  MultiSelect,
  Stack,
  Text,
  Tooltip,
} from "@mantine/core";
import { Types } from "cicada_client";
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import IdMultiSelector from "@/components/id-multi-selector";
import { TablePagination } from "@/components/pagination";
import { requestErrorBody, useRead, useUser } from "@/lib/hooks";
import { useListPage } from "@/lib/list";
import { ICONS } from "@/lib/icons";

const OPERATION_COLORS: Record<Types.LogOperation, ColorIntention> = {
  Read: "Neutral",
  Create: "Good",
  Update: "Unknown",
  Archive: "Warning",
  Delete: "Critical",
  Login: "Good",
};

const ACTOR_ICONS: Record<Types.ClientType, typeof ICONS.User> = {
  User: ICONS.User,
  Device: ICONS.Device,
  OnboardingKey: ICONS.OnboardingKey,
  RecoveryKey: ICONS.RecoveryKey,
  System: ICONS.Core,
};

/** What kind of client an actor is, for display. System is Core's
 * own work outside any request (the startup sync of the workload
 * users), never a client. */
export const ACTOR_LABELS: Record<Types.ClientType, string> = {
  User: "User",
  Device: "Device",
  OnboardingKey: "Onboarding key",
  RecoveryKey: "Recovery key",
  System: "Core",
};

/** The System actor's tooltip, in place of a client id. */
const SYSTEM_ACTOR_LABEL =
  "Core's own work outside any request (the startup sync of the workload users)";

const TARGET_ICONS: Record<Types.LogTargetKind, typeof ICONS.User> = {
  Filesystem: ICONS.Filesystem,
  Node: ICONS.File,
  Secret: ICONS.Secret,
  Environment: ICONS.Environment,
  SecretProvider: ICONS.SecretProvider,
  SecretMapping: ICONS.SecretMapping,
  FilesystemProvider: ICONS.FilesystemProvider,
  KeyProvider: ICONS.KeyProvider,
  LoginProvider: ICONS.LoginProvider,
  TrustedIssuer: ICONS.TrustedIssuer,
  EncryptionKey: ICONS.EncryptionKey,
  Checkpoint: ICONS.Checkpoint,
  Policy: ICONS.Policy,
  User: ICONS.User,
  Device: ICONS.Device,
  OnboardingKey: ICONS.OnboardingKey,
  RecoveryKey: ICONS.RecoveryKey,
  ApiKey: ICONS.Access,
  ApiToken: ICONS.Access,
  SigningKey: ICONS.SigningKey,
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
    case Types.LogTargetKind.Policy:
      return id ? `/policies/${id}` : undefined;
    case Types.LogTargetKind.User:
      return id ? `/users/${id}` : undefined;
    case Types.LogTargetKind.Device:
      return id ? `/devices/${id}` : undefined;
    case Types.LogTargetKind.OnboardingKey:
      return id ? `/onboarding-keys/${id}` : undefined;
    // Stored login providers and trusted issuers have pages, which
    // take the Cicada id the record carries. The ones from the Core
    // config are recorded by name: their pages are keyed by an auth
    // id the record does not have, so they link to the Login tab
    // listing them.
    case Types.LogTargetKind.LoginProvider:
      return id ? `/login-providers/${id}` : "/access?tab=login";
    case Types.LogTargetKind.TrustedIssuer:
      return id ? `/trusted-issuers/${id}` : "/access?tab=login";
    // Api keys, their tokens and signing keys only appear on their
    // owner's profile, and recovery keys have no page of their own
    // (the target is named after their device).
    case Types.LogTargetKind.ApiKey:
    case Types.LogTargetKind.ApiToken:
    case Types.LogTargetKind.SigningKey:
    case Types.LogTargetKind.RecoveryKey:
      return undefined;
  }
}

/** The environments the record concerns, under the target: a
 * secret's environment, an interpolated file read's environments
 * with the ancestors they inherit (root first, in the order the
 * read applied them, later ones winning on name collisions), an
 * inheriting export's ancestors. Each links to its environment when
 * the name resolved to an active one at record time; a name that did
 * not (and so interpolated nothing) renders dimmed. */
function EnvironmentBadges({
  environments,
}: {
  environments: Types.LogEnvironment[];
}) {
  if (!environments.length) return null;
  return (
    <Group gap={4} wrap="nowrap">
      <ICONS.Environment size="0.8rem" />
      {environments.map((environment, i) => (
        <Tooltip
          key={i}
          label={
            environment.id
              ? `Environment (${environment.id})`
              : "No active environment had this name"
          }
          openDelay={500}
        >
          <Badge
            variant="light"
            color={environment.id ? undefined : "gray"}
            size="sm"
            tt="none"
            className={environment.id ? "hover-underline" : undefined}
            renderRoot={
              environment.id
                ? (props) => (
                    <Link to={`/environments/${environment.id}`} {...props} />
                  )
                : undefined
            }
          >
            {environment.name}
          </Badge>
        </Tooltip>
      ))}
    </Group>
  );
}

/** Where an actor links: the user / device / onboarding key page.
 * A recovery key has no page (its actor is named after the device
 * it recovered, the id is the key's), so it doesn't link, nor does
 * Core's own work (System). */
function actorLink(actor: Types.LogActor): string | undefined {
  switch (actor.kind) {
    case Types.ClientType.User:
      return `/users/${actor.id}`;
    case Types.ClientType.Device:
      return `/devices/${actor.id}`;
    case Types.ClientType.OnboardingKey:
      return `/onboarding-keys/${actor.id}`;
    case Types.ClientType.RecoveryKey:
    case Types.ClientType.System:
      return undefined;
  }
}

const OPERATIONS = new Set<string>(Object.values(Types.LogOperation));
const TARGET_KINDS = new Set<string>(Object.values(Types.LogTargetKind));

/** Url filters are typed by whoever wrote the link: an unknown
 * enum value would 400 the whole listing, so it is dropped. */
function known<T extends string>(values: string[], set: Set<string>): T[] {
  return values.filter((value) => set.has(value)) as T[];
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

/** A multi-value filter: in the url query when `url`, otherwise
 * component state (an embedded table must not leak its filters
 * into the page's url, nor read another table's). */
function useFilterList(
  key: string,
  url: boolean,
): [string[], (values: string[]) => void] {
  const urlList = useUrlList(key);
  const localList = useState<string[]>([]);
  return url ? urlList : localList;
}

const MULTI_SELECT_STYLES = {
  pillsList: {
    flexWrap: "nowrap" as const,
    overflowX: "auto" as const,
    scrollbarWidth: "none" as const,
  },
  pill: { flexShrink: 0 },
  inputField: { width: 160 },
};

/**
 * Pin the listing to one resource, or one operation. The lock is
 * applied as the request's actor / target / operation filter and
 * its selector is hidden; the remaining filters narrow within the
 * locked set.
 * - `actor`: the requests this user / device / onboarding key made.
 * - `target`: the requests that read or changed this resource (a
 *   filesystem's include its nodes, an environment's the file
 *   reads interpolated with it).
 * - `targetName` + `targetKind`: the same for a resource recorded
 *   by name, since it has no id (a login provider or trusted issuer
 *   from the Core config, whose logins are recorded against it).
 * - `involving`: both, for a resource that acts and is acted on (a
 *   device: its own requests, next to the admin's changes to it and
 *   the recovery key that recovered it). The selectors stay, to
 *   narrow within.
 * - `operation`: one operation class, eg. the logins.
 */
export type LogsLock =
  | { actor: string }
  | { target: string }
  | { targetName: string; targetKind: Types.LogTargetKind }
  | { involving: string }
  | { operation: Types.LogOperation };

export interface LogsTableProps {
  /** Persists the table sort; distinct per lock kind, since the
   * columns differ. */
  tableKey: string;
  lock?: LogsLock;
  /** Sync the filters with the url query (the logs page, so a
   * filtered view can be linked). Default: component state. */
  urlFilters?: boolean;
  mah?: MantineStyleProps["mah"];
}

/** The audit log listing with its filter bar: the full logs page,
 * or embedded on a resource page pinned to that resource. */
export function LogsTable({
  tableKey,
  lock,
  urlFilters = false,
  mah,
}: LogsTableProps) {
  const lockedActor = lock && "actor" in lock ? lock.actor : undefined;
  const lockedTarget = lock && "target" in lock ? lock.target : undefined;
  const lockedName = lock && "targetName" in lock ? lock : undefined;
  const lockedOperation =
    lock && "operation" in lock ? lock.operation : undefined;
  // Either target lock pins the target selectors.
  const targetLocked = lockedTarget !== undefined || lockedName !== undefined;
  const involving = useMemo(
    () => (lock && "involving" in lock ? [lock.involving] : []),
    [lock],
  );
  const targetNames = useMemo(
    () => (lockedName ? [lockedName.targetName] : []),
    [lockedName],
  );

  const [operations, setOperations] = useFilterList("operations", urlFilters);
  const [users, setUsers] = useFilterList("users", urlFilters);
  const [devices, setDevices] = useFilterList("devices", urlFilters);
  const [filesystems, setFilesystems] = useFilterList(
    "filesystems",
    urlFilters,
  );
  const [environments, setEnvironments] = useFilterList(
    "environments",
    urlFilters,
  );
  const [kinds, setKinds] = useFilterList("kinds", urlFilters);
  const [ips, setIps] = useFilterList("ips", urlFilters);

  const actors = useMemo(
    () => (lockedActor ? [lockedActor] : [...users, ...devices]),
    [lockedActor, users, devices],
  );
  // An environment target matches the file reads interpolated
  // with it, next to its own records.
  const targets = useMemo(
    () => (lockedTarget ? [lockedTarget] : [...filesystems, ...environments]),
    [lockedTarget, filesystems, environments],
  );

  const operationFilter = useMemo(
    () =>
      lockedOperation
        ? [lockedOperation]
        : known<Types.LogOperation>(operations, OPERATIONS),
    [lockedOperation, operations],
  );
  const kindFilter = useMemo(
    () =>
      lockedName
        ? [lockedName.targetKind]
        : known<Types.LogTargetKind>(kinds, TARGET_KINDS),
    [lockedName, kinds],
  );

  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListPage({
      tableKey,
      sortKeys: Object.values(Types.LogSortBy),
      deps: [
        operationFilter,
        actors,
        targets,
        involving,
        kindFilter,
        targetNames,
        ips,
      ],
    });
  const { data, error } = useRead(
    "ListLogs",
    {
      operations: operationFilter,
      actors,
      targets,
      involving,
      target_kinds: kindFilter,
      target_names: targetNames,
      ips,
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
        tableKey={tableKey}
        mah={mah}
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
                <Stack gap={4}>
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
                  <EnvironmentBadges
                    // Pinned to an environment, every secret row
                    // would repeat the page's own badge.
                    environments={target.environments.filter(
                      (environment) => environment.id !== lockedTarget,
                    )}
                  />
                </Stack>
              );
            },
          },
          // Pinned to an actor, every row's actor is the page's:
          // the column would only repeat its name.
          ...(lockedActor
            ? []
            : [
                {
                  id: "actor",
                  header: "Actor",
                  accessorFn: (log: Types.LogRecord) => log.actor.name,
                  cell: ({ row }: { row: { original: Types.LogRecord } }) => {
                    const { kind, id } = row.original.actor;
                    const Icon = ACTOR_ICONS[kind];
                    const link = actorLink(row.original.actor);
                    return (
                      <Tooltip
                        label={
                          kind === Types.ClientType.System
                            ? SYSTEM_ACTOR_LABEL
                            : `${ACTOR_LABELS[kind]} (${id})`
                        }
                        openDelay={500}
                      >
                        <Group
                          gap="0.5rem"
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
                          <Text>{row.original.actor.name}</Text>
                        </Group>
                      </Tooltip>
                    );
                  },
                },
              ]),
          // When the credential a login issued expires: on the
          // Logins view always, and on a resource page's pinned
          // section once login rows are in view (an issuer's
          // exchanges, a provider's sign-ins). The full logs page
          // and the dashboard tile stay uncluttered. Rows in the
          // past are dimmed; disabling the user, rule or issuer
          // cuts a credential off earlier than its stamp.
          ...(lockedOperation === Types.LogOperation.Login ||
          (targetLocked && (data ?? []).some((log) => log.login_expires_at))
            ? [
                {
                  id: "expires",
                  header: "Expires",
                  accessorFn: (log: Types.LogRecord) =>
                    log.login_expires_at ?? "",
                  cell: ({ row }: { row: { original: Types.LogRecord } }) => {
                    const expires = row.original.login_expires_at;
                    if (!expires) {
                      return (
                        <Text c="dimmed" fz="sm">
                          —
                        </Text>
                      );
                    }
                    const live = new Date(expires) > new Date();
                    return (
                      <Tooltip
                        label={
                          live
                            ? "The issued credential is still within its ttl. Disabling the user (or a workload's rule or issuer) cuts it off earlier."
                            : "The issued credential has expired."
                        }
                        openDelay={500}
                      >
                        <Text fz="sm" c={live ? undefined : "dimmed"}>
                          {new Date(expires).toLocaleString()}
                        </Text>
                      </Tooltip>
                    );
                  },
                },
              ]
            : []),
          // Kept when pinned to an actor: the addresses a user or
          // device made its requests from are the point there.
          {
            id: "ip",
            header: "IP",
            accessorKey: "ip",
            cell: ({ row }) =>
              // Core's own work has no client: its rows carry
              // 0.0.0.0, which no request can.
              row.original.actor.kind === Types.ClientType.System ? (
                <Tooltip label={SYSTEM_ACTOR_LABEL} openDelay={500}>
                  <Text ff="monospace" fz="sm" c="dimmed">
                    -
                  </Text>
                </Tooltip>
              ) : (
                <Text ff="monospace" fz="sm">
                  {row.original.ip}
                </Text>
              ),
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
    [
      data,
      tableSortProps,
      tableKey,
      mah,
      lockedActor,
      lockedOperation,
      targetLocked,
    ],
  );

  return (
    <>
      <Group>
        {!lockedOperation && (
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
            styles={MULTI_SELECT_STYLES}
            maw={{ base: "100%", xs: 300 }}
          />
        )}
        {!lockedActor && (
          <>
            <IdMultiSelector
              type="User"
              value={users}
              onChange={setUsers}
              placeholder="All users"
              maw={{ base: "100%", xs: 300 }}
            />
            <IdMultiSelector
              type="Device"
              value={devices}
              onChange={setDevices}
              placeholder="All devices"
              maw={{ base: "100%", xs: 300 }}
            />
          </>
        )}
        {!targetLocked && (
          <>
            <IdMultiSelector
              type="Filesystem"
              value={filesystems}
              onChange={setFilesystems}
              placeholder="All filesystems"
              maw={{ base: "100%", xs: 300 }}
            />
            <IdMultiSelector
              type="Environment"
              value={environments}
              onChange={setEnvironments}
              placeholder="All environments"
              maw={{ base: "100%", xs: 300 }}
            />
          </>
        )}
        {!lockedName && (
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
            styles={MULTI_SELECT_STYLES}
            maw={{ base: "100%", xs: 300 }}
          />
        )}
        <Tooltip
          label="Filter by client ip: bare ips or CIDR ranges (10.0.0.0/8)"
          openDelay={500}
        >
          <CidrWhitelistInput
            value={ips}
            onChange={setIps}
            // Like the other filters, no placeholder once set: the
            // pills fill the field.
            placeholder={ips.length ? undefined : "All ips"}
            maw={{ base: "100%", xs: 300 }}
          />
        </Tooltip>
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {error ? (
        <Text c="red" fz="sm">
          {/* A 400 says why, eg. a malformed ip filter entry. */}
          {requestErrorBody(error).error ?? "Failed to load logs."}
        </Text>
      ) : null}
      {Table}
    </>
  );
}

export interface LogsSectionProps extends SectionProps {
  lock: LogsLock;
}

/**
 * The logs of one resource, as a section of its page. The listing
 * is admin only (`ListLogs`), so the section renders nothing for
 * other users rather than an erroring table.
 */
export default function LogsSection({ lock, ...props }: LogsSectionProps) {
  const isAdmin = useUser().data?.admin ?? false;
  if (!isAdmin) return null;
  const byActor = "actor" in lock;
  const byOperation = "operation" in lock;
  return (
    <Section
      title="Logs"
      icon={<ICONS.Log size="1.2rem" />}
      description={
        byActor
          ? "Every request this client made, newest first. Filter by operation, filesystem, target kind, ip range or search within them."
          : byOperation
            ? `Every ${lock.operation.toLowerCase()} request, newest first. Filter by actor, target, ip range or search within them.`
            : "Every request that read or changed this resource, newest first (a filesystem's include its files, an environment's the file reads interpolated with it). Filter by operation, actor, target kind, ip range or search within them."
      }
      {...props}
    >
      <LogsTable
        tableKey={
          byActor
            ? "logs-actor-table-v1"
            : byOperation
              ? `logs-${lock.operation.toLowerCase()}-table-v1`
              : "logs-target-table-v1"
        }
        lock={lock}
        mah="max(250px, calc(100vh - 400px))"
      />
    </Section>
  );
}
