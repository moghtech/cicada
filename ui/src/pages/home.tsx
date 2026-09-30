import ActivityChart from "@/components/activity-chart";
import { ACTOR_LABELS, LogsTable } from "@/components/logs-table";
import { useRead, useSetTitle, useUser } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import {
  Badge,
  Box,
  Group,
  Progress,
  SegmentedControl,
  SimpleGrid,
  Stack,
  Text,
  Tooltip,
} from "@mantine/core";
import { keepPreviousData } from "@tanstack/react-query";
import { Types } from "cicada_client";
import { type LucideIcon } from "lucide-react";
import {
  type ColorIntention,
  FancyCard,
  fmtTimeUntil,
  Page,
  Section,
  StatusBadge,
} from "mogh_ui";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

/** The counts refresh on this cadence: the dashboard is often left
 * open, and connected device counts move on their own. */
const REFRESH_MS = 30_000;

export default function HomePage() {
  useSetTitle("Dashboard");
  const isAdmin = useUser().data?.admin ?? false;
  const counts = useRead(
    "GetCounts",
    {},
    { refetchInterval: REFRESH_MS, placeholderData: keepPreviousData },
  ).data;

  return (
    <Page title="Dashboard" icon={ICONS.Dashboard}>
      <Stack gap="xl">
        <ResourceTiles counts={counts} isAdmin={isAdmin} />
        <AttentionSection isAdmin={isAdmin} />
        {isAdmin && <ActivitySection />}
        {isAdmin && (
          <Section
            title="Logs"
            icon={<ICONS.Log size="1.3rem" />}
            description="See recent reads and writes within Cicada."
            mt="md"
          >
            <LogsTable
              tableKey="dashboard-logs-v1"
              mah="max(250px, calc(100vh - 400px))"
            />
          </Section>
        )}
      </Stack>
    </Page>
  );
}

// =============
// = TILES =
// =============

interface Tile {
  title: string;
  icon: LucideIcon;
  path: string;
  value: number | undefined;
  /** Secondary figures under the value. */
  details: ReactNode;
}

function ResourceTiles({
  counts,
  isAdmin,
}: {
  counts: Types.GetCountsResponse | undefined;
  isAdmin: boolean;
}) {
  const access = counts?.access;
  const tiles: (Tile | false)[] = [
    {
      title: "Environments",
      icon: ICONS.Environment,
      path: "/environments?tab=environments",
      value: counts?.environments,
      details: (
        <>
          <Detail value={counts?.secrets} label="secrets" />
          <Detail value={counts?.secret_mappings} label="mappings" />
          <Detail value={counts?.secret_providers} label="secret providers" />
        </>
      ),
    },
    {
      title: "Filesystems",
      icon: ICONS.Filesystem,
      path: "/filesystems?tab=filesystems",
      value: counts?.filesystems,
      details: (
        <>
          <Detail value={counts?.files} label="files" />
          <Detail
            value={counts?.filesystem_providers}
            label="filesystem providers"
          />
        </>
      ),
    },
    {
      title: "Encryption keys",
      icon: ICONS.EncryptionKey,
      path: "/encryption-keys?tab=keys",
      value: counts?.encryption_keys,
      details: <Detail value={counts?.key_providers} label="key providers" />,
    },
    isAdmin && {
      title: "Users",
      icon: ICONS.User,
      path: "/access?tab=users",
      value: access?.users,
      details: (
        <>
          <Detail value={access?.enabled_users} label="enabled" />
          <Detail value={access?.api_keys} label="api keys" />
          <Detail value={access?.signing_keys} label="signing keys" />
        </>
      ),
    },
    isAdmin && {
      title: "Devices",
      icon: ICONS.Device,
      path: "/access?tab=devices",
      value: access?.devices,
      details: (
        <>
          <Detail
            value={access?.connected_devices}
            label="connected"
            intent={
              access && access.enabled_devices > 0
                ? access.connected_devices > 0
                  ? "Good"
                  : "Warning"
                : undefined
            }
          />
          <Detail value={access?.enabled_devices} label="enabled" />
        </>
      ),
    },
    isAdmin && {
      title: "Policies",
      icon: ICONS.Policy,
      path: "/access?tab=policies",
      value: access?.policies,
      details: (
        <>
          <Detail value={access?.enabled_policies} label="enabled" />
          <Detail value={access?.onboarding_keys} label="onboarding keys" />
        </>
      ),
    },
  ];
  return (
    <SimpleGrid cols={{ base: 1, md: 2, xl: 3 }} mt="md">
      {tiles.map(
        (tile) =>
          tile && (
            <FancyCard
              key={tile.path}
              renderRoot={(props) => <Link to={tile.path} {...props} />}
              p="md"
              bdrs="md"
            >
              <Group justify="space-between" align="start">
                <Group gap="sm" mb={4}>
                  <tile.icon size="1.2rem" />
                  <Text fw={600}>{tile.title}</Text>
                </Group>
                <Text fz="2rem" fw={600} lh={1.2}>
                  {tile.value === undefined ? "–" : tile.value.toLocaleString()}
                </Text>
              </Group>
              <Group gap="md" mt={-6}>
                {tile.details}
              </Group>
            </FancyCard>
          ),
      )}
    </SimpleGrid>
  );
}

function Detail({
  value,
  label,
  intent,
}: {
  value: number | undefined;
  label: string;
  intent?: ColorIntention;
}) {
  return (
    <Group gap={4} wrap="nowrap">
      {intent && (
        <Box w={8} h={8} bdrs="50%" bg={intent} style={{ flexShrink: 0 }} />
      )}
      <Text fz="sm" c="dimmed">
        <Text span fw={600} c="var(--mantine-color-text)">
          {value === undefined ? "–" : value.toLocaleString()}
        </Text>{" "}
        {label}
      </Text>
    </Group>
  );
}

// =============
// = ATTENTION =
// =============

interface Issue {
  key: string;
  intent: ColorIntention;
  /** Eg. "Sync error". */
  state: string;
  icon: LucideIcon;
  name: string;
  path: string;
  detail: string;
}

/** Onboarding keys expiring within this window are flagged. */
const EXPIRY_WARNING_MS = 7 * 24 * 60 * 60 * 1000;

function AttentionSection({ isAdmin }: { isAdmin: boolean }) {
  const keys = useRead("ListEncryptionKeys", { limit: 0 });
  const filesystems = useRead("ListFilesystems", { limit: 0 });
  const environments = useRead("ListEnvironments", { limit: 0 });
  const onboardingKeys = useRead(
    "ListOnboardingKeys",
    { limit: 0 },
    { enabled: isAdmin },
  );

  const issues = useMemo(() => {
    const issues: Issue[] = [];
    for (const key of keys.data ?? []) {
      if (key.initialized === false) {
        issues.push({
          key: key.id,
          intent: "Critical",
          state: "Uninitialized",
          icon: ICONS.EncryptionKey,
          name: key.name,
          path: `/encryption-keys/${key.id}`,
          detail: "Data under this key cannot be read until it is initialized.",
        });
      }
      const unrotated = Number(key.unrotated_app_secrets ?? 0);
      if (key.app && unrotated > 0) {
        issues.push({
          key: key.id + "-app",
          intent: "Warning",
          state: "Move incomplete",
          icon: ICONS.EncryptionKey,
          name: key.name,
          path: `/encryption-keys/${key.id}`,
          detail: `${unrotated.toLocaleString()} app ${unrotated === 1 ? "secret is" : "secrets are"} still encrypted under another key. Set the app key again to finish.`,
        });
      }
    }
    for (const fs of filesystems.data ?? []) {
      if (fs.last_error) {
        issues.push({
          key: fs.id + "-sync",
          intent: "Critical",
          state: "Sync error",
          icon: ICONS.Filesystem,
          name: fs.name,
          path: `/filesystems/${fs.id}`,
          detail: fs.last_error,
        });
      }
      const unrotated = Number(fs.unrotated_nodes ?? 0);
      if (unrotated > 0) {
        issues.push({
          key: fs.id + "-rotation",
          intent: "Warning",
          state: "Rotation incomplete",
          icon: ICONS.Filesystem,
          name: fs.name,
          path: `/filesystems/${fs.id}`,
          detail: `${unrotated.toLocaleString()} ${unrotated === 1 ? "file is" : "files are"} still encrypted under the previous key. Save the filesystem's key again to finish.`,
        });
      }
    }
    for (const env of environments.data ?? []) {
      const unrotated = Number(env.unrotated_secrets ?? 0);
      if (unrotated > 0) {
        issues.push({
          key: env.id + "-rotation",
          intent: "Warning",
          state: "Rotation incomplete",
          icon: ICONS.Environment,
          name: env.path ?? env.name,
          path: `/environments/${env.id}`,
          detail: `${unrotated.toLocaleString()} ${unrotated === 1 ? "secret is" : "secrets are"} still encrypted under the previous key. Save the environment's key again to finish.`,
        });
      }
    }
    const now = Date.now();
    for (const key of onboardingKeys.data ?? []) {
      if (!key.enabled || !key.expires_at) continue;
      const remaining = new Date(key.expires_at).getTime() - now;
      if (remaining <= 0) {
        issues.push({
          key: key.id,
          intent: "Warning",
          state: "Expired",
          icon: ICONS.OnboardingKey,
          name: key.name,
          path: `/onboarding-keys/${key.id}`,
          detail: `Expired ${new Date(key.expires_at).toLocaleString()}. Devices can no longer onboard with it; disable or delete it.`,
        });
      } else if (remaining < EXPIRY_WARNING_MS) {
        issues.push({
          key: key.id,
          intent: "Warning",
          state: "Expiring",
          icon: ICONS.OnboardingKey,
          name: key.name,
          path: `/onboarding-keys/${key.id}`,
          detail: `Expires in ${fmtTimeUntil(remaining)} (${new Date(key.expires_at).toLocaleString()}).`,
        });
      }
    }
    const rank: Record<string, number> = { Critical: 0, Warning: 1 };
    issues.sort((a, b) => (rank[a.intent] ?? 2) - (rank[b.intent] ?? 2));
    return issues;
  }, [keys.data, filesystems.data, environments.data, onboardingKeys.data]);

  // Nothing to report: the section stays out of the way rather
  // than announcing "all clear".
  if (issues.length === 0) {
    return null;
  }

  const isPending =
    keys.isPending ||
    filesystems.isPending ||
    environments.isPending ||
    (isAdmin && onboardingKeys.isPending);
  const critical = issues.filter((i) => i.intent === "Critical").length;
  const warnings = issues.length - critical;

  return (
    <Section
      title="Health"
      icon={<ICONS.Health size="1.3rem" />}
      description={
        isAdmin
          ? "Encryption keys waiting to be initialized, filesystems that failed to sync, unfinished key rotations, and onboarding keys about to expire."
          : "Encryption keys waiting to be initialized, filesystems that failed to sync, and unfinished key rotations."
      }
      titleRight={
        !isPending && (
          <Group gap="xs">
            {critical > 0 && (
              <Badge color="Critical" variant="light">
                {critical} critical
              </Badge>
            )}
            {warnings > 0 && (
              <Badge color="Warning" variant="light">
                {warnings} {warnings === 1 ? "warning" : "warnings"}
              </Badge>
            )}
          </Group>
        )
      }
      isPending={isPending}
      mt="md"
      withBorder
    >
      <Stack gap="xs">
        {issues.map((issue) => (
          <FancyCard
            key={issue.key}
            renderRoot={(props) => <Link to={issue.path} {...props} />}
            p="sm"
            bdrs="md"
          >
            <Group gap="sm" wrap="nowrap" align="flex-start">
              <StatusBadge text={issue.state} intent={issue.intent} />
              <Group gap={6} wrap="nowrap" style={{ flexShrink: 0 }}>
                <issue.icon size="1rem" />
                <Text fw={600} fz="sm">
                  {issue.name}
                </Text>
              </Group>
              <Text fz="sm" c="dimmed" className="text-ellipsis">
                {issue.detail}
              </Text>
            </Group>
          </FancyCard>
        ))}
      </Stack>
    </Section>
  );
}

// ============
// = ACTIVITY =
// ============

const WINDOWS = [
  { label: "7 days", value: "7" },
  { label: "30 days", value: "30" },
  { label: "90 days", value: "90" },
];

const ACTOR_ICONS: Record<Types.ClientType, LucideIcon> = {
  User: ICONS.User,
  Device: ICONS.Device,
  OnboardingKey: ICONS.OnboardingKey,
  RecoveryKey: ICONS.RecoveryKey,
  System: ICONS.Core,
};

/** The actor pages. Recovery keys have none: their actor is named
 * after the device they recovered, the id is the key's. Nor does
 * Core's own work (System). */
const ACTOR_PATHS: Record<Types.ClientType, string | undefined> = {
  User: "/users",
  Device: "/devices",
  OnboardingKey: "/onboarding-keys",
  RecoveryKey: undefined,
  System: undefined,
};

/** The logs page, narrowed by the given url filters of the logs
 * table (`users`, `devices`, `onboarding_keys`, `filesystems`,
 * `environments`, `methods`, `failed`). */
function logsPath(narrow: Record<string, string> = {}): string {
  return `/access?${new URLSearchParams({ tab: "logs", ...narrow })}`;
}

/** The logs page pinned to the failed requests, so an error the
 * dashboard counted is a click from its message. The window is not
 * carried over: the logs page has no date filter and lists newest
 * first. */
function failedLogsPath(narrow: Record<string, string> = {}): string {
  return logsPath({ failed: "true", ...narrow });
}

/** The failed requests of one client on the logs page, when it can
 * be narrowed to: users, devices and onboarding keys have a
 * selector there. A recovery key's actor is named after the device
 * it recovered and Core's own work (System) is no client, so
 * neither links (a name search would list other clients' rows). */
function failedActorLogsPath(actor: Types.ActorActivity): string | undefined {
  switch (actor.kind) {
    case Types.ClientType.User:
      return failedLogsPath({ users: actor.id });
    case Types.ClientType.Device:
      return failedLogsPath({ devices: actor.id });
    case Types.ClientType.OnboardingKey:
      return failedLogsPath({ onboarding_keys: actor.id });
    case Types.ClientType.RecoveryKey:
    case Types.ClientType.System:
      return undefined;
  }
}

function ActivitySection() {
  const [days, setDays] = useState("7");
  // The browser's zone buckets the days. Core validates it against
  // Postgres's tzdata (400 for a zone it lacks: a locked-down
  // browser's "Etc/Unknown", a zone newer than the server), so the
  // one refused falls back to UTC instead of erroring every refetch.
  const [timezone, setTimezone] = useState(
    () => Intl.DateTimeFormat().resolvedOptions().timeZone,
  );
  const activity = useRead(
    "GetActivity",
    { days: Number(days), timezone, top: 8 },
    { refetchInterval: 60_000, placeholderData: keepPreviousData },
  );
  const data = activity.data;
  const error = activity.error as { status?: number } | null;
  useEffect(() => {
    if (error?.status === 400 && timezone !== "UTC") {
      setTimezone("UTC");
    }
  }, [error, timezone]);

  const totals = useMemo(() => {
    const totals = { reads: 0, writes: 0, errors: 0 };
    for (const bucket of data?.buckets ?? []) {
      totals.reads += bucket.reads;
      totals.writes += bucket.writes;
      totals.errors += bucket.errors;
    }
    return totals;
  }, [data]);
  const requests = totals.reads + totals.writes + totals.errors;

  return (
    <Section
      title="Activity"
      icon={<ICONS.Activity size="1.3rem" />}
      description="Requests on the audit trail, per day in your time zone, and where they went. Only the reads that return secret values or file contents are recorded."
      titleRight={
        <SegmentedControl
          size="xs"
          value={days}
          onChange={setDays}
          data={WINDOWS}
        />
      }
      isPending={activity.isPending}
      error={activity.isError ? "Failed to load activity" : false}
      mt="md"
      withBorder
    >
      <Stack gap="lg">
        <Group gap="xl">
          <Figure label="Requests" value={requests} />
          <Figure label="Reads" value={totals.reads} />
          <Figure label="Writes" value={totals.writes} />
          <Figure
            label="Errors"
            value={totals.errors}
            intent={totals.errors > 0 ? "Critical" : undefined}
            path={totals.errors > 0 ? failedLogsPath() : undefined}
          />
        </Group>
        <ActivityChart buckets={data?.buckets ?? []} />
        <SimpleGrid cols={{ base: 1, md: 2, xl: 4 }} spacing="lg">
          <Ranking
            title="Most active clients"
            icon={ICONS.Access}
            empty="No requests in this window."
            rows={(data?.actors ?? []).map((actor) => ({
              key: actor.id,
              icon: ACTOR_ICONS[actor.kind],
              iconLabel: ACTOR_LABELS[actor.kind],
              name: actor.name,
              path:
                ACTOR_PATHS[actor.kind] &&
                `${ACTOR_PATHS[actor.kind]}/${actor.id}`,
              value: actor.requests,
              errors: actor.errors,
              errorsPath: failedActorLogsPath(actor),
            }))}
          />
          <Ranking
            title="Most accessed filesystems"
            icon={ICONS.Filesystem}
            empty="No filesystem was accessed in this window."
            rows={(data?.filesystems ?? []).map((fs) => ({
              key: fs.id,
              icon: ICONS.Filesystem,
              name: fs.name,
              archived: fs.archived,
              path: `/filesystems/${fs.id}`,
              value: fs.reads + fs.writes + fs.errors,
              errors: fs.errors,
              errorsPath: failedLogsPath({ filesystems: fs.id }),
              breakdown: `${fs.reads.toLocaleString()} reads, ${fs.writes.toLocaleString()} writes`,
            }))}
          />
          <Ranking
            title="Most accessed environments"
            icon={ICONS.Environment}
            empty="No environment was accessed in this window."
            rows={(data?.environments ?? []).map((env) => ({
              key: env.id,
              icon: ICONS.Environment,
              name: env.name,
              archived: env.archived,
              path: `/environments/${env.id}`,
              value: env.reads + env.writes + env.errors,
              errors: env.errors,
              errorsPath: failedLogsPath({ environments: env.id }),
              breakdown: `${env.reads.toLocaleString()} reads, ${env.writes.toLocaleString()} writes`,
            }))}
          />
          <Ranking
            title="Busiest methods"
            icon={ICONS.Log}
            empty="No requests in this window."
            rows={(data?.methods ?? []).map((method) => ({
              key: method.method,
              name: method.method,
              path: logsPath({ methods: method.method }),
              value: method.requests,
              errors: method.errors,
              errorsPath: failedLogsPath({ methods: method.method }),
            }))}
          />
        </SimpleGrid>
      </Stack>
    </Section>
  );
}

function Figure({
  label,
  value,
  intent,
  path,
}: {
  label: string;
  value: number;
  intent?: ColorIntention;
  /** Where the figure links, none: plain text. */
  path?: string;
}) {
  return (
    <Stack gap={0}>
      <Text fz="xs" c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      <Group gap={6}>
        {intent && <Box w={8} h={8} bdrs="50%" bg={intent} />}
        <Text
          fz="xl"
          fw={600}
          lh={1.2}
          className={path ? "hover-underline" : undefined}
          renderRoot={
            path ? (props) => <Link to={path} {...props} /> : undefined
          }
        >
          {value.toLocaleString()}
        </Text>
      </Group>
    </Stack>
  );
}

interface RankingRow {
  key: string;
  icon?: LucideIcon;
  /** The icon's tooltip, eg. the kind of client. */
  iconLabel?: string;
  /** Null when the resource has since been permanently deleted. */
  name: string | undefined;
  archived?: boolean;
  /** Where the name links, none: plain text. */
  path?: string;
  value: number;
  errors: number;
  /** Where the failed count links (the failed requests on the logs
   * page, narrowed to the row), none: a plain badge. */
  errorsPath?: string;
  breakdown?: string;
}

/** The failed count of a ranked row, linking to those requests and
 * their errors when the row can be narrowed to. */
function FailedBadge({ errors, path }: { errors: number; path?: string }) {
  return (
    <Tooltip
      label={
        path ? "Failed requests: see them and their errors" : "Failed requests"
      }
    >
      <Badge
        color="Critical"
        variant="light"
        size="xs"
        className={path ? "hover-underline" : undefined}
        renderRoot={path ? (props) => <Link to={path} {...props} /> : undefined}
      >
        {errors.toLocaleString()} failed
      </Badge>
    </Tooltip>
  );
}

/** A ranked list with a proportional bar per row (one hue: the
 * bars are a single series, the row is the identity). */
function Ranking({
  title,
  icon: Icon,
  rows,
  empty,
}: {
  title: string;
  icon: LucideIcon;
  rows: RankingRow[];
  empty: string;
}) {
  const max = Math.max(1, ...rows.map((row) => row.value));
  return (
    <Stack gap="xs">
      <Group gap="xs">
        <Icon size="1rem" />
        <Text fw={600} fz="sm">
          {title}
        </Text>
      </Group>
      {rows.length === 0 ? (
        <Text c="dimmed" fz="sm">
          {empty}
        </Text>
      ) : (
        rows.map((row) => (
          <Stack key={row.key} gap={2}>
            <Group gap="xs" justify="space-between" wrap="nowrap">
              <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
                {row.icon && (
                  <Tooltip label={row.iconLabel} disabled={!row.iconLabel}>
                    <row.icon size="0.9rem" style={{ flexShrink: 0 }} />
                  </Tooltip>
                )}
                {row.name === undefined ? (
                  <Text fz="sm" c="dimmed" fs="italic">
                    Deleted
                  </Text>
                ) : row.path ? (
                  <Text
                    component={Link}
                    to={row.path}
                    fz="sm"
                    className="hover-underline text-ellipsis"
                  >
                    {row.name}
                  </Text>
                ) : (
                  <Text fz="sm" className="text-ellipsis">
                    {row.name}
                  </Text>
                )}
                {row.archived && (
                  <Badge color="Warning" variant="light" size="xs">
                    Archived
                  </Badge>
                )}
              </Group>
              <Group gap={6} wrap="nowrap">
                {row.errors > 0 && (
                  <FailedBadge errors={row.errors} path={row.errorsPath} />
                )}
                <Tooltip label={row.breakdown} disabled={!row.breakdown}>
                  <Text fz="sm" style={{ fontVariantNumeric: "tabular-nums" }}>
                    {row.value.toLocaleString()}
                  </Text>
                </Tooltip>
              </Group>
            </Group>
            <Progress
              value={(row.value / max) * 100}
              size={6}
              color="Neutral"
              aria-label={`${row.name ?? "Deleted"}: ${row.value} requests`}
            />
          </Stack>
        ))
      )}
    </Stack>
  );
}
