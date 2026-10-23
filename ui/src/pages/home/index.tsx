import ActivityChart from "@/components/activity-chart";
import { LogsTable } from "@/components/logs-table";
import { useRead, useSetTitle } from "@/lib/hooks";
import { holds, holdsArea, type MyAccess, useMyAccess } from "@/lib/access";
import { ICONS } from "@/lib/icons";
import { ACTOR_ICONS, ACTOR_LABELS, actorLink } from "@/lib/log";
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

/** The counts and the health refresh on this cadence: the dashboard
 * is often left open, connected device counts move on their own,
 * and onboarding keys expire. */
const REFRESH_MS = 30_000;

export default function HomePage() {
  useSetTitle("Dashboard");
  const access = useMyAccess();
  // The counts take `count:read`, the activity and the logs
  // `log:read`.
  const canCount = holds(access, "count:read");
  const canLog = holds(access, "log:read");
  const counts = useRead(
    "GetCounts",
    {},
    {
      refetchInterval: REFRESH_MS,
      placeholderData: keepPreviousData,
      enabled: canCount,
    },
  ).data;

  return (
    <Page title="Dashboard" icon={ICONS.Dashboard}>
      <Stack gap="xl">
        {canCount && <ResourceTiles counts={counts} access={access} />}
        <AttentionSection access={access} />
        {canLog && <ActivitySection />}
        {canLog && (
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
  access: myAccess,
}: {
  counts: Types.GetCountsResponse | undefined;
  /** The access tiles show to the clients holding what their pages'
   * listings take, as the sidebar links. */
  access: MyAccess;
}) {
  const access = counts?.access;
  const tiles: (Tile | false)[] = [
    {
      title: "Environments",
      icon: ICONS.Environment,
      path: "/environments",
      value: counts?.environments,
      details: (
        <>
          <Detail value={counts?.secrets} label="secrets" />
          <Detail value={counts?.secret_mappings} label="mappings" />
        </>
      ),
    },
    {
      title: "Filesystems",
      icon: ICONS.Filesystem,
      path: "/filesystems",
      value: counts?.filesystems,
      details: <Detail value={counts?.files} label="files" />,
    },
    {
      title: "Encryption keys",
      icon: ICONS.EncryptionKey,
      path: "/encryption-keys",
      value: counts?.encryption_keys,
      details: null,
    },
    {
      title: "Providers",
      icon: ICONS.Provider,
      path: "/providers",
      value: counts?.providers,
      details: null,
    },
    holds(myAccess, "user:read") && {
      title: "Users",
      icon: ICONS.User,
      path: "/users",
      value: access?.users,
      details: (
        <>
          <Detail value={access?.enabled_users} label="enabled" />
          <Detail value={access?.api_keys} label="api keys" />
          <Detail value={access?.signing_keys} label="signing keys" />
        </>
      ),
    },
    // Any device capability lists the devices.
    holdsArea(myAccess, "device") && {
      title: "Devices",
      icon: ICONS.Device,
      path: "/devices",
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
    holds(myAccess, "policy:read") && {
      title: "Policies",
      icon: ICONS.Policy,
      path: "/policies",
      value: access?.policies,
      details: (
        <>
          <Detail value={access?.enabled_policies} label="enabled" />
          {/* Counted where an onboarding key capability lists them. */}
          {holdsArea(myAccess, "onboarding_key") && (
            <Detail value={access?.onboarding_keys} label="onboarding keys" />
          )}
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

/** "1 file is" / "2 files are": what is left, as its sentence
 * starts. */
const stillLeft = (count: number, one: string, many: string) =>
  `${count.toLocaleString()} ${count === 1 ? `${one} is` : `${many} are`}`;

/** How a health issue shows: its state, the page of the entity it
 * is about, and what is wrong in a sentence. */
function issueView(issue: Types.HealthIssue): Issue {
  /** The issue on its entity's page under `pages`, by the entity's
   * name (an environment's path). */
  const on = (icon: LucideIcon, pages: string) => ({
    key: `${issue.kind}-${issue.id}`,
    intent: issue.severity,
    icon,
    name: issue.name,
    path: `${pages}/${issue.id}`,
  });
  // What an unfinished move, conversion or rotation left.
  const remaining = Number(issue.remaining ?? 0);
  // When an onboarding key expires, or expired.
  const expiresAt = new Date(issue.expires_at ?? 0);
  switch (issue.kind) {
    case Types.HealthIssueKind.KeyUninitialized:
      return {
        ...on(ICONS.EncryptionKey, "/encryption-keys"),
        state: "Uninitialized",
        detail: "Data under this key cannot be read until it is initialized.",
      };
    case Types.HealthIssueKind.AppKeyMoveIncomplete:
      return {
        ...on(ICONS.EncryptionKey, "/encryption-keys"),
        state: "Move incomplete",
        detail: `${stillLeft(remaining, "app secret", "app secrets")} still encrypted under another key. Set the app key again to finish.`,
      };
    case Types.HealthIssueKind.CipherConversionIncomplete:
      return {
        ...on(ICONS.EncryptionKey, "/encryption-keys"),
        state: "Re-encryption incomplete",
        detail: `${stillLeft(remaining, "item under this key", "items under this key")} still encrypted with another cipher. Set the cipher again to finish.`,
      };
    case Types.HealthIssueKind.SyncFailed:
      return {
        ...on(ICONS.Filesystem, "/filesystems"),
        state: "Sync error",
        detail: issue.error ?? "",
      };
    case Types.HealthIssueKind.FilesystemRotationIncomplete:
      return {
        ...on(ICONS.Filesystem, "/filesystems"),
        state: "Rotation incomplete",
        detail: `${stillLeft(remaining, "file", "files")} still encrypted under the previous key. Save the filesystem's key again to finish.`,
      };
    case Types.HealthIssueKind.EnvironmentRotationIncomplete:
      return {
        ...on(ICONS.Environment, "/environments"),
        state: "Rotation incomplete",
        detail: `${stillLeft(remaining, "secret", "secrets")} still encrypted under the previous key. Save the environment's key again to finish.`,
      };
    case Types.HealthIssueKind.OnboardingKeyExpired:
      return {
        ...on(ICONS.OnboardingKey, "/onboarding-keys"),
        state: "Expired",
        detail: `Expired ${expiresAt.toLocaleString()}. Devices can no longer onboard with it; disable or delete it.`,
      };
    case Types.HealthIssueKind.OnboardingKeyExpiring:
      return {
        ...on(ICONS.OnboardingKey, "/onboarding-keys"),
        state: "Expiring",
        detail: `Expires in ${fmtTimeUntil(expiresAt.getTime() - Date.now())} (${expiresAt.toLocaleString()}).`,
      };
  }
}

function AttentionSection({ access }: { access: MyAccess }) {
  // Health takes `health:read`. Core keeps each issue within what
  // the client's listings show, and sorts them: the critical ones
  // first, then by kind.
  const health = useRead(
    "GetHealth",
    {},
    {
      refetchInterval: REFRESH_MS,
      placeholderData: keepPreviousData,
      enabled: holds(access, "health:read"),
    },
  ).data;
  const issues = (health ?? []).map(issueView);

  // Nothing to report: the section stays out of the way rather
  // than announcing "all clear".
  if (issues.length === 0) {
    return null;
  }

  const critical = issues.filter((i) => i.intent === "Critical").length;
  const warnings = issues.length - critical;

  return (
    <Section
      title="Health"
      icon={<ICONS.Health size="1.3rem" />}
      description="Encryption keys waiting to be initialized, filesystems that failed to sync, unfinished key moves, re-encryptions and rotations, and onboarding keys about to expire."
      titleRight={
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
      }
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

/** The logs page, narrowed by the given url filters of the logs
 * table (`users`, `devices`, `onboarding_keys`, `filesystems`,
 * `environments`, `methods`, `failed`). */
function logsPath(narrow: Record<string, string>): string {
  return `/logs?${new URLSearchParams(narrow)}`;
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
              path: actorLink(actor),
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
  /** Null when the resource has since been permanently deleted (the
   * wire sends `null`, though typeshare types it optional). */
  name: string | null | undefined;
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
export function Ranking({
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
                {row.name == null ? (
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
