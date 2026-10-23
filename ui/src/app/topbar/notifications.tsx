import {
  ActionIcon,
  Box,
  Button,
  Center,
  Group,
  type GroupProps,
  Loader,
  Menu,
  Stack,
  Text,
  Tooltip,
} from "@mantine/core";
import { useDisclosure, useLocalStorage } from "@mantine/hooks";
import { Types } from "cicada_client";
import { fmtDate, fmtUpperCamelcase, hexColorByIntention } from "mogh_ui";
import { useEffect } from "react";
import { Link } from "react-router-dom";
import { useRead, useUser } from "@/lib/hooks";
import { holds, useMyAccess } from "@/lib/access";
import { ICONS } from "@/lib/icons";
import {
  ACTOR_ICONS,
  actorLabel,
  actorLink,
  OPERATION_COLORS,
  TARGET_ICONS,
  targetLabel,
  targetLink,
} from "@/lib/log";

/** The writes of the trail: every operation but the reads and the
 * logins. An archive is the first stage of a delete. */
const WRITES = [
  Types.LogOperation.Create,
  Types.LogOperation.Update,
  Types.LogOperation.Archive,
  Types.LogOperation.Delete,
];

/** Notification targets: Environments, filesystems and
 * encryption keys, with what they hold (secrets and mappings, files
 * and checkpoints) and what backs them (the providers). The access
 * side (users and their logins, devices, policies, keys and tokens)
 * is left to the Logs page: every login and token writes there, and
 * those would drown the changes to the content. */
const TARGET_KINDS = [
  Types.LogTargetKind.Environment,
  Types.LogTargetKind.Secret,
  Types.LogTargetKind.SecretMapping,
  Types.LogTargetKind.Filesystem,
  Types.LogTargetKind.Node,
  Types.LogTargetKind.Checkpoint,
  Types.LogTargetKind.EncryptionKey,
  Types.LogTargetKind.Provider,
];

/** How many of the latest writes the dropdown lists. */
const LIMIT = 20;

/** New writes are asked for on this cadence, while the tab is
 * visible. */
const REFRESH_MS = 10_000;

/** The logs page, filtered like the dropdown. */
const ALL_WRITES_LINK = `/logs?operations=${WRITES.join(",")}&kinds=${TARGET_KINDS.join(",")}`;

const OPERATION_ICONS: Record<Types.LogOperation, typeof ICONS.User> = {
  Read: ICONS.View,
  Create: ICONS.Create,
  Update: ICONS.Edit,
  Archive: ICONS.Archive,
  Delete: ICONS.Delete,
  Login: ICONS.LoginProvider,
};

/**
 * The latest writes to the content of Cicada (creates, updates,
 * archives and deletes of the environments, filesystems and
 * encryption keys, failed ones included; see `TARGET_KINDS`),
 * newest first, with a dot on the bell while someone else made
 * writes the user has not seen. The trail takes `log:read`
 * (`ListLogs`), so the other clients get no bell, like they get no
 * Logs page.
 */
export default function TopbarNotifications() {
  const user = useUser().data;
  const access = useMyAccess();
  if (!user || !holds(access, "log:read")) return null;
  return <Notifications key={user.id} userId={user.id} />;
}

function Notifications({ userId }: { userId: string }) {
  const [opened, { open, close }] = useDisclosure();
  const {
    data: logs,
    error,
    refetch,
  } = useRead(
    "ListLogs",
    { operations: WRITES, target_kinds: TARGET_KINDS, limit: LIMIT },
    { refetchInterval: REFRESH_MS },
  );

  // The record time of the newest write the user has seen listed,
  // per user and browser. Record times are Core's, so the browser's
  // clock is never compared against them.
  const [seen, setSeen] = useLocalStorage({
    key: `${userId}-notifications-seen-v1`,
    defaultValue: "",
    getInitialValueInEffect: false,
  });
  const seenAt = seen ? Date.parse(seen) : 0;
  const newest = logs?.[0]?.created_at;
  // Everything listed while the dropdown is open is seen, the
  // writes which arrive meanwhile included.
  useEffect(() => {
    if (opened && newest && Date.parse(newest) > seenAt) setSeen(newest);
  }, [opened, newest, seenAt, setSeen]);
  // The user's own writes are no news to them: they are listed, but
  // only someone else's (another user's, a device's, Core's own)
  // light the dot.
  const unseen = (logs ?? []).some(
    (log) => log.actor.id !== userId && Date.parse(log.created_at) > seenAt,
  );

  return (
    <Menu
      opened={opened}
      position="bottom"
      offset={16}
      onOpen={() => {
        open();
        refetch();
      }}
      onClose={close}
    >
      <Menu.Target>
        <ActionIcon
          aria-label={
            unseen ? "Notifications (unseen writes)" : "Notifications"
          }
          size="xl"
          variant="subtle"
          c="inherit"
        >
          <Center pos="relative">
            <ICONS.Notifications size="1.3rem" />
            <Box
              pos="absolute"
              top={-5}
              right={-5}
              w={10}
              h={10}
              bdrs="50%"
              bg={hexColorByIntention("Neutral")}
              opacity={unseen ? 1 : 0}
              style={{ transition: "opacity 300ms ease" }}
            />
          </Center>
        </ActionIcon>
      </Menu.Target>
      <Menu.Dropdown p={0}>
        <Group
          justify="space-between"
          wrap="nowrap"
          pl="md"
          pr="xs"
          py={6}
          style={{
            borderBottom: "1px solid var(--mantine-color-accent-border-4)",
          }}
        >
          <Text fz="sm" opacity={0.8}>
            Recent writes
          </Text>
          <Button
            variant="subtle"
            size="compact-sm"
            c="inherit"
            leftSection={<ICONS.Log size="0.9rem" />}
            renderRoot={(props) => <Link to={ALL_WRITES_LINK} {...props} />}
            onClick={close}
          >
            Show all
          </Button>
        </Group>
        <Box
          mah="min(500px, calc(100vh - 130px))"
          w={{ base: "92vw", md: 500 }}
          style={{ overflow: "auto" }}
        >
          {logs?.length ? (
            logs.map((log, i) => (
              <Notification
                key={log.id}
                log={log}
                accent={i % 2 === 0}
                onNavigate={close}
              />
            ))
          ) : (
            <Center c="dimmed" fz="sm" py="lg">
              {logs ? (
                "No writes yet."
              ) : error ? (
                "Failed to load the recent writes."
              ) : (
                <Loader size="sm" />
              )}
            </Center>
          )}
        </Box>
      </Menu.Dropdown>
    </Menu>
  );
}

/** One write: what was done and when, then to what and by whom. A
 * failed one says why. */
function Notification({
  log,
  accent,
  onNavigate,
}: {
  log: Types.LogRecord;
  accent: boolean;
  /** A link of the row was followed. */
  onNavigate: () => void;
}) {
  const { target, actor } = log;
  const Icon = log.error ? ICONS.Clear : OPERATION_ICONS[log.operation];
  const intent = log.error ? "Critical" : OPERATION_COLORS[log.operation];
  const created = new Date(log.created_at);
  return (
    <Stack
      gap={2}
      px="md"
      py="xs"
      bg={accent ? "accent.0" : undefined}
      style={{
        borderBottom: "1px solid var(--mantine-color-accent-border-4)",
      }}
    >
      <Group justify="space-between" wrap="nowrap" gap="md">
        <Group gap="xs" wrap="nowrap" miw={0}>
          {/* The method names the request, the icon what came of
              it: a delete request archives first. */}
          <Tooltip
            label={log.error ? `${log.operation} (failed)` : log.operation}
            openDelay={500}
          >
            <Center style={{ flexShrink: 0 }}>
              <Icon size="1rem" color={hexColorByIntention(intent)} />
            </Center>
          </Tooltip>
          <Text truncate>{fmtUpperCamelcase(log.method)}</Text>
        </Group>
        <Text
          c="dimmed"
          fz="sm"
          title={created.toLocaleString()}
          style={{ flexShrink: 0 }}
        >
          {fmtDate(created)}
        </Text>
      </Group>
      <Group wrap="nowrap" gap="md" c="dimmed">
        {target && (
          // The room the actor leaves, so the environment's share of
          // it is a share of a known width.
          <Group gap="xs" wrap="nowrap" miw={0} flex={1}>
            <Reference
              icon={TARGET_ICONS[target.kind]}
              name={target.name ?? target.id ?? ""}
              label={targetLabel(target)}
              link={targetLink(target)}
              onNavigate={onNavigate}
            />
            {/* A secret's environment: its name alone is one of
                many. A long secret name gives way to it. */}
            {target.environments.map((environment, i) => (
              <Reference
                key={i}
                icon={ICONS.Environment}
                name={environment.name}
                label="Environment"
                link={
                  environment.id ? `/environments/${environment.id}` : undefined
                }
                onNavigate={onNavigate}
                maw="50%"
                style={{ flexShrink: 0 }}
              />
            ))}
          </Group>
        )}
        <Reference
          icon={ACTOR_ICONS[actor.kind]}
          name={actor.name}
          label={actorLabel(actor)}
          link={actorLink(actor)}
          onNavigate={onNavigate}
          ml="auto"
          maw="40%"
          style={{ flexShrink: 0 }}
        />
      </Group>
      {log.error && (
        <Text c="red" fz="xs" lineClamp={2} title={log.error}>
          {log.error}
        </Text>
      )}
    </Stack>
  );
}

/** A resource or client named in a row, linked to its page when it
 * has one. */
function Reference({
  icon: Icon,
  name,
  label,
  link,
  onNavigate,
  ...groupProps
}: {
  icon: typeof ICONS.User;
  name: string;
  /** The tooltip: what kind of thing this is. */
  label: string;
  link: string | undefined;
  onNavigate: () => void;
} & GroupProps) {
  return (
    <Tooltip label={label} openDelay={500}>
      <Group
        gap={6}
        wrap="nowrap"
        miw={0}
        className={link ? "hover-underline" : undefined}
        renderRoot={link ? (props) => <Link to={link} {...props} /> : undefined}
        onClick={link ? onNavigate : undefined}
        {...groupProps}
      >
        <Icon size="0.9rem" style={{ flexShrink: 0 }} />
        <Text fz="sm" truncate>
          {name}
        </Text>
      </Group>
    </Tooltip>
  );
}
