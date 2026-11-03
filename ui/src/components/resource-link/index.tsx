import { ENTITY_PATHS } from "@/lib/entity-paths";
import { syncFailing } from "@/lib/filesystem";
import { holds, useMyAccess } from "@/lib/access";
import { useKeyInitialized, useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Group, Text, Tooltip } from "@mantine/core";
import { Types } from "cicada_client";
import { type ColorIntention, hexColorByIntention } from "mogh_ui";
import { Link } from "react-router-dom";
import EnvironmentPath, { indentFor } from "@/components/environment-path";
import { environmentHref } from "@/lib/environment";
import {
  pathEntry,
  pathEntryHint,
  pathEntryOf,
  roleModified,
  SUBTREE_SUFFIX,
  subtreeHint,
} from "@/lib/capabilities";

export type ResourceType =
  | "EncryptionKey"
  | "Provider"
  | "Secret"
  | "SecretMapping"
  | "Filesystem"
  | "User"
  | "Device"
  | "OnboardingKey"
  | "Policy"
  | "Role";

/** The list item / record shape ResourceLink renders. */
type Resource =
  | Types.EncryptionKeyEntity
  | Types.ProviderRecord
  | Types.SecretListItem
  | Types.SecretMappingRecord
  | Types.FilesystemRecord
  | Types.UserListItem
  | Types.UserEntity
  | Types.DeviceRecord
  | Types.OnboardingKeyRecord
  | Types.PolicyRecord
  | Types.RoleEntity
  | { name: string }
  | { username: string };

export interface ResourceLinkProps {
  type: ResourceType;
  id: string;
  /**
   * The already loaded resource (eg. the table row the link
   * renders in). When absent, it is fetched by id.
   */
  resource?: Resource;
  /**
   * The icon's color, in place of the one the resource's state
   * gives. For a link named by a read that carries no state (the
   * access reads name what a grant reaches): a name alone would
   * color an encryption key as uninitialized.
   */
  intention?: ColorIntention;
  /**
   * The resource's name as the record pointing at it carries it (an
   * environment's `encryption_key_name`, a mapping's
   * `provider_name`). A client holding nothing on keys or providers
   * reads neither (a refused read is audited): the link shows this
   * name instead.
   */
  name?: string;
}

/**
 * The per-id read request for each resource type. Secrets use
 * GetSecretInfo: GetSecret decrypts the data, which a link label
 * must not pay for.
 */
const GET = {
  EncryptionKey: "GetEncryptionKey",
  Provider: "GetProvider",
  Secret: "GetSecretInfo",
  SecretMapping: "GetSecretMapping",
  Filesystem: "GetFilesystem",
  User: "GetUser",
  Device: "GetDevice",
  OnboardingKey: "GetOnboardingKey",
  Policy: "GetPolicy",
  // By id, or a built-in role by its name.
  Role: "GetRole",
} as const;

function link(type: ResourceType, id: string) {
  // Every resource type has a page (typed: no `undefined` path).
  const path: string = ENTITY_PATHS[type];
  return `${path}/${id}`;
}

/**
 * A link to a secret environment's page. Environments are read
 * with GetEnvironment (which takes `environment`, not `id`), so
 * they get their own link component instead of a ResourceType.
 *
 * With `subtree`, it stands for a policy's subtree entry anchored
 * at the environment (`"<id>/*"`): it reads `<path>/*`, and its hint
 * tells what that covers.
 */
export function EnvironmentLink({
  id,
  path: provided,
  indent,
  subtree,
}: {
  /** The environment id, or its path (eg. a device's configured
   * mount reference). */
  id: string;
  /** The already known path; fetched by `id` when absent. */
  path?: string;
  /** The nesting level to indent the link by, for a path-ordered
   * listing that reads as a tree (see [listedAncestors]). */
  indent?: number;
  /** Every environment below this one, not this one. */
  subtree?: boolean;
}) {
  const fetched = useRead(
    "GetEnvironment",
    { environment: id },
    { enabled: !provided },
  ).data;
  const path = provided ?? fetched?.path ?? fetched?.name;
  const Icon = ICONS.Environment;
  const link = (
    <Group
      // The resolved id when fetched, else the reference as given
      // (encoded: a path holds `/`).
      renderRoot={(props) => (
        <Link to={environmentHref(fetched?.id ?? id)} {...props} />
      )}
      gap="xs"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
      onClick={(e) => e.stopPropagation()}
      ml={indent ? indentFor(indent) : undefined}
      // Paths are case sensitive: keep their case in uppercased
      // surroundings (eg. an entity header's status line).
      tt="none"
    >
      <Icon size="1rem" color={hexColorByIntention("Good")} />
      {path ? (
        <EnvironmentPath path={subtree ? path + SUBTREE_SUFFIX : path} />
      ) : (
        "Unknown"
      )}
    </Group>
  );
  return subtree && path ? (
    <Tooltip label={subtreeHint(path)} multiline maw={300}>
      {link}
    </Tooltip>
  ) : (
    link
  );
}

/**
 * A link for a path entry of a policy's filesystems (`"<id>/<path>"`,
 * `"<id>/<path>/*"`): it reads `<filesystem>/<path>` as the record
 * names it (`name`, else the filesystem's name is fetched by id),
 * links to the filesystem's page, and its hint tells what the entry
 * covers. Nothing for an entry that is no path entry.
 */
export function PathEntryLink({
  entry,
  name: provided,
}: {
  /** The entry as the policy writes it. */
  entry: string;
  /** The entry as the record names it (`configs/certs/*`). */
  name?: string;
}) {
  const parsed = pathEntry(entry);
  const fetched = useRead(
    "GetFilesystem",
    { id: parsed?.filesystem ?? "" },
    { enabled: !!parsed && !provided },
  ).data;
  if (!parsed) return null;
  const filesystem =
    (provided && pathEntry(provided)?.filesystem) ??
    fetched?.name ??
    parsed.filesystem;
  const name = provided ?? pathEntryOf({ ...parsed, filesystem });
  const Icon = ICONS.Filesystem;
  return (
    <Tooltip label={pathEntryHint(parsed, filesystem)} multiline maw={300}>
      <Group
        renderRoot={(props) => (
          <Link to={link("Filesystem", parsed.filesystem)} {...props} />
        )}
        gap="xs"
        wrap="nowrap"
        w="fit-content"
        className="hover-underline"
        onClick={(e) => e.stopPropagation()}
        // Paths are case sensitive: keep their case.
        tt="none"
      >
        <Icon size="1rem" color={hexColorByIntention("Good")} />
        <EnvironmentPath path={name} />
      </Group>
    </Tooltip>
  );
}

/** Users are named by `username`, everything else by `name`. */
function label(resource: Resource | undefined) {
  if (!resource) return undefined;
  if ("username" in resource) return resource.username;
  return resource.name;
}

export default function ResourceLink({
  type,
  id,
  resource: provided,
  name,
  intention: override,
}: ResourceLinkProps) {
  // The access matters only for a key or provider to be read.
  const access = useMyAccess({
    enabled: !provided && (type === "EncryptionKey" || type === "Provider"),
  });
  const mayRead =
    type === "EncryptionKey"
      ? holds(access, "encryption_key:list")
      : type === "Provider"
        ? holds(access, "provider:list")
        : true;
  const fetched = useRead(
    GET[type],
    { id },
    { enabled: !provided && (mayRead || !name) },
  ).data;
  const resource = provided ?? (fetched as Resource | undefined);
  const text = label(resource) ?? name;
  const secretKey =
    type === "Secret"
      ? (resource as Types.SecretListItem | undefined)?.encryption_key
      : undefined;
  const secretKeyInitialized = useKeyInitialized(secretKey);
  const Icon = ICONS[type];
  const intention: ColorIntention =
    override ??
    (type === "EncryptionKey"
      ? // Named alone: nothing known of its state.
        !resource
        ? "None"
        : (resource as Types.EncryptionKeyEntity).initialized
          ? "Good"
          : "Critical"
      : type === "Secret"
        ? secretKey && !secretKeyInitialized
          ? "Critical"
          : "Good"
        : ["User", "Device", "OnboardingKey", "Policy"].includes(type)
          ? (resource as Types.DeviceRecord)?.enabled
            ? "Good"
            : "Critical"
          : type === "Filesystem"
            ? syncFailing(resource as Types.FilesystemRecord | undefined)
              ? "Warning"
              : "Good"
            : type === "Role"
              ? // A built-in role off its built-in definition.
                resource &&
                "builtin" in resource &&
                roleModified(resource as Types.RoleEntity)
                ? "Warning"
                : "Good"
              : "None");
  return (
    <Group
      renderRoot={(props) => <Link to={link(type, id)} {...props} />}
      gap="xs"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
      onClick={(e) => e.stopPropagation()}
      tt="none"
    >
      <Icon size="1rem" color={hexColorByIntention(intention)} />
      <Text span>{text ?? "Unknown"}</Text>
    </Group>
  );
}
