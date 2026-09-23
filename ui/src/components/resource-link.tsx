import { syncFailing } from "@/lib/filesystem";
import { useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Group } from "@mantine/core";
import { Types } from "cicada_client";
import { hexColorByIntention } from "mogh_ui";
import { Link } from "react-router-dom";
import EnvironmentPath, { indentFor } from "@/components/environment-path";
import { environmentHref } from "@/lib/environment";

export type ResourceType =
  | "EncryptionKey"
  | "KeyProvider"
  | "Secret"
  | "SecretProvider"
  | "SecretMapping"
  | "FilesystemProvider"
  | "Filesystem"
  | "User"
  | "Device"
  | "OnboardingKey"
  | "Policy";

/** The list item / record shape ResourceLink renders. */
type Resource =
  | Types.EncryptionKeyEntity
  | Types.KeyProviderRecord
  | Types.SecretListItem
  | Types.SecretProviderRecord
  | Types.SecretMappingRecord
  | Types.FilesystemProviderRecord
  | Types.FilesystemRecord
  | Types.UserListItem
  | Types.UserEntity
  | Types.DeviceRecord
  | Types.OnboardingKeyRecord
  | Types.PolicyRecord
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
}

/**
 * The per-id read request for each resource type. Secrets use
 * GetSecretInfo: GetSecret decrypts the data, which a link label
 * must not pay for.
 */
const GET = {
  EncryptionKey: "GetEncryptionKey",
  KeyProvider: "GetKeyProvider",
  Secret: "GetSecretInfo",
  SecretProvider: "GetSecretProvider",
  SecretMapping: "GetSecretMapping",
  FilesystemProvider: "GetFilesystemProvider",
  Filesystem: "GetFilesystem",
  User: "GetUser",
  Device: "GetDevice",
  OnboardingKey: "GetOnboardingKey",
  Policy: "GetPolicy",
} as const;

function link(type: ResourceType, id: string) {
  switch (type) {
    case "EncryptionKey":
      return "/encryption-keys/" + id;
    case "KeyProvider":
      return "/key-providers/" + id;
    case "Secret":
      return "/secrets/" + id;
    case "SecretProvider":
      return "/secret-providers/" + id;
    case "SecretMapping":
      return "/secret-mappings/" + id;
    case "FilesystemProvider":
      return "/filesystem-providers/" + id;
    case "Filesystem":
      return "/filesystems/" + id;
    case "User":
      return "/users/" + id;
    case "Device":
      return "/devices/" + id;
    case "OnboardingKey":
      return "/onboarding-keys/" + id;
    case "Policy":
      return "/policies/" + id;
  }
}

/**
 * A link to a secret environment's page. Environments are read
 * with GetEnvironment (which takes `environment`, not `id`), so
 * they get their own link component instead of a ResourceType.
 */
export function EnvironmentLink({
  id,
  path: provided,
  indent,
}: {
  /** The environment id, or its path (eg. a device's configured
   * mount reference). */
  id: string;
  /** The already known path; fetched by `id` when absent. */
  path?: string;
  /** The nesting level to indent the link by, for a path-ordered
   * listing that reads as a tree (see [listedAncestors]). */
  indent?: number;
}) {
  const fetched = useRead(
    "GetEnvironment",
    { environment: id },
    { enabled: !provided },
  ).data;
  const path = provided ?? fetched?.path ?? fetched?.name;
  const Icon = ICONS.Environment;
  return (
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
      {path ? <EnvironmentPath path={path} /> : "Unknown"}
    </Group>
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
}: ResourceLinkProps) {
  const fetched = useRead(GET[type], { id }, { enabled: !provided }).data;
  const resource = provided ?? (fetched as Resource | undefined);
  const text = label(resource);
  const encryptionKeys = useRead("ListEncryptionKeys", { limit: 0 }).data;
  const Icon = ICONS[type];
  const intention =
    type === "EncryptionKey"
      ? (resource as Types.EncryptionKeyEntity)?.initialized
        ? "Good"
        : "Critical"
      : type === "Secret"
        ? (resource as Types.SecretListItem)?.encryption_key &&
          !encryptionKeys?.find(
            (e) => e.id === (resource as Types.SecretListItem)?.encryption_key,
          )?.initialized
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
            : "None";
  return (
    <Group
      renderRoot={(props) => <Link to={link(type, id)} {...props} />}
      gap="0.35rem"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
      onClick={(e) => e.stopPropagation()}
      tt="none"
    >
      <Icon size="1rem" color={hexColorByIntention(intention)} />
      {text ?? "Unknown"}
    </Group>
  );
}
