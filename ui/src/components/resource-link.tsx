import { useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Group } from "@mantine/core";
import { Types } from "cicada_client";
import { hexColorByIntention } from "mogh_ui";
import { Link } from "react-router-dom";
import EnvironmentPath, { pathIndent } from "@/components/environment-path";

export type ResourceType =
  | "EncryptionKey"
  | "KeyProvider"
  | "Secret"
  | "SecretProvider"
  | "SecretMapping"
  | "Environment"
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
  | Types.EnvironmentRecord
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
  Environment: "GetEnvironment",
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
    case "Environment":
      return "/environments/" + id;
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
  id: string;
  /** The already known path; fetched by id when absent. */
  path?: string;
  /** Indent the link by depth, for a path-ordered listing that
   * reads as a tree (see EnvironmentPath). */
  indent?: boolean;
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
      renderRoot={(props) => <Link to={`/environments/${id}`} {...props} />}
      gap="xs"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
      onClick={(e) => e.stopPropagation()}
      ml={indent && path ? pathIndent(path) : undefined}
    >
      <Icon size="1rem" color={hexColorByIntention("Good")} />
      {path ? <EnvironmentPath path={path} /> : "Unknown"}
    </Group>
  );
}

/** Users are named by `username`, environments by their `path`,
 * everything else by `name`. */
function label(resource: Resource | undefined) {
  if (!resource) return undefined;
  if ("username" in resource) return resource.username;
  if ("path" in resource && resource.path) return resource.path;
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
            ? "Good"
            : type === "Environment"
              ? "Good"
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
      {type === "Environment" && text ? (
        <EnvironmentPath path={text} />
      ) : (
        (text ?? "Unknown")
      )}
    </Group>
  );
}
