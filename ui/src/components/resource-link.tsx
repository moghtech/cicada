import { useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Group } from "@mantine/core";
import { Types } from "cicada_client";
import { hexColorByIntention } from "mogh_ui";
import { Link } from "react-router-dom";

export type ResourceType =
  | "EncryptionKey"
  | "Secret"
  | "SecretProvider"
  | "SecretMapping"
  | "FilesystemProvider"
  | "Filesystem"
  | "Device"
  | "OnboardingKey";

/** The list item / record shape ResourceLink renders. */
type Resource =
  | Types.EncryptionKeyEntity
  | Types.SecretListItem
  | Types.SecretProviderRecord
  | Types.SecretMappingRecord
  | Types.FilesystemProviderRecord
  | Types.FilesystemRecord
  | Types.DeviceRecord
  | Types.OnboardingKeyRecord;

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
  Secret: "GetSecretInfo",
  SecretProvider: "GetSecretProvider",
  SecretMapping: "GetSecretMapping",
  FilesystemProvider: "GetFilesystemProvider",
  Filesystem: "GetFilesystem",
  Device: "GetDevice",
  OnboardingKey: "GetOnboardingKey",
} as const;

function link(type: ResourceType, id: string) {
  switch (type) {
    case "EncryptionKey":
      return "/encryption-keys/" + id;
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
    case "Device":
      return "/devices/" + id;
    case "OnboardingKey":
      return "/onboarding-keys/" + id;
  }
}

export default function ResourceLink({
  type,
  id,
  resource: provided,
}: ResourceLinkProps) {
  const fetched = useRead(GET[type], { id }, { enabled: !provided }).data;
  const resource = provided ?? (fetched as Resource | undefined);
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
        : ["Device", "OnboardingKey", "Policy"].includes(type)
          ? (resource as Types.DeviceRecord).enabled
            ? "Good"
            : "Critical"
          : type === "Filesystem"
            ? "Good"
            : "None";
  return (
    <Group
      renderRoot={(props) => <Link to={link(type, id)} {...props} />}
      gap="xs"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
      onClick={(e) => e.stopPropagation()}
    >
      <Icon size="1rem" color={hexColorByIntention(intention)} />
      {resource?.name ?? "Unknown"}
    </Group>
  );
}
