import ResourceLink from "@/components/resource-link";
import { ICONS } from "@/lib/icons";
import { Group, Text } from "@mantine/core";
import { Types } from "cicada_client";

/** Banner shown on filesystems claimed by a filesystem provider:
 * their files change through the repository, so the node write
 * controls are disabled. */
export default function ManagedByProvider({
  filesystem,
}: {
  filesystem: Types.FilesystemRecord | undefined;
}) {
  if (!filesystem?.provider) return null;
  return (
    <Group
      gap="xs"
      p="xs"
      style={{
        border: "1px solid var(--mantine-color-default-border)",
        borderRadius: "var(--mantine-radius-md)",
      }}
      w="fit-content"
    >
      <ICONS.FilesystemProvider size="1rem" />
      <Text size="sm">Managed by</Text>
      <ResourceLink type="FilesystemProvider" id={filesystem.provider} />
      <Text size="sm" c="dimmed">
        — files sync from the repository and cannot be edited here.
      </Text>
    </Group>
  );
}
