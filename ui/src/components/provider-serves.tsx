import { SERVES_LABELS } from "@/kinds/provider";
import { Badge, Group } from "@mantine/core";
import { Types } from "cicada_client";

/** What a provider serves (its derived `serves`): one badge per
 * resource type an encryption key, a secret mapping or a filesystem
 * may be linked to it for. */
export default function ServesBadges({
  serves,
  size = "sm",
}: {
  serves: Types.ProviderResource[];
  size?: "xs" | "sm";
}) {
  return (
    <Group gap={4} wrap="nowrap">
      {serves.map((resource) => (
        <Badge key={resource} variant="light" size={size}>
          {SERVES_LABELS[resource]}
        </Badge>
      ))}
    </Group>
  );
}
