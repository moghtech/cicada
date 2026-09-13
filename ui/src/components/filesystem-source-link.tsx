import ResourceLink from "@/components/resource-link";
import { Group, Text } from "@mantine/core";
import { Types } from "cicada_client";
import { Link } from "react-router-dom";

/** "Local" for a hand-managed filesystem, or the filesystem
 * provider followed by a link to the source repository root (the
 * record's server-derived `link`). file:// (and other non-https)
 * endpoints aren't browsable, so they render as plain text. */
export default function FilesystemSourceLink({
  filesystem,
}: {
  filesystem: Types.FilesystemRecord | undefined;
}) {
  if (!filesystem) return null;
  if (!filesystem.provider)
    return (
      <Text component="div" tt="none">
        Local
      </Text>
    );
  const repo = filesystem.repo ?? "";
  const link = /^https:\/\//i.test(filesystem.link ?? "")
    ? filesystem.link!.replace(/\.git$/, "")
    : undefined;
  return (
    <Group gap="sm" wrap="nowrap">
      <ResourceLink type="FilesystemProvider" id={filesystem.provider} />
      {link ? (
        <Text
          component={Link}
          to={link}
          target="_blank"
          rel="noreferrer"
          c="dimmed"
          td="underline"
          tt="none"
        >
          {link}
        </Text>
      ) : (
        repo
      )}
    </Group>
  );
}
