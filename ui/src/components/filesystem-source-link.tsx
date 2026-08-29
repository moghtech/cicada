import { Anchor, Text } from "@mantine/core";
import { Types } from "cicada_client";

/** "Local" for a hand-managed filesystem, or a link to the
 * source repository root (the record's server-derived `link`).
 * file:// (and other non-https) endpoints aren't browsable, so
 * they render as plain text. */
export default function FilesystemSourceLink({
  filesystem,
}: {
  filesystem: Types.FilesystemRecord | undefined;
}) {
  if (!filesystem) return null;
  if (!filesystem.provider) return <Text tt="none">Local</Text>;
  const repo = filesystem.repo ?? "";
  if (!/^https:\/\//i.test(filesystem.link ?? "")) {
    return <>{repo}</>;
  }
  const link = filesystem.link!.replace(/\.git$/, "");
  return (
    <Anchor
      href={link}
      target="_blank"
      rel="noreferrer"
      c="dimmed"
      underline="always"
      tt="none"
    >
      {link}
    </Anchor>
  );
}
