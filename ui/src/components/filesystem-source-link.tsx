import ResourceLink from "@/components/resource-link";
import { holds, useMyAccess } from "@/lib/access";
import { useRead } from "@/lib/hooks";
import { Group, Text } from "@mantine/core";
import { Types } from "cicada_client";
import { Link } from "react-router-dom";

/** "Local" for a hand-managed filesystem, or the provider followed
 * by a link to the source (the record's
 * server-derived `link`): the git repository root, or the remote
 * Cicada filesystem's page. file:// (and other non-https) endpoints
 * aren't browsable, so they render as plain text. */
export default function FilesystemSourceLink({
  filesystem,
}: {
  filesystem: Types.FilesystemRecord | undefined;
}) {
  // The provider's kind (the provider link reads the same record):
  // a remote Cicada filesystem's page keeps a name ending in ".git".
  // A client holding nothing on providers reads none: the record
  // names the provider, and the link is shown as it is.
  const access = useMyAccess();
  const kind = useRead(
    "GetProvider",
    { id: filesystem?.provider ?? "" },
    { enabled: !!filesystem?.provider && holds(access, "provider:list") },
  ).data?.kind;
  if (!filesystem) return null;
  if (!filesystem.provider)
    return (
      <Text component="div" tt="none">
        Local
      </Text>
    );
  const repo = filesystem.repo ?? "";
  const https = /^https:\/\//i.test(filesystem.link ?? "");
  const link = !https
    ? undefined
    : kind === Types.ProviderKind.Cicada
      ? filesystem.link!
      : filesystem.link!.replace(/\.git$/, "");
  return (
    <Group gap="sm" wrap="nowrap">
      <ResourceLink
        type="Provider"
        id={filesystem.provider}
        name={filesystem.provider_name}
      />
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
