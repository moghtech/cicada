import { syncFailing } from "@/lib/filesystem";
import { useKeyInitialized, useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { nodeDragSourceProps } from "@/lib/node-drag";
import { Center, Group, Loader } from "@mantine/core";
import { Types } from "cicada_client";
import { hexColorByIntention } from "mogh_ui";
import { Link } from "react-router-dom";

export interface NodeLinkProps {
  node: Types.NodeListItem | undefined;
}

export default function NodeLink({ node }: NodeLinkProps) {
  const keyInitialized = useKeyInitialized(
    node?.kind === Types.NodeKind.File ? node.encryption_key : undefined,
  );
  // The node pages read the same filesystem, so a folder's links
  // share that one cached read.
  const filesystem = useRead(
    "GetFilesystem",
    { id: node?.filesystem ?? "" },
    { enabled: !!node },
  ).data;

  if (!node) {
    return (
      <Center>
        <Loader />
      </Center>
    );
  }

  const Icon = ICONS[node.kind];
  // A failing sync of a sourced filesystem shows on every node
  // below it (as on their pages); a file whose key is not loaded is
  // worse.
  const failing = syncFailing(filesystem);
  const intention =
    node.kind === Types.NodeKind.File
      ? !keyInitialized
        ? "Critical"
        : failing
          ? "Warning"
          : "Good"
      : failing
        ? "Warning"
        : "None";

  // A move by drag and drop is a node tree write: it takes write
  // access to the filesystem, which a sourced one refuses.
  const draggable = !!filesystem?.write && !filesystem.provider;

  return (
    <Group
      // Drag source only: dropping onto folders is handled at the row
      // level (folder table rows), so a drop on the link doesn't fire
      // MoveNode twice.
      {...(draggable ? nodeDragSourceProps(node.id) : {})}
      renderRoot={(props) => (
        <Link to={`/filesystems/${node.filesystem}/${node.inode}`} {...props} />
      )}
      gap="xs"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
      onClick={(e) => e.stopPropagation()}
      px="12"
      py="6"
      bdrs="sm"
    >
      <Icon size="1rem" color={hexColorByIntention(intention)} />
      {node?.name ?? "Unknown"}
    </Group>
  );
}
