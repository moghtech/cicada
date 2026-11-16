import { useRead } from "@/lib/hooks";
import { useParams } from "react-router-dom";
import { lazy, useEffect } from "react";
import { Center, Loader, Text } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { useDraft } from "@/lib/drafts";
import { Types } from "cicada_client";

const Folder = lazy(() => import("@/pages/node/folder"));
const File = lazy(() => import("@/pages/node/file"));

/**
 * The node at `inode` of `filesystem`: its metadata
 * (FindNodeMetadata, which decrypts nothing and takes `file:list`).
 * A file's page reads its contents itself ([useDecryptedContents]),
 * once the filesystem's capabilities are in: they say whether its
 * contents are read.
 */
function useNode(
  filesystemId: string,
  inode: number,
  filesystemPending: boolean,
): {
  node: Types.NodeListItem | undefined;
  error?: unknown;
  isPending: boolean;
} {
  const metadata = useRead(
    "FindNodeMetadata",
    { filesystem: filesystemId, inode },
    { enabled: inode > 1 },
  );
  const node = metadata.data;
  const file = node?.kind === Types.NodeKind.File;
  return {
    node,
    error: metadata.error,
    isPending: metadata.isPending || (file && filesystemPending),
  };
}

const NodePage = () => {
  const { filesystem: _filesystem, inode: _inode } = useParams() as {
    filesystem: string;
    inode?: string;
  };
  const n_inode = _inode ? Number(_inode) : undefined;
  const inode = n_inode ?? 1;

  const [interpolated, { toggle, close }] = useDisclosure();
  useEffect(close, [_filesystem, inode]);

  const { data: filesystem, isPending: filesystemPending } = useRead(
    "GetFilesystem",
    { id: _filesystem! },
    { enabled: !!_filesystem },
  );

  const {
    node,
    error: nodeError,
    isPending: nodePending,
  } = useNode(_filesystem, inode, filesystemPending);

  // The secret environments to interpolate, applied in order.
  // The user's environments to show the file through, kept across
  // reloads like a draft (`lib/drafts.ts`).
  const [environments, setEnvironments] = useDraft<string[]>(
    node && `node-environments:${node.id}`,
    [],
  );

  if (inode === 1 || node?.kind === "Folder") {
    return (
      <Folder
        filesystem={filesystem}
        node={node?.inode === inode ? node : undefined}
      />
    );
  } else if ((node?.kind === "File" && !nodePending) || nodeError) {
    return (
      <File
        filesystem={filesystem}
        node={node}
        nodeError={nodeError as { result?: unknown }}
        interpolated={interpolated}
        toggleInterpolated={toggle}
        environments={environments}
        setEnvironments={setEnvironments}
      />
    );
  } else if (nodePending) {
    // Not found only once the read answered.
    return (
      <Center>
        <Loader />
      </Center>
    );
  } else {
    return (
      <Center>
        <Text size="lg">404: No node found</Text>
      </Center>
    );
  }
};

export default NodePage;
