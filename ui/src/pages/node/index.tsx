import { awaitsKeyInitialization, useRead } from "@/lib/hooks";
import { useParams } from "react-router-dom";
import { lazy, useEffect } from "react";
import { Center, Loader, Text } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { useDraft } from "@/lib/drafts";
import { Types } from "cicada_client";

const Folder = lazy(() => import("@/pages/node/folder"));
const File = lazy(() => import("@/pages/node/file"));

/**
 * The raw node at `inode` of `filesystem`, its contents included
 * (FindNode). A file whose encryption key awaits initialization has
 * none to serve: Core refuses the read (409) rather than answer the
 * file without its data. Its metadata still reads (FindNodeMetadata,
 * the same lookup, decrypts nothing), and the node comes back as Core
 * used to answer it, with `data: null`: the file page shows the key's
 * state for it (MissingKeyNotice), and its Initialize reads the file
 * again. Any other failure is the read's error, as it is.
 */
function useRawNode(filesystem: string, inode: number) {
  const read = useRead(
    "FindNode",
    { filesystem, inode, interpolated: false },
    { enabled: inode > 1 },
  );
  const awaitsKey = awaitsKeyInitialization(read.error);
  const metadata = useRead(
    "FindNodeMetadata",
    { filesystem, inode },
    { enabled: inode > 1 && awaitsKey },
  );
  if (!awaitsKey) {
    return { node: read.data, error: read.error, isPending: read.isPending };
  }
  if (metadata.data) {
    const { size: _, ...node } = metadata.data;
    return {
      node: { ...node, data: null } as unknown as Types.NodeEntity,
      error: undefined,
      isPending: false,
    };
  }
  // Without the metadata, the refusal shows as it is.
  return {
    node: undefined,
    error: metadata.error ? read.error : undefined,
    isPending: metadata.isPending,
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

  // The page always loads the raw node. The interpolated contents
  // are a separate query on the file page, so an interpolation
  // failure (missing secret / environment) doesn't break the page.
  const {
    node,
    error: nodeError,
    isPending: nodePending,
  } = useRawNode(_filesystem, inode);

  // The secret environments to interpolate, applied in order.
  // The user's environments to show the file through, kept across
  // reloads like a draft (`lib/drafts.ts`).
  const [environments, setEnvironments] = useDraft<string[]>(
    node && `node-environments:${node.id}`,
    [],
  );

  const filesystem = useRead(
    "GetFilesystem",
    { id: _filesystem! },
    { enabled: !!_filesystem },
  ).data;

  if (inode === 1 || node?.kind === "Folder") {
    return (
      <Folder
        filesystem={filesystem}
        node={node?.inode === inode ? node : undefined}
      />
    );
  } else if (node?.kind === "File" || nodeError) {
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
