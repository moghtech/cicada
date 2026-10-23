import { awaitsKeyInitialization, useRead } from "@/lib/hooks";
import { fileAccess, useMyAccess, useNodePath } from "@/lib/access";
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
 * (FindNodeMetadata, which decrypts nothing and takes `file:list`),
 * and a file's raw contents (FindNode) where the client holds
 * `file:read` on the file: on the filesystem whole (the record's
 * marks), or through a path entry covering the file's path
 * ([fileAccess]). Without it the contents stay unread (`data`
 * undefined): the file page shows the metadata. A file whose
 * encryption key awaits initialization has no contents to serve:
 * Core refuses the read (409) rather than answer the file without
 * its data. Its `data` is null then: the file page shows the key's
 * state for it (MissingKeyNotice), and its Initialize reads the file
 * again. Any other failure is the read's error, as it is.
 */
function useNode(
  filesystemId: string,
  inode: number,
  filesystem: { record: Types.FilesystemRecord | undefined; pending: boolean },
): {
  node: Types.NodeListItem | undefined;
  data: string | null | undefined;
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
  const access = useMyAccess();
  const files = fileAccess(access, filesystem.record);
  const { path, settled } = useNodePath(node);
  const readable = files.on("file:read", path);
  // A path entry's holder is marked with nothing on the record: its
  // read is known once the file's path is in. (Not gated on the
  // access read itself: a page remounting on it would refetch a
  // failed one without end.)
  const unsettled = !readable && !settled && files.anywhere("file:read");
  const contents = useRead(
    "FindNode",
    { filesystem: filesystemId, inode, interpolated: false },
    { enabled: file && readable },
  );
  if (!file) {
    // A folder, or no node (yet).
    return {
      node,
      data: undefined,
      error: metadata.error,
      isPending: metadata.isPending,
    };
  }
  // A file's page waits for the filesystem's capabilities: they say
  // whether its contents are read.
  if (filesystem.pending || unsettled) {
    return { node, data: undefined, isPending: true };
  }
  if (!readable) return { node, data: undefined, isPending: false };
  if (awaitsKeyInitialization(contents.error)) {
    return { node, data: null, isPending: false };
  }
  return {
    node,
    data: contents.data?.data,
    error: contents.error,
    isPending: contents.isPending,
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

  // The page always loads the raw node. The interpolated contents
  // are a separate query on the file page, so an interpolation
  // failure (missing secret / environment) doesn't break the page.
  const {
    node,
    data,
    error: nodeError,
    isPending: nodePending,
  } = useNode(_filesystem, inode, {
    record: filesystem,
    pending: filesystemPending,
  });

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
        contents={data}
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
