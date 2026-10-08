import { useRead } from "@/lib/hooks";
import { useParams } from "react-router-dom";
import { lazy, useEffect } from "react";
import { Center, Loader, Text } from "@mantine/core";
import { useDisclosure, useLocalStorage } from "@mantine/hooks";

const Folder = lazy(() => import("@/pages/node/folder"));
const File = lazy(() => import("@/pages/node/file"));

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
    data: node,
    error: nodeError,
    isPending: nodePending,
  } = useRead(
    "FindNode",
    { filesystem: _filesystem, inode, interpolated: false },
    { enabled: inode > 1 },
  );

  // The secret environments to interpolate, applied in order.
  const [environments, setEnvironments] = useLocalStorage<string[]>({
    key: `node-${node?.id}-environments-v1`,
    defaultValue: [],
  });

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
