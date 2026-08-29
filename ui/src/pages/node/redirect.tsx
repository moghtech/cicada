import { useRead } from "@/lib/hooks";
import { Center, Loader, Text } from "@mantine/core";
import { Navigate, useParams } from "react-router-dom";

/** Resolves a node id to its filesystem location and forwards
 * there. Serves links that only know the node id (audit log
 * targets). */
const NodeRedirect = () => {
  const { node: id } = useParams() as { node: string };
  const { data: node, error } = useRead("GetNode", { id });

  if (error) {
    return (
      <Center>
        <Text size="lg">404: No node found (it may be deleted)</Text>
      </Center>
    );
  }
  if (!node) {
    return (
      <Center mt="30vh">
        <Loader size="xl" />
      </Center>
    );
  }
  return (
    <Navigate
      to={`/filesystems/${node.filesystem}/${node.inode}`}
      replace
    />
  );
};

export default NodeRedirect;
