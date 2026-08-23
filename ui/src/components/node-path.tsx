import { cicada_client } from "@/lib/hooks";
import { Anchor, Group, GroupProps, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { Types } from "cicada_client";
import { Link } from "react-router-dom";

export interface NodePathProps extends GroupProps {
  filesystem: Types.FilesystemRecord | undefined;
  node: Types.NodeEntity | undefined;
}

/**
 * Full path breadcrumb, eg. `fs1 / folder / file.yaml`.
 * Each segment links to that filesystem / folder / node.
 */
export default function NodePath({
  filesystem,
  node,
  ...groupProps
}: NodePathProps) {
  // Walk the parent chain up to the root (inode 1).
  const { data: ancestors } = useQuery({
    queryKey: ["NodeAncestors", node?.filesystem, node?.inode],
    enabled: !!node,
    queryFn: async () => {
      const chain: { inode: number; name: string }[] = [];
      let parent = node!.parent;
      while (parent > 1) {
        const n = await cicada_client().read("FindNode", {
          filesystem: node!.filesystem,
          inode: parent,
          interpolated: false,
        });
        chain.unshift({ inode: n.inode, name: n.name });
        parent = n.parent;
      }
      return chain;
    },
  });

  if (!node) return null;

  const root = `/filesystems/${node.filesystem}`;
  const segments = [
    { to: root, name: filesystem?.name ?? "Unknown" },
    ...(ancestors ?? []).map((a) => ({
      to: `${root}/${a.inode}`,
      name: a.name,
    })),
    { to: `${root}/${node.inode}`, name: node.name },
  ];

  return (
    <Group gap="xs" {...groupProps}>
      {segments.map((s, i) => (
        <Group gap="xs" key={s.to} wrap="nowrap">
          {i > 0 && <Text c="dimmed">/</Text>}
          <Anchor component={Link} to={s.to} c="bw" tt="none">
            {s.name}
          </Anchor>
        </Group>
      ))}
    </Group>
  );
}
