import { cicada_client } from "@/lib/hooks";
import { useQuery } from "@tanstack/react-query";
import { Types } from "cicada_client";
import { PageBreadcrumbs, PageBreadcrumbsProps } from "mogh_ui";

export interface NodePathProps extends Omit<PageBreadcrumbsProps, "items"> {
  filesystem: Types.FilesystemRecord | undefined;
  node: Types.NodeEntity | undefined;
  includeFinalNodeTo?: boolean;
}

/**
 * Full path breadcrumb, eg. `fs1 / folder / file.yaml`.
 * Each segment links to that filesystem / folder / node.
 */
export default function NodeBreadcrumbs({
  filesystem,
  node,
  includeFinalNodeTo,
  ...props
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

  return (
    <PageBreadcrumbs
      items={[
        { to: root, label: filesystem?.name ?? "Unknown" },
        ...(ancestors ?? []).map((a) => ({
          to: `${root}/${a.inode}`,
          label: a.name,
        })),
        {
          to: includeFinalNodeTo ? `${root}/${node.inode}` : undefined,
          label: node.name,
        },
      ]}
      {...props}
    />
  );
}
