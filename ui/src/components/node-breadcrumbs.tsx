import { useNodeAncestors } from "@/lib/hooks";
import { Types } from "cicada_client";
import { PageBreadcrumbs, PageBreadcrumbsProps } from "mogh_ui";

export interface NodePathProps extends Omit<PageBreadcrumbsProps, "items"> {
  filesystem: Types.FilesystemRecord | undefined;
  /** The node's metadata: the path needs no contents. */
  node: Types.NodeListItem | undefined;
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
  const { data: ancestors } = useNodeAncestors(node);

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
