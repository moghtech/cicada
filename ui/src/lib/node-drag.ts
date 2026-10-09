import { DragEvent } from "react";

export const NODE_DRAG_KEY = "application/node-id";

// The node id currently being dragged. Kept outside the dataTransfer
// because browsers block getData during dragover, so drop targets
// couldn't otherwise suppress self drops before the drop happens.
let draggedNodeId: string | null = null;

/** Props making an element a drag source for the node. */
export function nodeDragSourceProps(nodeId: string) {
  return {
    draggable: true,
    onDragStart: (e: DragEvent) => {
      draggedNodeId = nodeId;
      e.dataTransfer.setData(NODE_DRAG_KEY, nodeId);
      e.dataTransfer.effectAllowed = "move" as const;
    },
    onDragEnd: () => {
      draggedNodeId = null;
    },
  };
}

/** Props making an element a drop target which moves the dragged node.
 * `targetNodeId` (when the target is itself a node) suppresses drops
 * of a node onto itself. `highlight` toggles the drop indicator.
 * `onMoveNode` may reject (a refused move, which the write already
 * notified): the drop handles it, no unhandled rejection. */
export function nodeDropTargetProps<T extends HTMLElement>({
  targetNodeId,
  highlight,
  onMoveNode,
}: {
  targetNodeId?: string;
  highlight: (target: T, on: boolean) => void;
  onMoveNode: (draggedNodeId: string) => Promise<unknown>;
}) {
  const accepts = () =>
    draggedNodeId !== null && draggedNodeId !== targetNodeId;
  return {
    onDragOver: (e: DragEvent<T>) => {
      if (!accepts()) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "move" as const;
      highlight(e.currentTarget, true);
    },
    onDragLeave: (e: DragEvent<T>) => {
      highlight(e.currentTarget, false);
    },
    onDrop: async (e: DragEvent<T>) => {
      e.preventDefault();
      highlight(e.currentTarget, false);
      const id = e.dataTransfer.getData(NODE_DRAG_KEY);
      if (!id || id === targetNodeId) return;
      await onMoveNode(id).catch(() => {});
    },
  };
}
