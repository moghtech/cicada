import type { DragEvent } from "react";
import { describe, expect, it, vi } from "vitest";
import { NODE_DRAG_KEY, nodeDropTargetProps } from "./node-drag";

/** A drop of the node `id`. */
function dropOf(id: string) {
  return {
    preventDefault: vi.fn(),
    currentTarget: document.createElement("div"),
    dataTransfer: {
      getData: (key: string) => (key === NODE_DRAG_KEY ? id : ""),
    },
  } as unknown as DragEvent<HTMLDivElement>;
}

describe("nodeDropTargetProps", () => {
  it("moves the dropped node", async () => {
    const onMoveNode = vi.fn(async () => {});
    const props = nodeDropTargetProps<HTMLDivElement>({
      highlight: () => {},
      onMoveNode,
    });
    await props.onDrop(dropOf("n1"));
    expect(onMoveNode).toHaveBeenCalledWith("n1");
  });

  it("takes a refused move without an unhandled rejection", async () => {
    // The write already notified the refusal.
    const props = nodeDropTargetProps<HTMLDivElement>({
      highlight: () => {},
      onMoveNode: () => Promise.reject({ status: 409 }),
    });
    await expect(props.onDrop(dropOf("n1"))).resolves.toBeUndefined();
  });
});
