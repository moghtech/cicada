import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import BatchDelete from "./batch-delete";

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

describe("BatchDelete", () => {
  it("only deletes the selected ids the listing names", async () => {
    const onDelete = vi.fn(async (_ids: string[]) => {});
    renderApp(
      <BatchDelete
        entity="Item"
        items={[{ id: "a", name: "alpha" }]}
        // "gone" is no row of the listing (eg. left over from another
        // entity's table): it cannot be named in the confirm.
        selectedIds={["a", "gone"]}
        onDelete={onDelete}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Delete Item" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("alpha")).toBeInTheDocument();
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Delete Item" }),
    );
    await waitFor(() => expect(onDelete).toHaveBeenCalledWith(["a"]));
  });

  it("stays disabled while no selected id is listed", () => {
    renderApp(
      <BatchDelete
        entity="Item"
        items={[{ id: "a", name: "alpha" }]}
        selectedIds={["gone"]}
        onDelete={async () => {}}
      />,
    );
    expect(screen.getByRole("button", { name: "Delete Items" })).toBeDisabled();
  });
});
