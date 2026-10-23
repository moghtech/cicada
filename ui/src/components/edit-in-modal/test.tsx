import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { HoldOpen } from "mogh_ui";
import { beforeAll, describe, expect, it, vi } from "vitest";
import EditInModal from "./index";

beforeAll(installDomShims);

const field = (props: { disabled?: boolean } = {}) => (
  <EditInModal label="Roles" summary={<p>two roles</p>} {...props}>
    <p>the editor</p>
  </EditInModal>
);

describe("EditInModal", () => {
  it("reads the summary inline, and edits in a modal Done closes", async () => {
    renderApp(field());
    expect(screen.getByText("two roles")).toBeInTheDocument();
    expect(screen.queryByText("the editor")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Edit roles" }));
    const dialog = within(screen.getByRole("dialog", { name: "Roles" }));
    expect(dialog.getByText("the editor")).toBeInTheDocument();
    fireEvent.click(dialog.getByRole("button", { name: "Done" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(screen.getByText("two roles")).toBeInTheDocument();
  });

  it("offers no edit disabled", () => {
    renderApp(field({ disabled: true }));
    expect(screen.getByRole("button", { name: "Edit roles" })).toBeDisabled();
  });

  it("holds its container open while the modal shows", async () => {
    const hold = vi.fn();
    renderApp(<HoldOpen.Provider value={hold}>{field()}</HoldOpen.Provider>);
    expect(hold).toHaveBeenLastCalledWith(false);
    fireEvent.click(screen.getByRole("button", { name: "Edit roles" }));
    expect(hold).toHaveBeenLastCalledWith(true);
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    await waitFor(() => expect(hold).toHaveBeenLastCalledWith(false));
  });
});
