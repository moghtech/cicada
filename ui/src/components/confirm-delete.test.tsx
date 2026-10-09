import { installDomShims, renderApp } from "@/test/render";
import { act, fireEvent, screen, within } from "@testing-library/react";
import { beforeAll, describe, expect, it, vi } from "vitest";
import ConfirmDelete from "./confirm-delete";

beforeAll(installDomShims);

describe("ConfirmDelete", () => {
  it("sends one delete for a double press", async () => {
    let finish!: () => void;
    const onConfirm = vi.fn(
      () => new Promise<void>((resolve) => (finish = resolve)),
    );
    renderApp(
      <ConfirmDelete entityType="Secret" name="TOKEN" onConfirm={onConfirm} />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Delete Secret" }));
    const confirm = within(screen.getByRole("dialog")).getByRole("button", {
      name: "Delete Secret",
    });

    fireEvent.click(confirm);
    fireEvent.click(confirm);
    expect(onConfirm).toHaveBeenCalledTimes(1);

    // Done: the next press deletes again.
    await act(async () => finish());
    fireEvent.click(screen.getByRole("button", { name: "Delete Secret" }));
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", {
        name: "Delete Secret",
      }),
    );
    expect(onConfirm).toHaveBeenCalledTimes(2);
  });

  it("names its icon-only button as the full button would read", () => {
    renderApp(
      <ConfirmDelete
        entityType="Secret"
        name="TOKEN"
        onConfirm={async () => {}}
        iconOnly
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Delete Secret" }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });
});
