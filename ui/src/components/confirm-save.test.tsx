import { installDomShims, renderApp } from "@/test/render";
import { act, fireEvent, screen, within } from "@testing-library/react";
import { beforeAll, describe, expect, it, vi } from "vitest";
import ConfirmSave from "./confirm-save";

// Monaco needs a real browser: a plain element holding the change.
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  MonacoDiffEditor: ({ modified }: { modified: string }) => (
    <pre data-testid="diff">{modified}</pre>
  ),
}));

beforeAll(installDomShims);

/** Opens the dialog, and gives its Save button. */
function openDialog() {
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  return within(screen.getByRole("dialog")).getByRole("button", {
    name: "Save",
  });
}

describe("ConfirmSave", () => {
  it("sends one save for a double press", async () => {
    let finish!: () => void;
    const onConfirm = vi.fn(
      () => new Promise<void>((resolve) => (finish = resolve)),
    );
    renderApp(
      <ConfirmSave
        name="app.env"
        original="A=1"
        modified="A=2"
        onConfirm={onConfirm}
      />,
    );
    const save = openDialog();
    expect(screen.getByTestId("diff")).toHaveTextContent("A=2");

    fireEvent.click(save);
    fireEvent.click(save);
    expect(onConfirm).toHaveBeenCalledTimes(1);

    // Done: the next press saves again.
    await act(async () => finish());
    fireEvent.click(openDialog());
    expect(onConfirm).toHaveBeenCalledTimes(2);
  });

  it("keeps the dialog open, and saving possible, after a failure", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const onConfirm = vi
      .fn<() => Promise<unknown>>()
      .mockRejectedValueOnce(new Error("refused"))
      .mockResolvedValueOnce(undefined);
    renderApp(
      <ConfirmSave
        name="app.env"
        original="A=1"
        modified="A=2"
        onConfirm={onConfirm}
      />,
    );
    const save = openDialog();
    await act(async () => fireEvent.click(save));
    expect(console.error).toHaveBeenCalled();
    expect(screen.getByTestId("diff")).toBeInTheDocument();

    await act(async () => fireEvent.click(save));
    expect(onConfirm).toHaveBeenCalledTimes(2);
  });
});
