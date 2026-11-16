import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import ConfirmCheckpointSave from "./index";

// Monaco needs a real browser.
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  MonacoDiffEditor: () => null,
}));

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

const onSave = vi.fn(async () => {});

/** Opens the save's confirm, typing `name` into the name field when
 * given, and confirms it. */
async function save({
  name,
  restore,
  initDescription,
}: { name?: string; restore?: boolean; initDescription?: string } = {}) {
  renderApp(
    <ConfirmCheckpointSave
      name="app.env"
      original="A=1"
      data="A=2"
      onSave={onSave}
      restore={restore}
      initDescription={initDescription}
    />,
  );
  fireEvent.click(
    screen.getByRole("button", { name: restore ? "Restore" : "Save" }),
  );
  const dialog = await screen.findByRole("dialog");
  const field = within(dialog).getByRole("textbox", { name: "Name" });
  // Nothing named by default: the field says what a name does.
  expect(field).toHaveValue("");
  expect(field).toHaveAttribute(
    "placeholder",
    "Optional: named checkpoints are always kept.",
  );
  if (name !== undefined) {
    fireEvent.change(field, { target: { value: name } });
  }
  fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
  return onSave.mock.calls[0] as unknown as [Record<string, unknown>];
}

describe("ConfirmCheckpointSave", () => {
  /** Core keeps a named checkpoint beyond the retention: a name the
   * UI made up would keep every save. */
  it("names no checkpoint the user did not name", async () => {
    const [sent] = await save();
    expect(sent).toEqual({ data: "A=2" });
    expect(sent.checkpoint_name).toBeUndefined();
  });

  it("names the checkpoint the user named", async () => {
    const [sent] = await save({ name: "  before the migration " });
    expect(sent).toEqual({
      data: "A=2",
      checkpoint_name: "before the migration",
    });
  });

  it("takes a blank name for none", async () => {
    const [sent] = await save({ name: "   " });
    expect(sent.checkpoint_name).toBeUndefined();
  });

  /** A restore says what it restored in the description alone. */
  it("restores without a name of its own", async () => {
    const [sent] = await save({
      restore: true,
      initDescription: 'Restored contents at checkpoint "first"',
    });
    expect(sent).toEqual({
      data: "A=2",
      checkpoint_description: 'Restored contents at checkpoint "first"',
    });
    expect(sent.checkpoint_name).toBeUndefined();
  });
});
