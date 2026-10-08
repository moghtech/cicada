import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import CreateDraftPopover, { DraftFormHeader } from "./create-draft-popover";

beforeAll(installDomShims);
afterEach(() => localStorage.clear());

/** A form over a one-field draft: typing saves it, the header
 * clears it. */
function Example() {
  return (
    <CreateDraftPopover
      label="Create Thing"
      draftKey="create-thing-draft-v1"
      emptyDraft={{ name: "" }}
    >
      {({ draft, setDraft }) => (
        <>
          <DraftFormHeader
            title="New Thing"
            onClear={() => setDraft({ name: "" })}
          />
          <input
            aria-label="Name"
            value={draft.name}
            onChange={(e) => setDraft({ name: e.currentTarget.value })}
          />
        </>
      )}
    </CreateDraftPopover>
  );
}

describe("CreateDraftPopover", () => {
  it("keeps the draft across a close, until it is cleared", async () => {
    renderApp(<Example />);
    const open = screen.getByRole("button", { name: "Create Thing" });
    fireEvent.click(open);
    fireEvent.change(await screen.findByLabelText("Name"), {
      target: { value: "first" },
    });
    // Closed (the dropdown unmounts) and reopened.
    fireEvent.click(open);
    fireEvent.click(open);
    expect(await screen.findByLabelText("Name")).toHaveValue("first");
    expect(JSON.parse(localStorage.getItem("create-thing-draft-v1")!)).toEqual({
      name: "first",
    });

    expect(screen.getByText("New Thing")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear draft" }));
    expect(screen.getByLabelText("Name")).toHaveValue("");
  });
});
