import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen } from "@testing-library/react";
import { RevealOnce } from "mogh_ui";
import { useState } from "react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateDraftPopover, {
  CreatePopover,
  DraftFormHeader,
} from "./create-draft-popover";

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module, with a fake store: one signed in user.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));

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
    // The signed in user's draft.
    expect(
      JSON.parse(
        localStorage.getItem(
          draftStorageKey("test-user", "create-thing-draft-v1"),
        )!,
      ),
    ).toEqual({ name: "first" });

    expect(screen.getByText("New Thing")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear draft" }));
    expect(screen.getByLabelText("Name")).toHaveValue("");
  });
});

/** A create form which shows its "created" secret once, as the api
 * key / onboarding key / encryption key forms do: mogh_ui's
 * `RevealOnce` with `confirmSaved` holds the popover open through
 * mogh_ui's `HoldOpen`, which `CreatePopover` provides. */
function HeldExample({ values = [{ label: "Secret", value: "S_secret_S" }] }) {
  return (
    <CreatePopover label="Create Thing">
      {(close) => <SecretForm close={close} values={values} />}
    </CreatePopover>
  );
}

function SecretForm({
  close,
  values,
}: {
  close: () => void;
  values: { label: string; value: string }[];
}) {
  const [created, setCreated] = useState(false);
  if (created) {
    return (
      <RevealOnce
        confirmSaved
        message="Save it."
        values={values}
        onDone={close}
      >
        <span>How to use it</span>
      </RevealOnce>
    );
  }
  return (
    <button type="button" onClick={() => setCreated(true)}>
      Submit
    </button>
  );
}

const openHeldForm = () => {
  renderApp(<HeldExample />);
  fireEvent.click(screen.getByRole("button", { name: "Create Thing" }));
};

describe("CreatePopover", () => {
  it("closes on a click outside or Escape while nothing is shown once", () => {
    openHeldForm();
    fireEvent.mouseDown(document.body);
    expect(screen.queryByText("Submit")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Create Thing" }));
    fireEvent.keyDown(screen.getByText("Submit"), { key: "Escape" });
    expect(screen.queryByText("Submit")).not.toBeInTheDocument();
  });

  it("holds a value shown once against stray clicks, Escape and its button", () => {
    openHeldForm();
    fireEvent.click(screen.getByText("Submit"));
    const secret = screen.getByDisplayValue("S_secret_S");

    fireEvent.mouseDown(document.body);
    fireEvent.keyDown(secret, { key: "Escape" });
    fireEvent.click(screen.getByRole("button", { name: "Create Thing" }));
    expect(screen.getByDisplayValue("S_secret_S")).toBeInTheDocument();
  });

  it("asks whether it was saved before Done closes, with a way back", () => {
    openHeldForm();
    fireEvent.click(screen.getByText("Submit"));

    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(screen.getByText(/^Did you save it\?/)).toBeInTheDocument();
    // Still held while asking.
    fireEvent.mouseDown(document.body);
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(screen.getByDisplayValue("S_secret_S")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    fireEvent.click(screen.getByRole("button", { name: "Saved, close" }));
    expect(screen.queryByDisplayValue("S_secret_S")).not.toBeInTheDocument();
    expect(screen.queryByText(/^Did you save it\?/)).not.toBeInTheDocument();

    // Released: a reopened form closes on a click outside again.
    fireEvent.click(screen.getByRole("button", { name: "Create Thing" }));
    expect(screen.getByText("Submit")).toBeInTheDocument();
    fireEvent.mouseDown(document.body);
    expect(screen.queryByText("Submit")).not.toBeInTheDocument();
  });

  it("closes on Done at once when nothing secret is shown", () => {
    renderApp(<HeldExample values={[]} />);
    fireEvent.click(screen.getByRole("button", { name: "Create Thing" }));
    fireEvent.click(screen.getByText("Submit"));
    expect(screen.getByText("How to use it")).toBeInTheDocument();
    // Nothing to lose: not held either.
    fireEvent.mouseDown(document.body);
    expect(screen.queryByText("How to use it")).not.toBeInTheDocument();
  });
});
