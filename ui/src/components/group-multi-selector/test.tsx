import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import GroupMultiSelector, { type GroupMultiSelectorProps } from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      read: mocks.read,
      getUser: async () => ({ id: "user_lead", admin: false }),
    }),
  };
});

/** The groups Core lists: team and one below it, a name sharing the
 * text, and one outside. */
const GROUPS = ["team", "team/eu", "teams", "ops"];

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

type HarnessProps = Omit<GroupMultiSelectorProps, "value" | "onChange"> & {
  /** The groups picked already. */
  initial?: string[];
};

/** The selector holding its value, as a page's draft does. */
function Harness({ initial = [], ...props }: HarnessProps) {
  const [groups, setGroups] = useState(initial);
  return (
    <GroupMultiSelector
      aria-label="Groups"
      value={groups}
      onChange={setGroups}
      {...props}
    />
  );
}

/** Renders the selector, Core listing the groups holding every
 * term. */
function render(props: HarnessProps = {}) {
  mocks.read.mockImplementation(async (type, params) => {
    if (type !== "ListGroups") throw new Error(`unexpected read ${type}`);
    const { terms = [] } = params as { terms?: string[] };
    return GROUPS.filter((name) =>
      terms.every((term) => name.includes(term)),
    ).map((name) => ({ name }));
  });
  renderApp(<Harness {...props} />);
  return screen.getByRole("combobox", { name: "Groups" });
}

/** Types `name` into the input and presses Enter. */
function type(input: HTMLElement, name: string) {
  input.focus();
  fireEvent.change(input, { target: { value: name } });
  fireEvent.keyDown(input, { key: "Enter" });
}

/** The groups picked, as their pills show them. */
const pills = () =>
  [...document.querySelectorAll(".mantine-TagsInput-pill")].map(
    (pill) => pill.textContent,
  );

/** The options the dropdown shows. */
const options = () =>
  screen.getAllByRole("option").map((option) => option.textContent);

describe("GroupMultiSelector within managed groups", () => {
  /** team by name, and every group below it. */
  const WITHIN = ["team", "team/*"];

  it("offers the named groups and the listed groups below a prefix entry", async () => {
    const input = render({ within: WITHIN });
    expect(input).toHaveAttribute("placeholder", "Select or create groups");
    fireEvent.click(input);
    // Not teams, ops, nor the prefix entry itself.
    await waitFor(() => expect(options()).toEqual(["team", "team/eu"]));
    expect(mocks.read).toHaveBeenCalledWith(
      "ListGroups",
      expect.objectContaining({ terms: [] }),
    );
    fireEvent.click(screen.getByRole("option", { name: "team/eu" }));
    expect(pills()).toEqual(["team/eu"]);
  });

  it("adds a typed group below a prefix entry, nothing outside", () => {
    const input = render({ within: WITHIN });
    type(input, "team/eu");
    expect(pills()).toEqual(["team/eu"]);
    type(input, "team/eu/west");
    expect(pills()).toEqual(["team/eu", "team/eu/west"]);
    // Not a name sharing the text, nor a prefix entry.
    type(input, "teams");
    type(input, "team/eu/*");
    expect(pills()).toEqual(["team/eu", "team/eu/west"]);
    expect(input).toHaveValue("");
  });

  it("takes a prefix entry at or below a held one with prefixes", async () => {
    const input = render({ within: WITHIN, prefixes: true });
    fireEvent.click(input);
    // The held prefix entry is offered too.
    await waitFor(() =>
      expect(options()).toEqual(["team", "team/*", "team/eu"]),
    );
    type(input, "team/eu/*");
    type(input, "team/*");
    expect(pills()).toEqual(["team/eu/*", "team/*"]);
    // Not one above it, nor one of another name.
    type(input, "teams/*");
    expect(pills()).toEqual(["team/eu/*", "team/*"]);
  });

  it("offers the named groups alone short of a prefix entry", () => {
    const input = render({ within: ["team", "ops"] });
    expect(input).toHaveAttribute("placeholder", "Select groups");
    fireEvent.click(input);
    expect(options()).toEqual(["ops", "team"]);
    // Nothing to search for: the named groups are known.
    expect(mocks.read).not.toHaveBeenCalled();
    type(input, "team/eu");
    expect(pills()).toEqual([]);
    type(input, "team");
    expect(pills()).toEqual(["team"]);
  });

  it("keeps a picked group outside them, to be removed", () => {
    const input = render({ within: ["team"], initial: ["ops"] });
    expect(pills()).toEqual(["ops"]);
    // Backspace in the empty input takes the last group off.
    input.focus();
    fireEvent.keyDown(input, { key: "Backspace" });
    expect(pills()).toEqual([]);
    // Not to be picked again.
    type(input, "ops");
    expect(pills()).toEqual([]);
  });

  it("says so without a managed group", () => {
    const input = render({ within: [] });
    expect(input).toHaveAttribute("placeholder", "No managed groups");
  });
});

describe("GroupMultiSelector among every group", () => {
  it("adds any typed group, not a prefix entry", () => {
    const input = render();
    expect(input).toHaveAttribute("placeholder", "Select or create groups");
    type(input, "anything");
    type(input, "team/*");
    expect(pills()).toEqual(["anything"]);
  });

  it("takes a prefix entry with prefixes", () => {
    const input = render({ prefixes: true, initial: ["ops"] });
    type(input, "team/*");
    expect(pills()).toEqual(["ops", "team/*"]);
  });
});

/** Core's `principal_groups` / `policy_groups`: names it refuses as a
 * group, with its words while typed. */
describe("GroupMultiSelector refused names", () => {
  it.each([
    ["*", /^'\*' is no group name: on a policy it stands for every user/],
    ["/*", /^'\/\*' is no group name/],
    ["team/*", /^'team\/\*' is no group name/],
  ])("refuses %j as the group of a principal", (name, error) => {
    const input = render();
    input.focus();
    fireEvent.change(input, { target: { value: name } });
    expect(screen.getByText(error)).toBeInTheDocument();
    fireEvent.keyDown(input, { key: "Enter" });
    expect(pills()).toEqual([]);
  });

  it("takes '*' where it is everyone (a policy's groups)", () => {
    const input = render({ everyone: true });
    type(input, "*");
    expect(pills()).toEqual(["*"]);
  });

  it("refuses '/*' among prefix entries: it names no prefix", () => {
    const input = render({ prefixes: true, everyone: true });
    input.focus();
    fireEvent.change(input, { target: { value: "/*" } });
    expect(screen.getByText(/^'\/\*' names no prefix/)).toBeInTheDocument();
    fireEvent.keyDown(input, { key: "Enter" });
    expect(pills()).toEqual([]);
  });

  it("shows the form's error otherwise", () => {
    render({ error: "Pick at least one group" });
    expect(screen.getByText("Pick at least one group")).toBeInTheDocument();
  });
});
