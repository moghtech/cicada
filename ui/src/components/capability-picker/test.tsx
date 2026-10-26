import type { PolicyCatalog } from "@/components/policy-grants";
import { CAPABILITIES, CUSTOM_ROLE, ROLES } from "@/test/catalog";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { beforeAll, describe, expect, it, vi } from "vitest";
import CapabilityPicker, {
  CapabilityEditor,
  matchingCapabilities,
} from "./index";

beforeAll(installDomShims);

/** The catalogs as loaded, every capability held, unless overridden. */
const catalog = (over: Partial<PolicyCatalog> = {}): PolicyCatalog => ({
  roles: [...ROLES, CUSTOM_ROLE],
  capabilities: CAPABILITIES,
  loaded: true,
  rolesUnreadable: false,
  held: () => true,
  ...over,
});

const names = (entries: Types.CapabilityEntity[]) =>
  entries.map((entry) => entry.capability);
const description = (capability: string) =>
  CAPABILITIES.find((entry) => entry.capability === capability)!.description;
const capabilities = (...names: string[]) => names as Types.Capability[];

const checkbox = (name: string) => screen.getByRole("checkbox", { name });
const removeButton = (capability: string) =>
  screen.getByRole("button", { name: `Remove ${capability}` });
const search = (text: string) =>
  fireEvent.change(
    screen.getByRole("textbox", { name: "Search capabilities" }),
    { target: { value: text } },
  );
/** Within the selected capabilities. */
const selected = () =>
  within(screen.getByRole("group", { name: "Selected capabilities" }));
/** The capabilities the finder lists, in order. */
const listed = () =>
  screen
    .queryAllByRole("checkbox")
    .map((checkbox) => checkbox.getAttribute("aria-label"));

describe("matchingCapabilities", () => {
  const found = (search: string) =>
    names(matchingCapabilities(CAPABILITIES, search));

  it("finds every entry without a term", () => {
    expect(found("")).toEqual(names(CAPABILITIES));
    expect(found("  ")).toEqual(names(CAPABILITIES));
  });

  it("finds by name, area label and description, case aside", () => {
    expect(found("secret:pu")).toEqual(["secret:purge"]);
    expect(found("PURGE")).toEqual(
      names(
        CAPABILITIES.filter((entry) => entry.capability.endsWith(":purge")),
      ),
    );
    // The area's label, not its name alone.
    expect(found("Secret Mappings")).toEqual(
      names(CAPABILITIES.filter((entry) => entry.area === "mapping")),
    );
    // The description.
    expect(found("secret values")).toContain("secret:read");
    expect(found("secret values")).not.toContain("file:read");
  });

  it("takes every term, in any order", () => {
    expect(found("purge secrets")).toEqual(["secret:purge"]);
    expect(found("secrets purge")).toEqual(["secret:purge"]);
    expect(found("no such capability")).toEqual([]);
  });
});

describe("CapabilityEditor", () => {
  it("lists the catalog by area, each with its description", () => {
    renderApp(
      <CapabilityEditor
        value={[]}
        onChange={() => {}}
        roles={[]}
        catalog={catalog()}
      />,
    );
    expect(listed()).toEqual(names(CAPABILITIES));
    expect(
      screen.getByText(`${CAPABILITIES.length} capabilities`),
    ).toBeInTheDocument();
    const secrets = within(screen.getByRole("rowgroup", { name: "Secrets" }));
    for (const entry of CAPABILITIES.filter(
      (entry) => entry.area === "secret",
    )) {
      const box = secrets.getByRole("checkbox", { name: entry.capability });
      expect(box).toBeEnabled();
      expect(box).not.toBeChecked();
      expect(secrets.getByText(entry.description)).toBeInTheDocument();
    }
    expect(
      screen.getByRole("rowgroup", { name: "Encryption Keys" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("None. Find capabilities below to add them."),
    ).toBeInTheDocument();
  });

  it("finds capabilities to add", () => {
    const onChange = vi.fn();
    renderApp(
      <CapabilityEditor
        value={capabilities("secret:read")}
        onChange={onChange}
        roles={[]}
        catalog={catalog()}
      />,
    );
    search("purge");
    const purges = names(matchingCapabilities(CAPABILITIES, "purge"));
    expect(listed()).toEqual(purges);
    expect(purges).toContain("secret:purge");
    expect(
      screen.getByText(`${purges.length} of ${CAPABILITIES.length}`),
    ).toBeInTheDocument();
    // The checkbox adds it, after what is picked.
    fireEvent.click(checkbox("secret:purge"));
    expect(onChange).toHaveBeenCalledWith(
      capabilities("secret:read", "secret:purge"),
    );
    // So does the rest of its row.
    fireEvent.click(screen.getByText(description("file:purge")));
    expect(onChange).toHaveBeenLastCalledWith(
      capabilities("secret:read", "file:purge"),
    );
    expect(onChange).toHaveBeenCalledTimes(2);

    search("nothing like it");
    expect(listed()).toEqual([]);
    expect(
      screen.getByText("No capability matches “nothing like it”."),
    ).toBeInTheDocument();
    expect(screen.getByText(`0 of ${CAPABILITIES.length}`)).toBeInTheDocument();
  });

  it("shows the picked ones on top, by area, each removable", () => {
    const onChange = vi.fn();
    renderApp(
      <CapabilityEditor
        // Out of catalog order.
        value={capabilities("file:read", "secret:list", "secret:read")}
        onChange={onChange}
        roles={[]}
        catalog={catalog()}
      />,
    );
    const picked = selected();
    expect(picked.getByText("3")).toBeInTheDocument();
    expect(picked.getByText("Secrets")).toBeInTheDocument();
    expect(picked.getByText("Files")).toBeInTheDocument();
    // In catalog order.
    expect(
      picked
        .getAllByRole("button")
        .map((button) => button.getAttribute("aria-label")),
    ).toEqual(["Remove secret:list", "Remove secret:read", "Remove file:read"]);
    // Checked in the finder too.
    expect(checkbox("secret:read")).toBeChecked();
    expect(checkbox("secret:create")).not.toBeChecked();

    fireEvent.click(removeButton("secret:read"));
    expect(onChange).toHaveBeenCalledWith(
      capabilities("file:read", "secret:list"),
    );
    // Unchecking removes as well.
    fireEvent.click(checkbox("file:read"));
    expect(onChange).toHaveBeenLastCalledWith(
      capabilities("secret:list", "secret:read"),
    );
  });

  it("keeps a picked capability the catalog lacks removable", () => {
    const onChange = vi.fn();
    renderApp(
      <CapabilityEditor
        value={capabilities("future:thing", "secret:read")}
        onChange={onChange}
        roles={[]}
        catalog={catalog()}
      />,
    );
    // After the catalog's, under its area's name.
    expect(
      selected()
        .getAllByRole("button")
        .map((button) => button.getAttribute("aria-label")),
    ).toEqual(["Remove secret:read", "Remove future:thing"]);
    expect(selected().getByText("future")).toBeInTheDocument();
    fireEvent.click(removeButton("future:thing"));
    expect(onChange).toHaveBeenCalledWith(capabilities("secret:read"));
  });

  it("offers what the client may not grant disabled, unless picked", () => {
    const onChange = vi.fn();
    renderApp(
      <CapabilityEditor
        value={capabilities("secret:read")}
        onChange={onChange}
        roles={[]}
        catalog={catalog({
          held: (capability) => capability === "secret:list",
        })}
      />,
    );
    expect(checkbox("secret:list")).toBeEnabled();
    const hint =
      description("secret:update") +
      " You do not hold it, so you cannot grant it.";
    expect(checkbox("secret:update")).toBeDisabled();
    expect(screen.getByText(hint)).toBeInTheDocument();
    // Nor does its row add it.
    fireEvent.click(screen.getByText(hint));
    expect(onChange).not.toHaveBeenCalled();
    // Picked, it can go, though not held.
    expect(checkbox("secret:read")).toBeChecked();
    expect(checkbox("secret:read")).toBeEnabled();
    expect(removeButton("secret:read")).toBeEnabled();
    fireEvent.click(removeButton("secret:read"));
    expect(onChange).toHaveBeenCalledWith([]);
  });

  it("takes a refusal of its own", () => {
    renderApp(
      <CapabilityEditor
        value={[]}
        onChange={() => {}}
        roles={[]}
        catalog={catalog()}
        refusal={(capability) =>
          capability === "file:read" ? "Not on these." : undefined
        }
      />,
    );
    expect(checkbox("file:read")).toBeDisabled();
    expect(
      screen.getByText(description("file:read") + " Not on these."),
    ).toBeInTheDocument();
    expect(checkbox("secret:read")).toBeEnabled();
  });

  it("marks what the selected roles grant", () => {
    renderApp(
      <CapabilityEditor
        value={[]}
        onChange={() => {}}
        roles={["reader", CUSTOM_ROLE.id]}
        catalog={catalog()}
      />,
    );
    // Marked, not picked.
    expect(checkbox("secret:read")).not.toBeChecked();
    expect(
      screen.getByText(
        description("secret:read") +
          " Also granted by the roles reader, deployers.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        description("file:read") + " Also granted by the role reader.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        description("secret:create") + " Also granted by the role deployers.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText(description("secret:update"))).toBeInTheDocument();
  });

  it("changes nothing disabled", () => {
    const onChange = vi.fn();
    renderApp(
      <CapabilityEditor
        value={capabilities("secret:read")}
        onChange={onChange}
        roles={[]}
        catalog={catalog()}
        disabled
      />,
    );
    expect(checkbox("secret:read")).toBeDisabled();
    expect(checkbox("secret:update")).toBeDisabled();
    expect(removeButton("secret:read")).toBeDisabled();
    fireEvent.click(screen.getByText(description("secret:update")));
    fireEvent.click(removeButton("secret:read"));
    expect(onChange).not.toHaveBeenCalled();
  });

  it("waits for the catalog", () => {
    const { unmount } = renderApp(
      <CapabilityEditor
        value={[]}
        onChange={() => {}}
        roles={[]}
        catalog={catalog({ capabilities: undefined, loaded: false })}
      />,
    );
    expect(screen.getByText("Loading capabilities...")).toBeInTheDocument();
    unmount();
    renderApp(
      <CapabilityEditor
        value={[]}
        onChange={() => {}}
        roles={[]}
        catalog={catalog({ capabilities: [] })}
      />,
    );
    expect(screen.getByText("No capabilities to grant.")).toBeInTheDocument();
  });
});

describe("CapabilityPicker", () => {
  it("reads the picked ones by area, edited in a modal", async () => {
    const onChange = vi.fn();
    renderApp(
      <CapabilityPicker
        value={capabilities("secret:read", "file:read")}
        onChange={onChange}
        roles={[]}
        catalog={catalog()}
      />,
    );
    // Read inline, with no finder.
    expect(screen.getByText("Secrets")).toBeInTheDocument();
    expect(screen.getByText("secret:read")).toBeInTheDocument();
    expect(screen.getByText("file:read")).toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Edit capabilities" }));
    const dialog = within(screen.getByRole("dialog", { name: "Capabilities" }));
    fireEvent.click(dialog.getByRole("checkbox", { name: "secret:create" }));
    expect(onChange).toHaveBeenCalledWith(
      capabilities("secret:read", "file:read", "secret:create"),
    );
    fireEvent.click(dialog.getByRole("button", { name: "Remove file:read" }));
    expect(onChange).toHaveBeenLastCalledWith(capabilities("secret:read"));
    fireEvent.click(dialog.getByRole("button", { name: "Done" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
  });

  it("reads none, and offers no edit disabled", () => {
    renderApp(
      <CapabilityPicker
        value={[]}
        onChange={() => {}}
        roles={[]}
        catalog={catalog()}
        disabled
      />,
    );
    expect(screen.getByText("None.")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Edit capabilities" }),
    ).toBeDisabled();
  });
});
