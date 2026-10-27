import type { PolicyCatalog } from "@/components/policy-grants";
import { CAPABILITIES, CUSTOM_ROLE, ROLES } from "@/test/catalog";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeAll, describe, expect, it, vi } from "vitest";
import RolePicker, { matchingRoles, RoleEditor } from "./index";

beforeAll(installDomShims);

const ALL_ROLES = [...ROLES, CUSTOM_ROLE];

/** The catalogs as loaded, every capability held, unless overridden. */
const catalog = (over: Partial<PolicyCatalog> = {}): PolicyCatalog => ({
  roles: ALL_ROLES,
  capabilities: CAPABILITIES,
  loaded: true,
  rolesUnreadable: false,
  held: () => true,
  ...over,
});

const names = (roles: typeof ALL_ROLES) => roles.map((role) => role.name);
const role = (name: string) => ALL_ROLES.find((role) => role.name === name)!;

const checkbox = (name: string) => screen.getByRole("checkbox", { name });
const removeButton = (name: string) =>
  screen.getByRole("button", { name: `Remove ${name}` });
const search = (text: string) =>
  fireEvent.change(screen.getByRole("textbox", { name: "Search roles" }), {
    target: { value: text },
  });
/** Within the selected roles. */
const selected = () =>
  within(screen.getByRole("group", { name: "Selected roles" }));
/** The roles the finder lists, in order. */
const listed = () =>
  screen
    .queryAllByRole("checkbox")
    .map((checkbox) => checkbox.getAttribute("aria-label"));
/** A role's row in the finder. */
const row = (name: string) => within(checkbox(name).closest("tr")!);

describe("matchingRoles", () => {
  const found = (search: string) => names(matchingRoles(ALL_ROLES, search));

  it("finds every role without a term", () => {
    expect(found("")).toEqual(names(ALL_ROLES));
    expect(found("  ")).toEqual(names(ALL_ROLES));
  });

  it("finds by name, description, capability and kind, case aside", () => {
    expect(found("user-man")).toEqual(["user-manager"]);
    expect(found("WrapKey")).toEqual(["key-manager"]);
    expect(found("encryption_key:rotate")).toEqual(["key-manager"]);
    expect(found("CUSTOM")).toEqual(["deployers"]);
    expect(found("nothing like it")).toEqual([]);
  });

  it("takes every term, in any order", () => {
    expect(found("built-in secret:create")).toEqual(["writer", "data-manager"]);
    expect(found("secret:create built-in")).toEqual(["writer", "data-manager"]);
  });
});

describe("RoleEditor", () => {
  it("lists the roles, built-in then custom, each with its description and capabilities", () => {
    renderApp(
      <RoleEditor value={[]} onChange={() => {}} catalog={catalog()} />,
    );
    expect(listed()).toEqual(names(ALL_ROLES));
    expect(screen.getByText(`${ALL_ROLES.length} roles`)).toBeInTheDocument();
    const builtin = within(screen.getByRole("rowgroup", { name: "Built-in" }));
    expect(builtin.getByRole("checkbox", { name: "reader" })).toBeEnabled();
    const custom = within(screen.getByRole("rowgroup", { name: "Custom" }));
    expect(custom.getByRole("checkbox", { name: "deployers" })).toBeEnabled();
    expect(row("deployers").getByText("Custom")).toBeInTheDocument();
    expect(row("reader").queryByText("Custom")).not.toBeInTheDocument();
    // The description, then the capabilities it holds: the first
    // three, the rest folded into a count (the next test).
    const reader = row("reader");
    expect(
      reader.getByText("Read secret values and file contents."),
    ).toBeInTheDocument();
    expect(reader.getByText("secret:list")).toBeInTheDocument();
    expect(reader.getByText("secret:read")).toBeInTheDocument();
    expect(reader.getByText("file:list")).toBeInTheDocument();
    expect(reader.queryByText("file:read")).not.toBeInTheDocument();
    expect(
      screen.getByText("None. Find roles below to add them."),
    ).toBeInTheDocument();
  });

  it("folds a role's capabilities past three into a count, shown on hover", async () => {
    renderApp(
      <RoleEditor value={[]} onChange={() => {}} catalog={catalog()} />,
    );
    const dataManager = row("data-manager");
    const { capabilities } = role("data-manager");
    for (const capability of capabilities.slice(0, 3)) {
      expect(dataManager.getByText(capability)).toBeInTheDocument();
    }
    const rest = capabilities.slice(3);
    expect(dataManager.queryByText(rest[0])).not.toBeInTheDocument();
    const more = dataManager.getByRole("button", {
      name: `${rest.length} more: ${rest.join(", ")}`,
    });
    expect(more).toHaveTextContent(`+${rest.length}`);
    // The rest as badges, in a card.
    fireEvent.mouseEnter(more);
    const card = await waitFor(() => {
      const card = document.querySelector(".mantine-HoverCard-dropdown");
      expect(card).not.toBeNull();
      return card as HTMLElement;
    });
    expect(
      within(card)
        .getAllByText(/^[a-z_]+:[a-z]+$/)
        .map((badge) => badge.textContent),
    ).toEqual(rest);
    // Three or fewer show whole.
    expect(
      row("deployers").queryByRole("button", { name: /more:/ }),
    ).not.toBeInTheDocument();
  });

  it("finds roles to add", () => {
    const onChange = vi.fn();
    renderApp(
      <RoleEditor value={["reader"]} onChange={onChange} catalog={catalog()} />,
    );
    search("secret:create");
    expect(listed()).toEqual(["writer", "data-manager", "deployers"]);
    expect(screen.getByText(`3 of ${ALL_ROLES.length}`)).toBeInTheDocument();
    // The checkbox adds it (a custom role by its id), after what is
    // picked.
    fireEvent.click(checkbox("deployers"));
    expect(onChange).toHaveBeenCalledWith(["reader", CUSTOM_ROLE.id]);
    // So does the rest of its row.
    fireEvent.click(screen.getByText("Read and create secrets."));
    expect(onChange).toHaveBeenLastCalledWith(["reader", CUSTOM_ROLE.id]);
    expect(onChange).toHaveBeenCalledTimes(2);

    search("nothing like it");
    expect(listed()).toEqual([]);
    expect(
      screen.getByText("No role matches “nothing like it”."),
    ).toBeInTheDocument();
  });

  it("shows the picked ones on top, by name, each removable", () => {
    const onChange = vi.fn();
    renderApp(
      <RoleEditor
        value={[CUSTOM_ROLE.id, "reader"]}
        onChange={onChange}
        catalog={catalog()}
      />,
    );
    const picked = selected();
    expect(picked.getByText("2")).toBeInTheDocument();
    // In the order given.
    expect(
      picked
        .getAllByRole("button")
        .map((button) => button.getAttribute("aria-label")),
    ).toEqual(["Remove deployers", "Remove reader"]);
    // Checked in the finder too.
    expect(checkbox("reader")).toBeChecked();
    expect(checkbox("deployers")).toBeChecked();
    expect(checkbox("editor")).not.toBeChecked();

    fireEvent.click(removeButton("deployers"));
    expect(onChange).toHaveBeenCalledWith(["reader"]);
    // Unchecking removes as well.
    fireEvent.click(checkbox("reader"));
    expect(onChange).toHaveBeenLastCalledWith([CUSTOM_ROLE.id]);
  });

  it("names a picked role the catalog lacks, else shows its reference", () => {
    const onChange = vi.fn();
    renderApp(
      <RoleEditor
        value={["role_01jgone", "role_01jnamed"]}
        onChange={onChange}
        catalog={catalog()}
        names={{ role_01jnamed: "named" }}
      />,
    );
    expect(removeButton("named")).toBeEnabled();
    fireEvent.click(removeButton("role_01jgone"));
    expect(onChange).toHaveBeenCalledWith(["role_01jnamed"]);
  });

  it("offers a role holding what the client may not grant disabled, unless picked", () => {
    const onChange = vi.fn();
    renderApp(
      <RoleEditor
        value={["editor"]}
        onChange={onChange}
        catalog={catalog({
          // The reader's capabilities, its lists included.
          held: (capability) =>
            role("reader").capabilities.includes(capability),
        })}
      />,
    );
    expect(checkbox("reader")).toBeEnabled();
    const hint =
      role("writer").description +
      " You do not hold it, so you cannot grant it.";
    expect(checkbox("writer")).toBeDisabled();
    expect(screen.getByText(hint)).toBeInTheDocument();
    // Nor does its row add it.
    fireEvent.click(screen.getByText(hint));
    expect(onChange).not.toHaveBeenCalled();
    // Picked, it can go, though not held.
    expect(checkbox("editor")).toBeChecked();
    expect(checkbox("editor")).toBeEnabled();
    expect(removeButton("editor")).toBeEnabled();
    fireEvent.click(removeButton("editor"));
    expect(onChange).toHaveBeenCalledWith([]);
  });

  /** A role grants exactly what it names, its lists included: a
   * client holding the reads alone grants no reader. */
  it("offers a role disabled to a client lacking its lists", () => {
    renderApp(
      <RoleEditor
        value={[]}
        onChange={() => {}}
        catalog={catalog({
          held: (capability) =>
            capability === "secret:read" || capability === "file:read",
        })}
      />,
    );
    expect(checkbox("reader")).toBeDisabled();
    expect(
      screen.getByText(
        role("reader").description +
          " You do not hold it, so you cannot grant it.",
      ),
    ).toBeInTheDocument();
  });

  it("takes a refusal of its own", () => {
    renderApp(
      <RoleEditor
        value={[]}
        onChange={() => {}}
        catalog={catalog()}
        refusal={(capability) =>
          capability === "file:read" ? "Not on these." : undefined
        }
      />,
    );
    expect(checkbox("reader")).toBeDisabled();
    expect(
      screen.getByText("Read secret values and file contents. Not on these."),
    ).toBeInTheDocument();
    expect(checkbox("key-manager")).toBeEnabled();
  });

  it("changes nothing disabled", () => {
    const onChange = vi.fn();
    renderApp(
      <RoleEditor
        value={["reader"]}
        onChange={onChange}
        catalog={catalog()}
        disabled
      />,
    );
    expect(checkbox("reader")).toBeDisabled();
    expect(checkbox("editor")).toBeDisabled();
    expect(removeButton("reader")).toBeDisabled();
    fireEvent.click(screen.getByText(role("editor").description));
    fireEvent.click(removeButton("reader"));
    expect(onChange).not.toHaveBeenCalled();
  });

  it("waits for the roles, and says what listing them takes", () => {
    const { unmount } = renderApp(
      <RoleEditor
        value={[]}
        onChange={() => {}}
        catalog={catalog({ roles: undefined, loaded: false })}
      />,
    );
    expect(screen.getByText("Loading roles...")).toBeInTheDocument();
    unmount();
    // Without role:read: the picked ones by name, no finder.
    const onChange = vi.fn();
    renderApp(
      <RoleEditor
        value={["reader", CUSTOM_ROLE.id]}
        onChange={onChange}
        names={{ [CUSTOM_ROLE.id]: "deployers" }}
        catalog={catalog({
          roles: undefined,
          loaded: false,
          rolesUnreadable: true,
        })}
      />,
    );
    expect(
      screen.getByText("Listing the roles to grant takes role:read."),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("textbox", { name: "Search roles" }),
    ).not.toBeInTheDocument();
    expect(listed()).toEqual([]);
    expect(removeButton("reader")).toBeEnabled();
    fireEvent.click(removeButton("deployers"));
    expect(onChange).toHaveBeenCalledWith(["reader"]);
  });
});

describe("RolePicker", () => {
  it("reads the picked ones by name, edited in a modal", async () => {
    const onChange = vi.fn();
    renderApp(
      <RolePicker
        value={["reader", CUSTOM_ROLE.id, "role_01jgone"]}
        onChange={onChange}
        catalog={catalog()}
        names={{ role_01jgone: "gone" }}
      />,
    );
    // Read inline, with no finder: by the catalog's name, else the
    // policy's, else the reference.
    expect(screen.getByText("reader")).toBeInTheDocument();
    expect(screen.getByText("deployers")).toBeInTheDocument();
    expect(screen.getByText("gone")).toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Edit roles" }));
    const dialog = within(screen.getByRole("dialog", { name: "Roles" }));
    fireEvent.click(dialog.getByRole("checkbox", { name: "editor" }));
    expect(onChange).toHaveBeenCalledWith([
      "reader",
      CUSTOM_ROLE.id,
      "role_01jgone",
      "editor",
    ]);
    fireEvent.click(dialog.getByRole("button", { name: "Remove gone" }));
    expect(onChange).toHaveBeenLastCalledWith(["reader", CUSTOM_ROLE.id]);
    fireEvent.click(dialog.getByRole("button", { name: "Done" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
  });

  it("reads none, and offers no edit disabled", () => {
    renderApp(
      <RolePicker
        value={[]}
        onChange={() => {}}
        catalog={catalog()}
        disabled
      />,
    );
    expect(screen.getByText("None.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Edit roles" })).toBeDisabled();
  });
});
