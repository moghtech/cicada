import { CAPABILITIES, CUSTOM_ROLE, ROLES } from "@/test/catalog";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Route, Routes } from "react-router-dom";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import RolePage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: true,
  /** `GetMyAccess`'s answer for a member. */
  access: { admin: false, grants: [] as unknown[] },
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store: the
  // page's draft is the signed in user's.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      read: mocks.read,
      write: mocks.write,
      getUser: async () => ({ id: "admin", admin: mocks.admin }),
    }),
  };
});
// The logs have their own reads and no part in these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));

/** The editor role, kept at its definition, granted by one policy. */
const EDITOR: Types.RoleEntity = { ...ROLES[2], policies: ["pol-edit"] };

/** The reader role, edited: off its built-in definition. */
const MODIFIED: Types.RoleEntity = {
  ...ROLES[1],
  auto_update: false,
  includes: [],
  capabilities: [Types.Capability.SecretRead],
  policies: ["pol-edit", "pol-read"],
};

/** A custom role no policy grants. */
const SPARE: Types.RoleEntity = {
  ...CUSTOM_ROLE,
  id: "role_01jspare",
  name: "spare",
  description: "Nothing yet.",
  capabilities: [],
  policies: [],
};

const ROLE_LIST = [EDITOR, MODIFIED, CUSTOM_ROLE, SPARE];

/** The policies granting them. */
const POLICIES = [
  { id: "pol-deploy", name: "deploy", enabled: true },
  { id: "pol-edit", name: "editors", enabled: false },
];

function serve() {
  mocks.read.mockImplementation(async (type, params) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return mocks.access;
      case "GetRole": {
        const { id } = params as { id: string };
        const role = ROLE_LIST.find(
          (role) => role.id === id || (role.builtin && role.name === id),
        );
        if (!role) throw { status: 404, result: { error: "Role not found" } };
        return role;
      }
      case "ListRoles":
        return ROLE_LIST;
      case "ListCapabilities":
        return CAPABILITIES;
      case "ListPolicies":
        return POLICIES;
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (_type, params) => ({
    ...SPARE,
    ...(params as object),
  }));
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  mocks.admin = true;
  mocks.access = { admin: false, grants: [] };
});

/** The role page at `/roles/<id>`, beside the roles page a delete
 * leaves for. Resolves once the role shows and, `editable` (the
 * default: the client holds role:update), once the capabilities
 * editor lists the catalog, opened to wait for it and closed again. */
async function renderRole(id: string, { editable = true } = {}) {
  renderApp(
    <Routes>
      <Route path="/roles/:role" element={<RolePage />} />
      <Route path="/roles" element={<p>the roles page</p>} />
    </Routes>,
    { path: "/*", at: `/roles/${id}` },
  );
  const edit = await screen.findByRole("button", {
    name: "Edit capabilities",
  });
  if (!editable) return;
  await waitFor(() => expect(edit).toBeEnabled());
  fireEvent.click(edit);
  await screen.findByRole("checkbox", { name: "secret:read" });
  await done();
}

/** A member holding `capabilities` everywhere. */
function member(...capabilities: string[]) {
  mocks.admin = false;
  mocks.access = {
    admin: false,
    grants: capabilities.map((capability) => ({
      capability,
      all: true,
      ids: [],
    })),
  };
}

/** The capabilities editor, opened by its Edit button if it is not. */
function editor() {
  const open = screen.queryByRole("dialog", { name: "Capabilities" });
  if (open) return within(open);
  fireEvent.click(screen.getByRole("button", { name: "Edit capabilities" }));
  return within(screen.getByRole("dialog", { name: "Capabilities" }));
}

/** A capability's checkbox, in the editor. */
const checkbox = (name: string) => editor().getByRole("checkbox", { name });

/** Closes the editor, if it shows. */
async function done() {
  const open = screen.queryByRole("dialog", { name: "Capabilities" });
  if (!open) return;
  fireEvent.click(within(open).getByRole("button", { name: "Done" }));
  await waitFor(() =>
    expect(
      screen.queryByRole("dialog", { name: "Capabilities" }),
    ).not.toBeInTheDocument(),
  );
}

/** Saves the Config's draft through its confirm dialog, the editor
 * closed. */
async function save() {
  await done();
  fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
}

describe("RolePage built-in roles", () => {
  it("shows a built-in role at its definition, edited without a rename", async () => {
    serve();
    await renderRole(EDITOR.id);
    expect(screen.getByText("Built-in Role")).toBeInTheDocument();
    expect(screen.getByText("Built-in")).toBeInTheDocument();
    expect(screen.queryByText("Modified")).not.toBeInTheDocument();
    // The role it builds on, by the name GetRole takes.
    expect(screen.getByRole("link", { name: "reader" })).toHaveAttribute(
      "href",
      "/roles/reader",
    );
    expect(
      screen.getByText(/^Built into Cicada, which keeps it at its built-in/),
    ).toBeInTheDocument();
    // Policies grant it by its name: it keeps it.
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Reset" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Delete Role" }),
    ).not.toBeInTheDocument();

    expect(checkbox("secret:update")).toBeChecked();
    expect(checkbox("secret:create")).not.toBeChecked();
    fireEvent.click(checkbox("secret:create"));
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateRole", {
        id: EDITOR.id,
        // In catalog order.
        capabilities: [
          "secret:list",
          "secret:read",
          "secret:create",
          "secret:update",
          "file:list",
          "file:read",
          "file:update",
          "environment:list",
          "mapping:list",
          "filesystem:list",
        ],
      }),
    );
  });

  it("resets a modified built-in role, after a confirm", async () => {
    serve();
    await renderRole(MODIFIED.id);
    expect(screen.getByText("Modified")).toBeInTheDocument();
    expect(
      screen.getByText(/^Built into Cicada, and edited/),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByText(
        /The 2 policies granting it grant the built-in capabilities/,
      ),
    ).toBeInTheDocument();
    expect(mocks.write).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Reset" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("ResetRole", {
        id: MODIFIED.id,
      }),
    );
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: "Role reset to its built-in definition.",
        }),
      ),
    );
  });

  it("is view only without role:update: no reset, no edits", async () => {
    member("role:read");
    serve();
    await renderRole(MODIFIED.id, { editable: false });
    // Its capabilities read, with no way to edit them.
    expect(screen.getByText("secret:read")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Edit capabilities" }),
    ).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Reset" }),
    ).not.toBeInTheDocument();
  });

  it("opens a built-in role by its name", async () => {
    serve();
    await renderRole("reader");
    expect(mocks.read).toHaveBeenCalledWith("GetRole", { id: "reader" });
    expect(screen.getByText("Modified")).toBeInTheDocument();
  });
});

describe("RolePage custom roles", () => {
  it("renames a custom role, refusing a name another role has", async () => {
    serve();
    await renderRole(SPARE.id);
    expect(screen.getByText("Custom Role")).toBeInTheDocument();
    expect(screen.getByText("Custom")).toBeInTheDocument();
    fireEvent.click(screen.getByTitle("Rename"));
    const name = screen.getByRole("textbox", { name: "Name" });
    fireEvent.change(name, { target: { value: "reader" } });
    fireEvent.click(screen.getByRole("button", { name: "Save name" }));
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: "A built-in role has this name" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    fireEvent.change(name, { target: { value: " spare-2 " } });
    fireEvent.click(screen.getByRole("button", { name: "Save name" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateRole", {
        id: SPARE.id,
        name: "spare-2",
      }),
    );
  });

  it("deletes a custom role no policy grants", async () => {
    serve();
    await renderRole(SPARE.id);
    expect(screen.getByText("No policy grants this role.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Delete Role" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Delete Role" }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("DeleteRole", {
        id: SPARE.id,
      }),
    );
    expect(await screen.findByText("the roles page")).toBeInTheDocument();
  });

  /** Core refuses to delete a role a policy grants (409). */
  it("keeps a custom role a policy grants, saying why", async () => {
    serve();
    await renderRole(CUSTOM_ROLE.id);
    expect(screen.getByRole("button", { name: "Delete Role" })).toBeDisabled();
    expect(
      screen.getByText(
        "A policy grants this role, so it cannot be deleted. Remove it from the policy first.",
      ),
    ).toBeInTheDocument();
    // The policy, linked by its name.
    expect(await screen.findByRole("link", { name: "deploy" })).toHaveAttribute(
      "href",
      "/policies/pol-deploy",
    );
  });

  it("shows the 409 of a policy granting the role since it loaded", async () => {
    serve();
    await renderRole(SPARE.id);
    mocks.write.mockRejectedValueOnce({
      status: 409,
      result: {
        error: "The role is granted by policies: deploy",
        trace: [],
      },
    });
    vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});
    const reads = mocks.read.mock.calls.filter(([type]) => type === "GetRole");
    fireEvent.click(screen.getByRole("button", { name: "Delete Role" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Delete Role" }),
    );
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ title: "Write request DeleteRole failed" }),
      ),
    );
    // The role read again, to learn of the policy.
    await waitFor(() =>
      expect(
        mocks.read.mock.calls.filter(([type]) => type === "GetRole").length,
      ).toBeGreaterThan(reads.length),
    );
    expect(screen.queryByText("the roles page")).not.toBeInTheDocument();
  });

  it("offers no delete without role:delete", async () => {
    member("role:read", "role:update");
    serve();
    await renderRole(SPARE.id);
    await waitFor(() => expect(checkbox("secret:read")).toBeEnabled());
    expect(
      screen.queryByRole("button", { name: "Delete Role" }),
    ).not.toBeInTheDocument();
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
  });
});

describe("RolePage grants", () => {
  /** A role edit adds to every policy granting the role: Core lets
   * the client add only what it holds. A role no policy grants
   * grants nothing. */
  it("offers only what the client holds once a policy grants the role", async () => {
    member("role:read", "role:update", "secret:read", "secret:create");
    serve();
    await renderRole(CUSTOM_ROLE.id);
    await waitFor(() => expect(checkbox("secret:read")).toBeEnabled());
    expect(checkbox("secret:update")).toBeDisabled();
    // The finder says why.
    expect(
      screen.getAllByText(/You do not hold it, so you cannot grant it\.$/)
        .length,
    ).toBeGreaterThan(0);
  });

  it("offers every capability for a role no policy grants", async () => {
    member("role:read", "role:update");
    serve();
    await renderRole(SPARE.id);
    await waitFor(() => expect(checkbox("secret:update")).toBeEnabled());
    expect(checkbox("encryption_key:custody")).toBeEnabled();
  });

  it("names the granting policies by id without policy:read", async () => {
    member("role:read");
    serve();
    await renderRole(MODIFIED.id, { editable: false });
    expect(await screen.findByText("pol-read")).toBeInTheDocument();
    expect(screen.getByText("pol-edit")).toBeInTheDocument();
    expect(
      screen.getByText("Their names take policy:read."),
    ).toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListPolicies",
      expect.anything(),
    );
  });

  it("marks a disabled granting policy", async () => {
    serve();
    await renderRole(EDITOR.id);
    const link = await screen.findByRole("link", { name: "editors" });
    expect(link).toHaveAttribute("href", "/policies/pol-edit");
    expect(
      within(link.parentElement!).getByText("Disabled"),
    ).toBeInTheDocument();
  });
});
