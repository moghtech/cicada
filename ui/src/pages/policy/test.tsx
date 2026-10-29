import { CAPABILITIES, CUSTOM_ROLE, ROLES } from "@/test/catalog";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import PolicyPage from "./index";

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

/** A reader over every environment: its file capabilities lack a
 * scope, so Core derived the role's environment ones alone. */
const POLICY: Types.PolicyRecord = {
  id: "pol-1",
  name: "readers",
  enabled: true,
  groups: ["ops"],
  roles: ["reader"],
  role_names: ["reader"],
  capabilities: [],
  effective_capabilities: [
    Types.Capability.SecretList,
    Types.Capability.SecretRead,
    Types.Capability.EnvironmentList,
    Types.Capability.MappingList,
  ],
  environments: ["*"],
  environment_names: ["*"],
  filesystems: [],
  filesystem_names: [],
  encryption_keys: [],
  encryption_key_names: [],
  providers: [],
  provider_names: [],
  managed_groups: [],
  created_at: "2026-10-21T10:00:00Z",
  updated_at: "2026-10-21T10:00:00Z",
};

/** Serves `policy`, and `roles` as the role catalog (the built-in
 * roles and the custom one by default). */
function serve(
  policy: Types.PolicyRecord = POLICY,
  roles: Types.RoleEntity[] = [...ROLES, CUSTOM_ROLE],
) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return mocks.access;
      case "GetPolicy":
        return policy;
      case "ListRoles":
        return roles;
      case "ListCapabilities":
        return CAPABILITIES;
      default:
        return [];
    }
  });
  mocks.write.mockImplementation(async (_type, params) => ({
    ...POLICY,
    ...(params as object),
  }));
}

/** A policy granting nothing yet: as created, named and grouped. */
const BLANK: Types.PolicyRecord = {
  ...POLICY,
  roles: [],
  role_names: [],
  effective_capabilities: [],
  environments: [],
  environment_names: [],
};

/** `policy` served, and `lists` besides: each by its request type, a
 * value or a function of the request's params. */
function serveAlso(
  policy: Types.PolicyRecord,
  lists: Record<string, unknown | ((params: unknown) => unknown)>,
) {
  serve(policy);
  const served = mocks.read.getMockImplementation()!;
  mocks.read.mockImplementation(async (type, params) => {
    if (!(type in lists)) return served(type, params);
    const list = lists[type];
    return typeof list === "function" ? list(params) : list;
  });
}

/** The environments the scope picker lists. */
const ENVIRONMENTS = [
  { id: "env_prod", name: "prod", path: "app/prod" },
  { id: "env_dev", name: "dev", path: "app/dev" },
];

/** The options of everything below app/prod, and app/dev. */
const BELOW_PROD = "app/prod/* everything below";
const BELOW_DEV = "app/dev/* everything below";

/** `policy` served, and the environments listed. */
const serveScoped = (policy: Types.PolicyRecord) =>
  serveAlso(policy, { ListEnvironments: ENVIRONMENTS });

/** The providers the scope picker lists. */
const PROVIDERS = [{ id: "prov-vault", name: "vault", kind: "Vault" }];

/** The reader role, as the catalog serves it: the policies here
 * grant it. */
const READER = ROLES.find((role) => role.name === "reader")!;

/** A grant of `capability` on everything of its kind, as
 * `GetMyAccess` lists it. */
const onAll = (capability: string) => ({ capability, all: true, ids: [] });

/** The reader role's lists, held on every environment and every
 * filesystem: a lead granting the role holds them, as a policy grants
 * exactly what its roles name. Its reads are held where each test
 * says. */
const READER_LISTS = READER.capabilities
  .filter((capability) => capability.endsWith(":list"))
  .map(onAll);

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  mocks.admin = true;
  mocks.access = { admin: false, grants: [] };
});

/** Renders the policy page. Resolves once the policy shows and,
 * `editable` (the default: the client may update it), once the roles
 * editor lists the catalog, opened to wait for it and closed again. */
async function renderPage({ editable = true } = {}) {
  renderApp(<PolicyPage />, {
    path: "/policies/:policy",
    at: "/policies/pol-1",
  });
  const edit = await screen.findByRole("button", { name: "Edit roles" });
  if (!editable) return;
  await waitFor(() => expect(edit).toBeEnabled());
  fireEvent.click(edit);
  await screen.findByRole("checkbox", { name: "reader" });
  await done();
}

type Editor = "Roles" | "Capabilities";

/** The editor of `kind`, showing: the other's closed first (one
 * shows at a time), its own opened by its Edit button if it is not. */
function editor(kind: Editor) {
  const other: Editor = kind === "Roles" ? "Capabilities" : "Roles";
  const open = screen.queryByRole("dialog", { name: other });
  if (open) fireEvent.click(within(open).getByRole("button", { name: "Done" }));
  const own = screen.queryByRole("dialog", { name: kind });
  if (own) return within(own);
  fireEvent.click(
    screen.getByRole("button", { name: `Edit ${kind.toLowerCase()}` }),
  );
  return within(screen.getByRole("dialog", { name: kind }));
}

/** The editor of `kind`, once its Edit button allows it. */
async function openEditor(kind: Editor) {
  await waitFor(() =>
    expect(
      screen.getByRole("button", { name: `Edit ${kind.toLowerCase()}` }),
    ).toBeEnabled(),
  );
  return editor(kind);
}

/** A role's or a capability's checkbox, in its editor. */
const checkbox = (name: string) =>
  editor(name.includes(":") ? "Capabilities" : "Roles").getByRole("checkbox", {
    name,
  });

/** Closes the editor showing, if one does. */
async function done() {
  for (const kind of ["Roles", "Capabilities"] as const) {
    const open = screen.queryByRole("dialog", { name: kind });
    if (open)
      fireEvent.click(within(open).getByRole("button", { name: "Done" }));
  }
  // By name: a create form's popover is a dialog of its own.
  await waitFor(() => {
    for (const kind of ["Roles", "Capabilities"] as const) {
      expect(
        screen.queryByRole("dialog", { name: kind }),
      ).not.toBeInTheDocument();
    }
  });
}

/** Saves the Config's draft through its confirm dialog, the editors
 * closed. */
async function save() {
  await done();
  fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
}

const allSwitch = (label: string) =>
  screen.queryByRole("switch", { name: new RegExp(`^${label}`) });

/** The Effective Capabilities section. */
const effective = () =>
  within(screen.getByRole("group", { name: "Effective capabilities" }));

/** The preview of the draft, under "After saving". */
const preview = () => within(screen.getByText("After saving").parentElement!);

describe("PolicyPage grants", () => {
  it("shows the saved grants, and the scopes they call for", async () => {
    serve();
    await renderPage();
    expect(checkbox("reader")).toBeChecked();
    expect(checkbox("secret:read")).not.toBeChecked();
    // `"*"` reads as every environment.
    expect(allSwitch("All environments")).toBeChecked();
    expect(screen.getByPlaceholderText("All environments")).toBeDisabled();
    // The reader's file capability calls for the filesystems.
    expect(allSwitch("All filesystems")).not.toBeChecked();
    expect(allSwitch("All encryption keys")).toBeNull();
    // What Core derived.
    expect(effective().getByText("secret:read")).toBeInTheDocument();
    expect(effective().queryByText("After saving")).not.toBeInTheDocument();
  });

  it("previews the draft, and saves what changed", async () => {
    serve();
    await renderPage();
    fireEvent.click(checkbox("key-manager"));
    // The key picker follows the draft role.
    expect(allSwitch("All encryption keys")).not.toBeChecked();
    expect(await screen.findByText("After saving")).toBeInTheDocument();
    // Without a key scope, the role's capabilities reach nothing.
    expect(effective().queryByText("encryption_key:rotate")).toBeNull();
    fireEvent.click(allSwitch("All encryption keys")!);
    expect(effective().getByText("encryption_key:rotate")).toBeInTheDocument();

    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        roles: ["reader", "key-manager"],
        encryption_keys: ["*"],
      }),
    );
  });

  /** Core refuses an explicit capability without its scope: the draft
   * stays for a fix. */
  it("refuses to save a capability without its scope", async () => {
    serve();
    await renderPage();
    fireEvent.click(checkbox("file:create"));
    expect(
      await screen.findByText("Capabilities without a scope"),
    ).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: "Pick the scope of file:create before saving.",
        }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });
});

describe("PolicyPage roles", () => {
  /** Policies grant a built-in role by its name, a custom role by
   * its id. */
  it("grants a custom role by its id, marked custom", async () => {
    serve();
    await renderPage();
    const deployers = checkbox("deployers");
    expect(deployers).not.toBeChecked();
    const row = deployers.closest("tr") as HTMLElement;
    expect(within(row).getByText("Custom")).toBeInTheDocument();
    expect(within(row).getByText("secret:create")).toBeInTheDocument();
    fireEvent.click(deployers);
    // Its capabilities count like a built-in role's.
    expect(await screen.findByText("After saving")).toBeInTheDocument();
    expect(effective().getByText("secret:create")).toBeInTheDocument();

    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        roles: ["reader", "role_01jdeployers"],
      }),
    );
  });

  it("reads a saved custom role back by its id", async () => {
    serve({
      ...POLICY,
      roles: ["role_01jdeployers"],
      role_names: ["deployers"],
    });
    await renderPage();
    expect(checkbox("deployers")).toBeChecked();
    expect(checkbox("reader")).not.toBeChecked();
    // Its two capabilities are marked as granted through it.
    editor("Capabilities");
    expect(
      screen.getAllByText(/Also granted by the role deployers\.$/),
    ).toHaveLength(2);
  });

  /** The roles take role:read: the policy's roles show by their
   * names, as the policy reads them back. The capabilities list
   * without it. */
  it("shows the policy's roles by name without role:read", async () => {
    mocks.admin = false;
    mocks.access = {
      admin: false,
      grants: [
        { capability: "policy:read", all: true, ids: [] },
        { capability: "policy:update", all: true, ids: [] },
      ],
    };
    serve({
      ...POLICY,
      roles: ["reader", "role_01jdeployers"],
      role_names: ["reader", "deployers"],
      capabilities: [Types.Capability.SecretList],
    });
    // The roles by name, with no catalog to wait for.
    await renderPage({ editable: false });
    expect(screen.getByText("reader")).toBeInTheDocument();
    expect(screen.getByText("deployers")).toBeInTheDocument();
    // Picked, without a finder to pick from.
    const roles = await openEditor("Roles");
    expect(roles.getByRole("button", { name: "Remove reader" })).toBeEnabled();
    expect(
      roles.queryByRole("checkbox", { name: "reader" }),
    ).not.toBeInTheDocument();
    expect(
      roles.getByText("Listing the roles to grant takes role:read."),
    ).toBeInTheDocument();
    // The capabilities, each with its description. The explicit one
    // can go, the others are not held.
    const capabilities = await openEditor("Capabilities");
    const list = await capabilities.findByRole("checkbox", {
      name: "secret:list",
    });
    expect(list).toBeChecked();
    expect(list).toBeEnabled();
    expect(checkbox("secret:read")).toBeDisabled();
    expect(
      screen.getByText(
        CAPABILITIES.find((entry) => entry.capability === "secret:list")!
          .description + " You do not hold it, so you cannot grant it.",
      ),
    ).toBeInTheDocument();
    // No roles read for Core to refuse.
    expect(mocks.read).not.toHaveBeenCalledWith("ListRoles", {});
    expect(mocks.read).toHaveBeenCalledWith("ListCapabilities", {});

    // A role can still go.
    fireEvent.click(
      editor("Roles").getByRole("button", { name: "Remove deployers" }),
    );
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        roles: ["reader"],
      }),
    );
  });
});

describe("PolicyPage scopes", () => {
  /** A helpdesk policy: users within ops, every provider read, for
   * every user. */
  const HELPDESK: Types.PolicyRecord = {
    ...POLICY,
    groups: ["*"],
    roles: ["user-manager"],
    role_names: ["user-manager"],
    capabilities: [Types.Capability.ProviderRead],
    effective_capabilities: [Types.Capability.ProviderRead],
    environments: [],
    environment_names: [],
    providers: ["*"],
    provider_names: ["*"],
  };

  it("shows the provider and managed group scopes, and all users", async () => {
    serve(HELPDESK);
    await renderPage();
    expect(allSwitch("Everyone")).toBeChecked();
    expect(allSwitch("All providers")).toBeChecked();
    // The role's user capabilities call for the managed groups.
    expect(allSwitch("All groups")).not.toBeChecked();
    expect(allSwitch("All environments")).toBeNull();

    fireEvent.click(allSwitch("All groups")!);
    expect(await screen.findByText("After saving")).toBeInTheDocument();
    expect(effective().getByText("user:update")).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        managed_groups: ["*"],
      }),
    );
  });
});

describe("PolicyPage access", () => {
  it("is view only without policy:update, and offers no delete without policy:delete", async () => {
    mocks.admin = false;
    mocks.access = {
      admin: false,
      grants: [{ capability: "policy:read", all: true, ids: [] }],
    };
    serve();
    await renderPage({ editable: false });
    // The policy's role reads, with no way to edit the grants.
    expect(screen.getByText("reader")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Edit roles" })).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Edit capabilities" }),
    ).toBeDisabled();
    expect(allSwitch("All environments")).toBeDisabled();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Delete Policy" }),
    ).not.toBeInTheDocument();
  });

  it("offers the edits with policy:update, the delete with policy:delete", async () => {
    mocks.admin = false;
    mocks.access = {
      admin: false,
      grants: [
        { capability: "policy:read", all: true, ids: [] },
        { capability: "policy:update", all: true, ids: [] },
        { capability: "policy:delete", all: true, ids: [] },
        // The roles' read.
        { capability: "role:read", all: true, ids: [] },
        { capability: "secret:read", all: true, ids: [] },
        { capability: "file:read", all: true, ids: [] },
      ],
    };
    serve();
    await renderPage();
    await waitFor(() => expect(checkbox("reader")).toBeEnabled());
    // The client holds no file:update: it cannot grant it.
    expect(checkbox("file:update")).toBeDisabled();
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Delete Policy" }),
    ).toBeInTheDocument();
  });
});

describe("PolicyPage reach", () => {
  /** A team lead over `managed`: it reads every policy, and edits and
   * deletes those of its managed groups. */
  const lead = (managed: string[] | "all") => {
    mocks.admin = false;
    const scope = {
      all: managed === "all",
      ids: managed === "all" ? [] : managed,
    };
    mocks.access = {
      admin: false,
      grants: [
        { capability: "policy:read", all: true, ids: [] },
        { capability: "policy:update", ...scope },
        { capability: "policy:delete", ...scope },
        { capability: "role:read", all: true, ids: [] },
      ],
    };
  };

  /** Waits for the member's access, which the role catalog takes. */
  const accessIn = () =>
    waitFor(() => expect(mocks.read).toHaveBeenCalledWith("ListRoles", {}));

  it("is view only on a policy of a group out of reach", async () => {
    lead(["payments"]);
    serve({ ...POLICY, groups: ["payments", "ops"] });
    await renderPage({ editable: false });
    await accessIn();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Edit roles" })).toBeDisabled(),
    );
    expect(screen.getByRole("switch", { name: /^Enabled/ })).toBeDisabled();
    expect(screen.getByRole("combobox", { name: "Groups" })).toBeDisabled();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Delete Policy" }),
    ).not.toBeInTheDocument();
  });

  it("is view only on a policy of every user short of every group", async () => {
    lead(["payments"]);
    serve({ ...POLICY, groups: ["*"] });
    await renderPage({ editable: false });
    await accessIn();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Edit roles" })).toBeDisabled(),
    );
    // Shown, as the policy holds it, but locked.
    expect(allSwitch("Everyone")).toBeChecked();
    expect(allSwitch("Everyone")).toBeDisabled();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
  });

  it("edits a policy within the managed groups, among them alone", async () => {
    lead(["payments", "ops"]);
    // A new group gets the whole policy: the lead holds what it
    // grants, the reader role's lists included.
    mocks.access.grants.push(...READER.capabilities.map(onAll));
    serve();
    await renderPage();
    await accessIn();
    await waitFor(() => expect(checkbox("reader")).toBeEnabled());
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Delete Policy" }),
    ).toBeInTheDocument();
    // Every user takes policy:update on every group.
    expect(allSwitch("Everyone")).toBeNull();
    const groups = screen.getByRole("combobox", { name: "Groups" });
    fireEvent.click(groups);
    // The managed groups not picked yet (ops is).
    expect(
      (await screen.findAllByRole("option")).map((o) => o.textContent),
    ).toEqual(["payments"]);
    fireEvent.click(screen.getByRole("option", { name: "payments" }));

    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        groups: ["ops", "payments"],
      }),
    );
  });

  /** Core checks the groups after the update too: a policy of no
   * group takes policy:update on every group. */
  it("refuses to save a policy left without a group", async () => {
    lead(["ops"]);
    serve();
    await renderPage();
    await accessIn();
    await waitFor(() => expect(checkbox("reader")).toBeEnabled());
    const groups = screen.getByRole("combobox", { name: "Groups" });
    // Backspace in the empty input takes the last group off.
    groups.focus();
    fireEvent.keyDown(groups, { key: "Backspace" });
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message:
            "Pick the policy's groups among the groups you manage before saving. A policy of no group takes policy:update on every group.",
        }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("offers all users with policy:update on every group", async () => {
    lead("all");
    serve();
    await renderPage();
    await accessIn();
    await waitFor(() => expect(allSwitch("Everyone")).toBeEnabled());
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
  });
});

describe("PolicyPage members", () => {
  it("lists the users and devices of the policy's groups", async () => {
    serve();
    const served = mocks.read.getMockImplementation()!;
    // Core filters by the policy's groups: ben, in web alone, is not
    // in them.
    mocks.read.mockImplementation(async (type, params) => {
      if (type === "ListUsers") {
        expect(params).toMatchObject({ groups: ["ops"] });
        return [
          { id: "user_ann", username: "ann", enabled: true, groups: ["ops"] },
        ];
      }
      if (type === "ListDevices") {
        expect(params).toMatchObject({ groups: ["ops"] });
        return [
          { id: "dev_runner", name: "runner", enabled: true, groups: ["ops"] },
        ];
      }
      return served(type, params);
    });
    await renderPage();
    const users = within(
      await screen.findByRole("group", { name: "Member users" }),
    );
    expect(await users.findByRole("link", { name: "ann" })).toHaveAttribute(
      "href",
      "/users/user_ann",
    );
    expect(users.queryByRole("link", { name: "ben" })).not.toBeInTheDocument();
    expect(
      within(screen.getByRole("group", { name: "Member devices" })).getByRole(
        "link",
        {
          name: "runner",
        },
      ),
    ).toHaveAttribute("href", "/devices/dev_runner");
  });
});

describe("PolicyPage subset rule", () => {
  /** A team lead editing the policies of `managed`, holding `grants`
   * besides. */
  const lead = (managed: string[], ...grants: unknown[]) => {
    mocks.admin = false;
    mocks.access = {
      admin: false,
      grants: [
        { capability: "policy:read", all: true, ids: [] },
        { capability: "policy:update", all: false, ids: managed },
        { capability: "role:read", all: true, ids: [] },
        ...grants,
      ],
    };
  };

  /** Waits for the lead's access: the roles take it. */
  const editable = () =>
    waitFor(() => expect(checkbox("reader")).toBeEnabled());

  const option = (name: string) => screen.getByRole("option", { name });

  it("offers the environments the lead may grant the policy's reads on", async () => {
    // The lists everywhere, the read on app/prod alone.
    lead(["ops"], ...READER_LISTS, {
      capability: "secret:read",
      all: false,
      ids: ["env_prod"],
    });
    serveScoped({
      ...POLICY,
      environments: ["env_prod"],
      environment_names: ["app/prod"],
    });
    await renderPage();
    await editable();
    // Not on every environment: no switch, and a note says why.
    expect(allSwitch("All environments")).toBeNull();
    expect(
      screen.getByText(
        "You can grant only what you hold. The environments you lack secret:read on cannot be added. Everything below an environment takes secret:read on everything below it, or below an environment above it.",
      ),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("combobox", { name: "Environments" }));
    await screen.findByRole("option", { name: "app/dev" });
    expect(option("app/dev")).toHaveAttribute("aria-disabled", "true");
    expect(option("app/prod")).not.toHaveAttribute("aria-disabled");
  });

  /** A narrowing adds nothing: the saved policy granted it all. */
  it("lets a policy of every environment narrow to any of them", async () => {
    lead(["ops"]);
    serveScoped(POLICY);
    await renderPage();
    await editable();
    expect(allSwitch("All environments")).toBeChecked();
    fireEvent.click(allSwitch("All environments")!);
    fireEvent.click(screen.getByRole("combobox", { name: "Environments" }));
    await screen.findByRole("option", { name: "app/dev" });
    expect(option("app/dev")).not.toHaveAttribute("aria-disabled");
    fireEvent.click(option("app/dev"));
    expect(screen.queryByText("Grants you do not hold")).toBeNull();

    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        environments: ["env_dev"],
      }),
    );
  });

  /** A new group gets the whole policy: everything it grants counts,
   * not only what the edit adds. */
  it("holds the save of a new group while the policy grants what the lead lacks", async () => {
    lead(["ops", "payments"]);
    serve();
    await renderPage();
    await editable();
    expect(screen.queryByText("Grants you do not hold")).toBeNull();
    fireEvent.click(screen.getByRole("combobox", { name: "Groups" }));
    fireEvent.click(await screen.findByRole("option", { name: "payments" }));
    expect(
      await screen.findByText("Grants you do not hold"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /^Adding a group or enabling the policy gives all of it/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText("secret:read on every environment"),
    ).toBeInTheDocument();

    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message:
            "Remove the grants you do not hold before saving. You can grant only what you hold.",
        }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("refuses a capability the lead lacks on a picked environment", async () => {
    // The editor role's capabilities, the secret ones on app/prod
    // alone.
    lead(
      ["ops"],
      ...READER_LISTS,
      { capability: "secret:read", all: false, ids: ["env_prod"] },
      { capability: "secret:update", all: false, ids: ["env_prod"] },
      { capability: "file:read", all: true, ids: [] },
      { capability: "file:update", all: true, ids: [] },
    );
    serveScoped({
      ...POLICY,
      environments: ["env_prod", "env_dev"],
      environment_names: ["app/prod", "app/dev"],
    });
    await renderPage();
    await editable();
    const scoped =
      " You do not hold it on all the environments picked below, so you cannot grant it there.";
    expect(checkbox("secret:update")).toBeDisabled();
    expect(
      screen.getByText(
        CAPABILITIES.find((entry) => entry.capability === "secret:update")!
          .description + scoped,
      ),
    ).toBeInTheDocument();
    // The role holding it, likewise. Its secret:read the policy
    // grants there already.
    expect(checkbox("editor")).toBeDisabled();
    expect(
      screen.getByText("Read and update existing secrets and files." + scoped),
    ).toBeInTheDocument();
    // Not on the filesystems: none is picked.
    expect(checkbox("file:update")).toBeEnabled();
  });

  /** An update counts what it adds: a saved subtree entry stays, and
   * goes, whatever the lead holds. */
  it("keeps a saved subtree entry the lead lacks, offering no new one", async () => {
    lead(["ops"], ...READER_LISTS, {
      capability: "secret:read",
      all: false,
      ids: ["env_prod", "env_dev"],
    });
    serveScoped(APP_TREE);
    await renderPage();
    await editable();
    expect(screen.queryByText("Grants you do not hold")).toBeNull();
    fireEvent.click(screen.getByRole("combobox", { name: "Environments" }));
    await screen.findByRole("option", { name: "app/dev" });
    expect(option("app/dev")).not.toHaveAttribute("aria-disabled");
    // Holding app/dev alone, not everything below it.
    expect(option("app/dev/* everything below")).toHaveAttribute(
      "aria-disabled",
      "true",
    );
  });

  /** A new group gets the whole policy: its subtree entries count,
   * named by their paths. */
  it("names the subtree entries a new group would get", async () => {
    lead(["ops", "payments"], {
      capability: "secret:read",
      all: false,
      ids: ["env_prod", "env_dev"],
    });
    serveScoped(APP_TREE);
    await renderPage();
    await editable();
    fireEvent.click(screen.getByRole("combobox", { name: "Groups" }));
    fireEvent.click(await screen.findByRole("option", { name: "payments" }));
    expect(
      await screen.findByText("secret:read on app, app/*"),
    ).toBeInTheDocument();
  });

  it("offers the managed groups the lead holds an identity capability on", async () => {
    lead(["ops"], {
      capability: "user:update",
      all: false,
      ids: ["ops", "dev"],
    });
    serve(BLANK);
    await renderPage();
    fireEvent.click(checkbox("user:update"));
    await done();
    expect(allSwitch("All groups")).toBeNull();
    fireEvent.click(screen.getByRole("combobox", { name: "Managed Groups" }));
    expect(
      (await screen.findAllByRole("option")).map((o) => o.textContent),
    ).toEqual(["dev", "ops"]);
    fireEvent.click(option("ops"));
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        capabilities: ["user:update"],
        managed_groups: ["ops"],
      }),
    );
  });

  /** Holding everything below app/prod, and app/dev by itself: the
   * lead grants app/prod's subtree, not app/dev's. The tree of the
   * environments it sees tells which subtree is below which. */
  it("offers the subtrees at or below one the lead holds", async () => {
    lead(["ops"], {
      capability: "secret:read",
      all: false,
      ids: ["env_dev"],
      subtrees: ["env_prod"],
    });
    serveScoped(BLANK);
    await renderPage();
    fireEvent.click(checkbox("secret:read"));
    await done();
    fireEvent.click(screen.getByRole("combobox", { name: "Environments" }));
    await screen.findByRole("option", { name: "app/dev" });
    await waitFor(() =>
      expect(option(BELOW_DEV)).toHaveAttribute("aria-disabled", "true"),
    );
    expect(mocks.read).toHaveBeenCalledWith("ListEnvironments", { limit: 0 });
    expect(option(BELOW_PROD)).not.toHaveAttribute("aria-disabled");
    expect(option("app/dev")).not.toHaveAttribute("aria-disabled");
    // The subtree leaves its anchor out.
    expect(option("app/prod")).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(option(BELOW_PROD));
    fireEvent.click(option("app/dev"));
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        capabilities: ["secret:read"],
        environments: ["env_prod/*", "env_dev"],
      }),
    );
  });
});

/** app and everything below it. */
const APP_TREE: Types.PolicyRecord = {
  ...POLICY,
  environments: ["env_app", "env_app/*"],
  environment_names: ["app", "app/*"],
};

/** The environments picker's pills. */
const environmentPills = () => [
  ...screen
    .getByRole("combobox", { name: "Environments" })
    .closest(".mantine-MultiSelect-pillsList")!
    .querySelectorAll(".mantine-MultiSelect-pill"),
];

/** A policy of the reader role over certs of configs (everything
 * below it) and the file app.env: every capability of the role
 * reaches something. */
const CERT_READERS: Types.PolicyRecord = {
  ...POLICY,
  effective_capabilities: READER.capabilities,
  filesystems: ["fs-configs/certs/*", "fs-configs/app.env"],
  filesystem_names: ["configs/certs/*", "configs/app.env"],
};

describe("PolicyPage path entries", () => {
  const FILESYSTEMS = [{ id: "fs-configs", name: "configs" }];

  /** `policy` served, and the filesystem listed, its root empty. */
  function serveFilesystems(policy: Types.PolicyRecord) {
    serve(policy);
    const served = mocks.read.getMockImplementation()!;
    mocks.read.mockImplementation(async (type, params) =>
      type === "ListFilesystems"
        ? FILESYSTEMS
        : type === "GetFilesystem"
          ? FILESYSTEMS.find(
              (filesystem) => filesystem.id === (params as { id: string }).id,
            )
          : served(type, params),
    );
  }

  /** The entries listed, each with what it covers. */
  const listed = () =>
    within(screen.getByRole("list", { name: "Folders and files" }))
      .getAllByRole("listitem")
      .map((item) => item.textContent);

  it("shows the saved path entries by name, and removes one", async () => {
    serve(CERT_READERS);
    await renderPage();
    expect(listed()).toEqual([
      "configs/certs/*everything below",
      "configs/app.envthis node",
    ]);
    // The hint, on the entry (the tooltip's target).
    fireEvent.mouseEnter(
      screen.getByText("configs/app.env").closest(".mantine-Group-root")!,
    );
    expect(
      await screen.findByText(
        "The file or folder at app.env of configs alone: a folder's modes and settings, not its contents nor its name.",
      ),
    ).toBeInTheDocument();
    // Named by the record: nothing fetched.
    expect(mocks.read).not.toHaveBeenCalledWith(
      "GetFilesystem",
      expect.anything(),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Remove configs/app.env" }),
    );
    expect(listed()).toEqual(["configs/certs/*everything below"]);
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        filesystems: ["fs-configs/certs/*"],
      }),
    );
  });

  /** An update counts what it adds: the saved entries stay whatever
   * the lead holds, a new one takes the capabilities on the
   * filesystem, the same entry, or a folder entry above it. */
  it("offers a lead the entries within what it holds", async () => {
    mocks.admin = false;
    mocks.access = {
      admin: false,
      grants: [
        { capability: "policy:read", all: true, ids: [] },
        { capability: "policy:update", all: false, ids: ["ops"] },
        { capability: "role:read", all: true, ids: [] },
        // The reader role's capabilities: its lists everywhere, its
        // file read below certs of configs alone.
        ...READER_LISTS,
        onAll("secret:read"),
        {
          capability: "file:read",
          all: false,
          ids: [],
          subtrees: [],
          paths: ["fs-configs/certs/*"],
          all_kinds: [],
        },
      ],
    };
    serveFilesystems(CERT_READERS);
    await renderPage();
    await waitFor(() => expect(checkbox("reader")).toBeEnabled());
    expect(screen.queryByText("Grants you do not hold")).toBeNull();
    fireEvent.click(
      screen.getByRole("button", { name: "Add a folder or file" }),
    );
    const form = within(
      screen.getByRole("group", { name: "Add a folder or file" }),
    );
    const picker = form.getByRole("button", {
      name: "Filesystem Select filesystem",
    });
    await waitFor(() => expect(picker).toBeEnabled());
    fireEvent.click(picker);
    fireEvent.click(await screen.findByRole("option", { name: /configs/ }));
    const path = form.getByRole("textbox", { name: "Path" });
    const add = form.getByRole("button", { name: "Add" });
    fireEvent.change(path, { target: { value: "certs/ca.pem" } });
    expect(add).toBeEnabled();
    fireEvent.change(path, { target: { value: "other.env" } });
    expect(add).toBeDisabled();
    expect(
      form.getByText(/^You can grant only what you hold: you lack/),
    ).toBeInTheDocument();
    // The held folder itself neither: what is held is below it.
    fireEvent.change(path, { target: { value: "certs" } });
    fireEvent.click(
      form.getByRole("radio", { name: "The file or folder itself" }),
    );
    expect(add).toBeDisabled();
    expect(
      form.getByText(/^You can grant only what you hold: you lack/),
    ).toBeInTheDocument();
    // Nor the whole filesystem.
    fireEvent.click(screen.getByRole("combobox", { name: "Filesystems" }));
    expect(
      await screen.findByRole("option", { name: "configs" }),
    ).toHaveAttribute("aria-disabled", "true");
  });
});

/**
 * Adding the path entries of the filesystems: a folder or file inside
 * a filesystem, picked from its tree or typed, as `"<id>/<path>/*"`
 * (everything below the folder) or `"<id>/<path>"` (the node).
 */
describe("PolicyPage adding path entries", () => {
  const FILESYSTEMS = [{ id: "fs-configs", name: "configs" }];
  /** The filesystem's tree: certs (holding ca.pem) and app.env at
   * the root. */
  const ROOT_NODES = [
    {
      id: "node-certs",
      filesystem: "fs-configs",
      inode: 2,
      parent: 1,
      name: "certs",
      kind: "Folder",
    },
    {
      id: "node-app",
      filesystem: "fs-configs",
      inode: 3,
      parent: 1,
      name: "app.env",
      kind: "File",
    },
  ];
  const CERTS_NODES = [
    {
      id: "node-ca",
      filesystem: "fs-configs",
      inode: 4,
      parent: 2,
      name: "ca.pem",
      kind: "File",
    },
  ];

  /** Opens the add form of a folder or file with the filesystem
   * picked, on the reader policy (its file reads take the
   * filesystems). */
  async function openAddForm() {
    serveAlso(POLICY, {
      ListFilesystems: FILESYSTEMS,
      GetFilesystem: (params: unknown) =>
        FILESYSTEMS.find(
          (filesystem) => filesystem.id === (params as { id: string }).id,
        ),
      ListNodes: (params: unknown) =>
        (params as { parent: number }).parent === 2 ? CERTS_NODES : ROOT_NODES,
    });
    await renderPage();
    fireEvent.click(
      screen.getByRole("button", { name: "Add a folder or file" }),
    );
    const picker = await screen.findByRole("button", {
      name: "Filesystem Select filesystem",
    });
    await waitFor(() => expect(picker).toBeEnabled());
    fireEvent.click(picker);
    fireEvent.click(await screen.findByRole("option", { name: /configs/ }));
    return within(screen.getByRole("group", { name: "Add a folder or file" }));
  }

  /** The entries listed, each with what it covers (its texts: a
   * hovered entry's hint renders beside them). */
  const entries = () =>
    within(screen.getByRole("list", { name: "Folders and files" }))
      .getAllByRole("listitem")
      .map((item) =>
        [...item.querySelectorAll("p")]
          .map((text) => text.textContent)
          .join(""),
      );
  const entriesSoon = (expected: string[]) =>
    waitFor(() => expect(entries()).toEqual(expected));

  it("browses the filesystem's tree, adding a folder's contents or a node", async () => {
    const form = await openAddForm();
    // The root's children, once listed.
    fireEvent.click(await form.findByRole("button", { name: "Pick certs" }));
    const path = form.getByRole("textbox", { name: "Path" });
    expect(path).toHaveValue("certs");
    // A folder: everything below it, by default.
    expect(
      form.getByRole("radio", { name: "Everything below the folder" }),
    ).toBeChecked();
    fireEvent.click(form.getByRole("button", { name: "Add" }));
    await entriesSoon(["configs/certs/*everything below"]);
    // The form stays for the next one, its path cleared.
    expect(path).toHaveValue("");

    // Into certs: a file is the node itself.
    fireEvent.click(form.getByRole("button", { name: "Open certs" }));
    fireEvent.click(await form.findByRole("button", { name: "Pick ca.pem" }));
    expect(path).toHaveValue("certs/ca.pem");
    expect(
      form.getByRole("radio", { name: "The file or folder itself" }),
    ).toBeChecked();
    fireEvent.click(form.getByRole("button", { name: "Add" }));
    await entriesSoon([
      "configs/certs/*everything below",
      "configs/certs/ca.pemthis node",
    ]);

    // Each entry tells what it covers, and goes with its button.
    fireEvent.mouseEnter(
      screen.getByText("configs/certs/*").closest(".mantine-Group-root")!,
    );
    expect(
      await screen.findByText(
        "Everything below the folder certs of configs, current and future, but not the folder itself.",
      ),
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: "Remove configs/certs/ca.pem" }),
    );
    await entriesSoon(["configs/certs/*everything below"]);

    // Typed: the node itself.
    fireEvent.change(path, { target: { value: "app.env" } });
    fireEvent.click(
      form.getByRole("radio", { name: "The file or folder itself" }),
    );
    fireEvent.keyDown(path, { key: "Enter" });
    await entriesSoon([
      "configs/certs/*everything below",
      "configs/app.envthis node",
    ]);
    // Enter added the entry, not saved the policy.
    expect(mocks.write).not.toHaveBeenCalled();

    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        filesystems: ["fs-configs/certs/*", "fs-configs/app.env"],
      }),
    );
  });

  it("validates a typed path as Core does", async () => {
    const form = await openAddForm();
    const path = form.getByRole("textbox", { name: "Path" });
    const add = form.getByRole("button", { name: "Add" });
    expect(add).toBeDisabled();
    for (const [typed, error] of [
      ["certs//ca.pem", "A path cannot start or end with '/', nor repeat it"],
      ["certs/ ca.pem", "The component ' ca.pem' has surrounding whitespace"],
      ["certs/*", /^'\*': Name cannot be '\*'/],
      ["../certs", /^'\.\.': Name cannot be '\.' or '\.\.'/],
    ] as const) {
      fireEvent.change(path, { target: { value: typed } });
      expect(form.getByText(error)).toBeInTheDocument();
      expect(add).toBeDisabled();
    }
    // Surrounding whitespace and slashes are dropped, the components
    // kept as written (everything below the path, by default).
    fireEvent.change(path, { target: { value: " /certs/ca.pem/ " } });
    expect(add).toBeEnabled();
    fireEvent.click(add);
    await entriesSoon(["configs/certs/ca.pem/*everything below"]);
    // Listed already.
    fireEvent.change(path, { target: { value: "certs/ca.pem" } });
    expect(form.getByText("Already listed.")).toBeInTheDocument();
    expect(add).toBeDisabled();
  });
});

describe("PolicyPage subtrees", () => {
  it("shows the saved subtree entries by their paths, and removes one", async () => {
    serve(APP_TREE);
    await renderPage();
    // Named by the record: the picker lists neither.
    expect(environmentPills().map((pill) => pill.textContent)).toEqual([
      "app",
      "app/*",
    ]);
    fireEvent.click(
      environmentPills()
        .find((pill) => pill.textContent === "app/*")!
        .querySelector("button")!,
    );
    expect(environmentPills().map((pill) => pill.textContent)).toEqual(["app"]);
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        environments: ["env_app"],
      }),
    );
  });

  it("offers everything below each environment, saved as its subtree entry", async () => {
    serveScoped(POLICY);
    await renderPage();
    // Off every environment, the picker lists each one, then
    // everything below it.
    fireEvent.click(allSwitch("All environments")!);
    fireEvent.click(screen.getByRole("combobox", { name: "Environments" }));
    await screen.findByRole("option", { name: "app/dev" });
    expect(
      screen.getAllByRole("option").map((option) => option.textContent),
    ).toEqual(["app/prod", BELOW_PROD, "app/dev", BELOW_DEV]);
    fireEvent.click(screen.getByRole("option", { name: BELOW_PROD }));
    // The pill names it by its path.
    expect(environmentPills().map((pill) => pill.textContent)).toEqual([
      "app/prod/*",
    ]);
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        environments: ["env_prod/*"],
      }),
    );
  });
});

describe("PolicyPage draft scopes", () => {
  it("shows the scope pickers the draft's grants call for", async () => {
    serve(BLANK);
    await renderPage();
    expect(allSwitch("All environments")).toBeNull();
    expect(allSwitch("All filesystems")).toBeNull();
    expect(allSwitch("All encryption keys")).toBeNull();

    // secret:* applies to environments.
    fireEvent.click(checkbox("secret:create"));
    expect(allSwitch("All environments")).toBeInTheDocument();
    expect(allSwitch("All filesystems")).toBeNull();
    expect(allSwitch("All encryption keys")).toBeNull();

    // key-manager's capabilities apply to encryption keys.
    fireEvent.click(checkbox("key-manager"));
    expect(allSwitch("All encryption keys")).toBeInTheDocument();
    expect(allSwitch("All filesystems")).toBeNull();

    // A role's file capabilities call for the filesystems.
    fireEvent.click(checkbox("reader"));
    expect(allSwitch("All filesystems")).toBeInTheDocument();

    fireEvent.click(checkbox("reader"));
    fireEvent.click(checkbox("key-manager"));
    expect(allSwitch("All filesystems")).toBeNull();
    expect(allSwitch("All encryption keys")).toBeNull();
    expect(allSwitch("All environments")).toBeInTheDocument();
  });

  it("keeps a scope that holds something, saying nothing uses it", async () => {
    serve(BLANK);
    await renderPage();
    fireEvent.click(checkbox("reader"));
    await done();
    fireEvent.click(allSwitch("All environments")!);
    fireEvent.click(checkbox("reader"));
    await done();
    // Still shown, to be cleared.
    expect(allSwitch("All environments")).toBeChecked();
    expect(
      screen.getByText(/No granted capability applies to environments/),
    ).toBeInTheDocument();
    fireEvent.click(allSwitch("All environments")!);
    expect(allSwitch("All environments")).toBeNull();
  });

  it("shows the providers picker for the provider capabilities, saving the pick", async () => {
    serveAlso(BLANK, { ListProviders: PROVIDERS });
    await renderPage();
    expect(allSwitch("All providers")).toBeNull();
    fireEvent.click(checkbox("provider:update"));
    await done();
    expect(allSwitch("All environments")).toBeNull();
    fireEvent.click(screen.getByRole("combobox", { name: "Providers" }));
    fireEvent.click(await screen.findByRole("option", { name: "vault" }));
    expect(preview().getByText("provider:update")).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        capabilities: ["provider:update"],
        providers: ["prov-vault"],
      }),
    );
  });

  /** The user, device and onboarding key capabilities reach the
   * principals within the managed groups: free-form group names, or
   * every group. */
  it("shows the managed groups picker for the identity capabilities", async () => {
    serve(BLANK);
    await renderPage();
    expect(allSwitch("All groups")).toBeNull();
    fireEvent.click(checkbox("user-manager"));
    await done();
    expect(allSwitch("All groups")).toBeInTheDocument();
    // Nothing reached yet: the role's capabilities are inert.
    expect(preview().queryByText("user:update")).toBeNull();
    const groups = screen.getByRole("combobox", { name: "Managed Groups" });
    // It takes input only while focused.
    groups.focus();
    fireEvent.change(groups, { target: { value: "ops" } });
    fireEvent.keyDown(groups, { key: "Enter" });
    expect(preview().getByText("user:update")).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        roles: ["user-manager"],
        managed_groups: ["ops"],
      }),
    );
  });

  /** The global capabilities need no scope. */
  it("asks no scope for a global capability", async () => {
    serve(BLANK);
    await renderPage();
    fireEvent.click(checkbox("environment:create"));
    await done();
    expect(allSwitch("All environments")).toBeNull();
    expect(
      screen.queryByText("Capabilities without a scope"),
    ).not.toBeInTheDocument();
    expect(preview().getByText("environment:create")).toBeInTheDocument();
  });

  it("previews the roles' and the picked capabilities that have a scope", async () => {
    serve(BLANK);
    await renderPage();
    expect(effective().getByText(/^Nothing/)).toBeInTheDocument();
    fireEvent.click(checkbox("reader"));
    fireEvent.click(checkbox("secret:list"));
    await done();
    fireEvent.click(allSwitch("All environments")!);
    // The file capabilities lack their scope: they reach nothing.
    expect(preview().getByText("secret:list")).toBeInTheDocument();
    expect(preview().getByText("secret:read")).toBeInTheDocument();
    expect(preview().getByText("environment:list")).toBeInTheDocument();
    expect(preview().queryByText("file:read")).not.toBeInTheDocument();
    expect(preview().queryByText("filesystem:list")).not.toBeInTheDocument();
    fireEvent.click(allSwitch("All filesystems")!);
    expect(preview().getByText("file:read")).toBeInTheDocument();
    // Deduped, in catalog order.
    expect(
      preview()
        .getAllByText(/^[a-z_]+:[a-z]+$/)
        .map((badge) => badge.textContent),
    ).toEqual([
      "secret:list",
      "secret:read",
      "file:list",
      "file:read",
      "environment:list",
      "mapping:list",
      "filesystem:list",
    ]);
  });
});
