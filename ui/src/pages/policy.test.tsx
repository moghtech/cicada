import { CAPABILITIES, CUSTOM_ROLE, ROLES } from "@/test/catalog";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import PolicyPage from "./policy";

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

/** A reader over every environment: its file reads lack a scope. */
const POLICY: Types.PolicyRecord = {
  id: "pol-1",
  name: "readers",
  enabled: true,
  groups: ["ops"],
  roles: ["reader"],
  role_names: ["reader"],
  capabilities: [],
  effective_capabilities: [Types.Capability.SecretRead],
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

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  mocks.admin = true;
  mocks.access = { admin: false, grants: [] };
});

async function renderPage() {
  renderApp(<PolicyPage />, {
    path: "/policies/:policy",
    at: "/policies/pol-1",
  });
  await screen.findByRole("checkbox", { name: "reader" });
}

const allSwitch = (label: string) =>
  screen.queryByRole("switch", { name: new RegExp(`^${label}`) });

/** The Effective Capabilities section. */
const effective = () =>
  within(screen.getByRole("group", { name: "Effective capabilities" }));

describe("PolicyPage grants", () => {
  it("shows the saved grants, and the scopes they call for", async () => {
    serve();
    await renderPage();
    expect(screen.getByRole("checkbox", { name: "reader" })).toBeChecked();
    expect(
      screen.getByRole("checkbox", { name: "secret:read" }),
    ).not.toBeChecked();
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
    fireEvent.click(screen.getByRole("checkbox", { name: "kms-user" }));
    // The key picker follows the draft role.
    expect(allSwitch("All encryption keys")).not.toBeChecked();
    expect(await screen.findByText("After saving")).toBeInTheDocument();
    // Without a key scope, the role's capability reaches nothing.
    expect(effective().queryByText("encryption_key:wrap")).toBeNull();
    fireEvent.click(allSwitch("All encryption keys")!);
    expect(effective().getByText("encryption_key:wrap")).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        roles: ["reader", "kms-user"],
        encryption_keys: ["*"],
      }),
    );
  });

  /** Core refuses an explicit capability without its scope: the draft
   * stays for a fix. */
  it("refuses to save a capability without its scope", async () => {
    serve();
    await renderPage();
    fireEvent.click(screen.getByRole("checkbox", { name: "file:create" }));
    expect(
      await screen.findByText("Capabilities without a scope"),
    ).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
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
    const deployers = screen.getByRole("checkbox", { name: "deployers" });
    expect(deployers).not.toBeChecked();
    const row = deployers.closest(".mantine-Stack-root") as HTMLElement;
    expect(within(row).getByText("Custom")).toBeInTheDocument();
    expect(within(row).getByText("secret:create")).toBeInTheDocument();
    fireEvent.click(deployers);
    // Its capabilities count like a built-in role's.
    expect(await screen.findByText("After saving")).toBeInTheDocument();
    expect(effective().getByText("secret:create")).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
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
    renderApp(<PolicyPage />, {
      path: "/policies/:policy",
      at: "/policies/pol-1",
    });
    expect(
      await screen.findByRole("checkbox", { name: "deployers" }),
    ).toBeChecked();
    expect(screen.getByRole("checkbox", { name: "reader" })).not.toBeChecked();
    // Its two capabilities are marked as granted through it.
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
    renderApp(<PolicyPage />, {
      path: "/policies/:policy",
      at: "/policies/pol-1",
    });
    const deployers = await screen.findByRole("checkbox", {
      name: "deployers",
    });
    expect(deployers).toBeChecked();
    expect(screen.getByRole("checkbox", { name: "reader" })).toBeChecked();
    expect(
      screen.getByText("Listing the roles to grant takes role:read."),
    ).toBeInTheDocument();
    // The capabilities, each with its description. The explicit one
    // can go, the others are not held.
    const list = await screen.findByRole("checkbox", { name: "secret:list" });
    expect(list).toBeChecked();
    expect(list).toBeEnabled();
    expect(
      screen.getByRole("checkbox", { name: "secret:read" }),
    ).toBeDisabled();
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
    fireEvent.click(deployers);
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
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
    expect(allSwitch("All users")).toBeChecked();
    expect(allSwitch("All providers")).toBeChecked();
    // The role's user capabilities call for the managed groups.
    expect(allSwitch("All groups")).not.toBeChecked();
    expect(allSwitch("All environments")).toBeNull();

    fireEvent.click(allSwitch("All groups")!);
    expect(await screen.findByText("After saving")).toBeInTheDocument();
    expect(effective().getByText("user:update")).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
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
    await renderPage();
    await waitFor(() =>
      expect(screen.getByRole("checkbox", { name: "reader" })).toBeDisabled(),
    );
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
    await waitFor(() =>
      expect(screen.getByRole("checkbox", { name: "reader" })).toBeEnabled(),
    );
    // The client holds no file:update: it cannot grant it.
    expect(
      screen.getByRole("checkbox", { name: "file:update" }),
    ).toBeDisabled();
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
    await renderPage();
    await accessIn();
    await waitFor(() =>
      expect(screen.getByRole("checkbox", { name: "reader" })).toBeDisabled(),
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
    await renderPage();
    await accessIn();
    await waitFor(() =>
      expect(screen.getByRole("checkbox", { name: "reader" })).toBeDisabled(),
    );
    // Shown, as the policy holds it, but locked.
    expect(allSwitch("All users")).toBeChecked();
    expect(allSwitch("All users")).toBeDisabled();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
  });

  it("edits a policy within the managed groups, among them alone", async () => {
    lead(["payments", "ops"]);
    // A new group gets the whole policy: the lead holds what it
    // grants.
    mocks.access.grants.push({
      capability: "secret:read",
      all: true,
      ids: [],
    });
    serve();
    await renderPage();
    await accessIn();
    await waitFor(() =>
      expect(screen.getByRole("checkbox", { name: "reader" })).toBeEnabled(),
    );
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Delete Policy" }),
    ).toBeInTheDocument();
    // Every user takes policy:update on every group.
    expect(allSwitch("All users")).toBeNull();
    const groups = screen.getByRole("combobox", { name: "Groups" });
    fireEvent.click(groups);
    expect(
      (await screen.findAllByRole("option")).map((o) => o.textContent),
    ).toEqual(["ops", "payments"]);
    fireEvent.click(screen.getByRole("option", { name: "payments" }));

    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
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
    await waitFor(() =>
      expect(screen.getByRole("checkbox", { name: "reader" })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole("combobox", { name: "Groups" }));
    // Picked again, it goes.
    fireEvent.click(await screen.findByRole("option", { name: "ops" }));
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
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
    await waitFor(() => expect(allSwitch("All users")).toBeEnabled());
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
  /** The environments the scope picker lists. */
  const ENVIRONMENTS = [
    { id: "env_prod", name: "prod", path: "app/prod" },
    { id: "env_dev", name: "dev", path: "app/dev" },
  ];

  /** `policy` served, and the environments listed. */
  function serveScoped(policy: Types.PolicyRecord) {
    serve(policy);
    const served = mocks.read.getMockImplementation()!;
    mocks.read.mockImplementation(async (type, params) =>
      type === "ListEnvironments" ? ENVIRONMENTS : served(type, params),
    );
  }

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
    waitFor(() =>
      expect(screen.getByRole("checkbox", { name: "reader" })).toBeEnabled(),
    );

  const option = (name: string) => screen.getByRole("option", { name });

  it("offers the environments the lead may grant the policy's reads on", async () => {
    lead(["ops"], { capability: "secret:read", all: false, ids: ["env_prod"] });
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

    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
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

    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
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
    lead(
      ["ops"],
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
    expect(
      screen.getByRole("checkbox", { name: "secret:update" }),
    ).toBeDisabled();
    expect(
      screen.getByText(
        CAPABILITIES.find((entry) => entry.capability === "secret:update")!
          .description + scoped,
      ),
    ).toBeInTheDocument();
    // The role holding it, likewise. Its secret:read the policy
    // grants there already.
    expect(screen.getByRole("checkbox", { name: "editor" })).toBeDisabled();
    expect(
      screen.getByText("Read and update existing secrets and files." + scoped),
    ).toBeInTheDocument();
    // Not on the filesystems: none is picked.
    expect(screen.getByRole("checkbox", { name: "file:update" })).toBeEnabled();
  });

  /** An update counts what it adds: a saved subtree entry stays, and
   * goes, whatever the lead holds. */
  it("keeps a saved subtree entry the lead lacks, offering no new one", async () => {
    lead(["ops"], {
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
 * below it) and the file app.env. */
const CERT_READERS: Types.PolicyRecord = {
  ...POLICY,
  effective_capabilities: [
    Types.Capability.SecretRead,
    Types.Capability.FileRead,
  ],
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
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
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
        { capability: "secret:read", all: true, ids: [] },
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
    await waitFor(() =>
      expect(screen.getByRole("checkbox", { name: "reader" })).toBeEnabled(),
    );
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
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdatePolicy", {
        id: "pol-1",
        environments: ["env_app"],
      }),
    );
  });
});
