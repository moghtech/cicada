import { CAPABILITIES, CUSTOM_ROLE, ROLES } from "@/test/catalog";
import { draftStorageKey } from "@/lib/drafts";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreatePolicy from "./policy";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store: the
  // form's draft is the signed in user's.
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
    CicadaClient: () => ({ read: mocks.read, write: mocks.write }),
  };
});

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
});

/** The environments the scope picker lists: app's children, app
 * itself out of sight. */
const ENVIRONMENTS = [
  { id: "env-prod", name: "prod", path: "app/prod", parent: "env-app" },
  { id: "env-dev", name: "dev", path: "app/dev", parent: "env-app" },
];

/** The options of everything below app/prod, and app/dev. */
const BELOW_PROD = "app/prod/* everything below";
const BELOW_DEV = "app/dev/* everything below";

/** The providers the scope picker lists. */
const PROVIDERS = [{ id: "prov-vault", name: "vault", kind: "Vault" }];

/** An admin's access: every capability on everything. */
const ADMIN = { admin: true, grants: [] };

/** Opens the form once the catalogs are in, the client holding
 * `access` (an admin by default), `roles` the role catalog (the built-in
 * roles by default). */
async function openForm(access: unknown = ADMIN, roles = ROLES) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return access;
      case "ListProviders":
        return PROVIDERS;
      case "ListRoles":
        return roles;
      case "ListCapabilities":
        return CAPABILITIES;
      case "ListEnvironments":
        return ENVIRONMENTS;
      default:
        return [];
    }
  });
  mocks.write.mockResolvedValue({});
  renderApp(<CreatePolicy />);
  fireEvent.click(screen.getByRole("button", { name: "Create Policy" }));
  const name = await screen.findByLabelText(/^Name/);
  await screen.findByRole("checkbox", { name: "reader" });
  return name;
}

const checkbox = (name: string) => screen.getByRole("checkbox", { name });

/** A scope's "All" switch, by its label (its badge follows in the
 * name). */
const allSwitch = (label: string) =>
  screen.getByRole("switch", { name: new RegExp(`^${label}`) });
const queryAllSwitch = (label: string) =>
  screen.queryByRole("switch", { name: new RegExp(`^${label}`) });

/** The client-side preview of what the policy grants. */
const effective = () =>
  within(screen.getByRole("group", { name: "Effective capabilities" }));

const submit = () =>
  fireEvent.click(
    screen.getAllByRole("button", { name: "Create Policy" }).at(-1)!,
  );

describe("CreatePolicy roles", () => {
  it("offers every role, each with its capabilities", async () => {
    await openForm();
    for (const role of ROLES) {
      expect(checkbox(role.name)).toBeEnabled();
    }
    // The description, then the capabilities it holds.
    expect(
      screen.getByText("Read secret values and file contents."),
    ).toBeInTheDocument();
    const reader = checkbox("reader").closest(
      ".mantine-Stack-root",
    ) as HTMLElement;
    expect(within(reader).getByText("secret:read")).toBeInTheDocument();
    expect(within(reader).getByText("file:read")).toBeInTheDocument();
  });

  /** Core lets a client grant only what it holds. */
  it("disables the roles holding a capability the client does not", async () => {
    await openForm({
      admin: false,
      grants: [
        // The roles' read.
        { capability: "role:read", all: true, ids: [] },
        { capability: "secret:read", all: true, ids: [] },
        { capability: "file:read", all: false, ids: ["fs-1"] },
      ],
    });
    expect(checkbox("reader")).toBeEnabled();
    expect(checkbox("editor")).toBeDisabled();
    expect(checkbox("user-manager")).toBeDisabled();
    expect(
      screen.getByText(
        "Manage the users without admin. You do not hold it, so you cannot grant it.",
      ),
    ).toBeInTheDocument();
  });
});

describe("CreatePolicy custom roles", () => {
  /** Policies grant a custom role by its id, a built-in one by its
   * name. */
  it("offers a custom role, marked, and sends it by its id", async () => {
    fireEvent.change(await openForm(ADMIN, [...ROLES, CUSTOM_ROLE]), {
      target: { value: "deploy" },
    });
    const row = checkbox("deployers").closest(
      ".mantine-Stack-root",
    ) as HTMLElement;
    expect(within(row).getByText("Custom")).toBeInTheDocument();
    expect(
      within(row).getByText("Read and create secrets."),
    ).toBeInTheDocument();
    // The built-in ones carry no mark.
    const reader = checkbox("reader").closest(
      ".mantine-Stack-root",
    ) as HTMLElement;
    expect(within(reader).queryByText("Custom")).not.toBeInTheDocument();

    fireEvent.click(checkbox("deployers"));
    fireEvent.click(checkbox("reader"));
    // Its secret capabilities call for the environments.
    fireEvent.click(allSwitch("All environments"));
    expect(effective().getByText("secret:create")).toBeInTheDocument();
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          roles: ["role_01jdeployers", "reader"],
          environments: ["*"],
        }),
      ),
    );
  });

  it("disables a custom role holding a capability the client does not", async () => {
    await openForm(
      {
        admin: false,
        grants: [
          { capability: "role:read", all: true, ids: [] },
          { capability: "secret:read", all: true, ids: [] },
        ],
      },
      [...ROLES, CUSTOM_ROLE],
    );
    // It holds secret:create too.
    expect(checkbox("deployers")).toBeDisabled();
    expect(
      screen.getByText(
        "Read and create secrets. You do not hold it, so you cannot grant it.",
      ),
    ).toBeInTheDocument();
  });

  /** Without role:read the roles do not read: Core would refuse. The
   * capabilities read for every client. */
  it("says the roles take role:read, still listing the capabilities", async () => {
    mocks.read.mockImplementation(async (type) =>
      type === "GetMyAccess"
        ? { admin: false, grants: [] }
        : type === "ListCapabilities"
          ? CAPABILITIES
          : [],
    );
    renderApp(<CreatePolicy />);
    fireEvent.click(screen.getByRole("button", { name: "Create Policy" }));
    expect(
      await screen.findByText(
        "No roles. Listing the roles to grant takes role:read.",
      ),
    ).toBeInTheDocument();
    // Offered, though not held.
    expect(
      await screen.findByRole("checkbox", { name: "secret:read" }),
    ).toBeDisabled();
    expect(mocks.read).not.toHaveBeenCalledWith("ListRoles", {});
    expect(mocks.read).toHaveBeenCalledWith("ListCapabilities", {});
  });
});

describe("CreatePolicy capabilities", () => {
  it("offers the whole catalog, grouped by area", async () => {
    await openForm();
    const secrets = within(screen.getByRole("group", { name: "Secrets" }));
    for (const verb of [
      "list",
      "read",
      "create",
      "update",
      "delete",
      "restore",
      "purge",
    ]) {
      expect(
        secrets.getByRole("checkbox", { name: `secret:${verb}` }),
      ).toBeEnabled();
    }
    const keys = within(screen.getByRole("group", { name: "Encryption Keys" }));
    expect(
      keys.getByRole("checkbox", { name: "encryption_key:custody" }),
    ).toBeEnabled();
    // The control plane too.
    for (const name of [
      "environment:update",
      "checkpoint:update",
      "provider:connect",
      "user:update",
      "policy:create",
      "log:read",
    ]) {
      expect(checkbox(name)).toBeEnabled();
    }
    // The catalog description is the hint.
    expect(
      screen.getByText(
        "Delete archived secrets for good. The Vault API's destroy.",
      ),
    ).toBeInTheDocument();
  });

  it("disables the capabilities the client does not hold", async () => {
    await openForm({
      admin: false,
      grants: [
        { capability: "role:read", all: true, ids: [] },
        { capability: "secret:read", all: false, ids: ["env-prod"] },
      ],
    });
    expect(checkbox("secret:read")).toBeEnabled();
    expect(checkbox("secret:update")).toBeDisabled();
    expect(checkbox("log:read")).toBeDisabled();
  });

  it("marks the capabilities a selected role holds", async () => {
    await openForm();
    fireEvent.click(checkbox("reader"));
    expect(
      screen.getByText(
        /^Read secret values, env files.*Also granted by the role reader\.$/,
      ),
    ).toBeInTheDocument();
    // Marked, not selected: the explicit list stays empty.
    expect(checkbox("secret:read")).not.toBeChecked();
  });
});

describe("CreatePolicy scopes", () => {
  it("shows the scope pickers the selected capabilities call for", async () => {
    await openForm();
    expect(queryAllSwitch("All environments")).toBeNull();
    expect(queryAllSwitch("All filesystems")).toBeNull();
    expect(queryAllSwitch("All encryption keys")).toBeNull();

    // secret:* applies to environments.
    fireEvent.click(checkbox("secret:create"));
    expect(allSwitch("All environments")).toBeInTheDocument();
    expect(queryAllSwitch("All filesystems")).toBeNull();
    expect(queryAllSwitch("All encryption keys")).toBeNull();

    // kms-user's encryption_key:wrap applies to encryption keys.
    fireEvent.click(checkbox("kms-user"));
    expect(allSwitch("All encryption keys")).toBeInTheDocument();
    expect(queryAllSwitch("All filesystems")).toBeNull();

    // A role's file capabilities call for the filesystems.
    fireEvent.click(checkbox("reader"));
    expect(allSwitch("All filesystems")).toBeInTheDocument();

    fireEvent.click(checkbox("reader"));
    fireEvent.click(checkbox("kms-user"));
    expect(queryAllSwitch("All filesystems")).toBeNull();
    expect(queryAllSwitch("All encryption keys")).toBeNull();
    expect(allSwitch("All environments")).toBeInTheDocument();
  });

  it("keeps a scope that holds something, saying nothing uses it", async () => {
    await openForm();
    fireEvent.click(checkbox("reader"));
    fireEvent.click(allSwitch("All environments"));
    fireEvent.click(checkbox("reader"));
    // Still shown, to be cleared.
    expect(allSwitch("All environments")).toBeChecked();
    expect(
      screen.getByText(/No granted capability applies to environments/),
    ).toBeInTheDocument();
    fireEvent.click(allSwitch("All environments"));
    expect(queryAllSwitch("All environments")).toBeNull();
  });

  it("sends the picked ids", async () => {
    fireEvent.change(await openForm(), { target: { value: "ops" } });
    fireEvent.click(checkbox("reader"));
    fireEvent.click(screen.getByRole("combobox", { name: "Environments" }));
    fireEvent.click(await screen.findByRole("option", { name: "app/prod" }));
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          name: "ops",
          roles: ["reader"],
          environments: ["env-prod"],
          filesystems: [],
        }),
      ),
    );
  });
});

describe("CreatePolicy identity and provider scopes", () => {
  it("shows the providers picker for the provider capabilities", async () => {
    fireEvent.change(await openForm(), { target: { value: "vault-ops" } });
    expect(queryAllSwitch("All providers")).toBeNull();
    fireEvent.click(checkbox("provider:update"));
    expect(queryAllSwitch("All environments")).toBeNull();
    fireEvent.click(screen.getByRole("combobox", { name: "Providers" }));
    fireEvent.click(await screen.findByRole("option", { name: "vault" }));
    expect(effective().getByText("provider:update")).toBeInTheDocument();
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          capabilities: ["provider:update"],
          providers: ["prov-vault"],
        }),
      ),
    );
  });

  /** The user, device and onboarding key capabilities reach the
   * principals within the managed groups: free-form group names, or
   * every group. */
  it("shows the managed groups picker for the identity capabilities", async () => {
    fireEvent.change(await openForm(), { target: { value: "helpdesk" } });
    expect(queryAllSwitch("All groups")).toBeNull();
    fireEvent.click(checkbox("user-manager"));
    expect(allSwitch("All groups")).toBeInTheDocument();
    // Nothing reached yet: the role's capabilities are inert.
    expect(effective().queryByText("user:update")).toBeNull();
    const groups = screen.getByRole("combobox", { name: "Managed Groups" });
    // It takes input only while focused.
    groups.focus();
    fireEvent.change(groups, { target: { value: "ops" } });
    fireEvent.keyDown(groups, { key: "Enter" });
    expect(effective().getByText("user:update")).toBeInTheDocument();
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          roles: ["user-manager"],
          managed_groups: ["ops"],
        }),
      ),
    );
  });

  it('sends "*" alone for every group', async () => {
    fireEvent.change(await openForm(), { target: { value: "helpdesk" } });
    fireEvent.click(checkbox("device:command"));
    fireEvent.click(allSwitch("All groups"));
    expect(screen.getByPlaceholderText("All groups")).toBeDisabled();
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          capabilities: ["device:command"],
          managed_groups: ["*"],
        }),
      ),
    );
  });

  /** The global capabilities need no scope. */
  it("asks no scope for a global capability", async () => {
    fireEvent.change(await openForm(), { target: { value: "creators" } });
    fireEvent.click(checkbox("environment:create"));
    expect(queryAllSwitch("All environments")).toBeNull();
    expect(
      screen.queryByText("Capabilities without a scope"),
    ).not.toBeInTheDocument();
    expect(effective().getByText("environment:create")).toBeInTheDocument();
  });
});

describe("CreatePolicy groups", () => {
  it('sends "*" alone for every user', async () => {
    fireEvent.change(await openForm(), { target: { value: "everyone" } });
    fireEvent.click(checkbox("base"));
    fireEvent.keyDown(allSwitch("All users"), { key: "Enter" });
    expect(screen.getByPlaceholderText("All users")).toBeDisabled();
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({ groups: ["*"], roles: ["base"] }),
      ),
    );
  });

  it("brings back the picked groups when All users goes off", async () => {
    await openForm();
    const groups = screen.getByRole("combobox", { name: "Groups" });
    groups.focus();
    fireEvent.change(groups, { target: { value: "ops" } });
    fireEvent.keyDown(groups, { key: "Enter" });
    fireEvent.click(allSwitch("All users"));
    fireEvent.click(allSwitch("All users"));
    expect(screen.getByRole("combobox", { name: "Groups" })).toBeEnabled();
    expect(screen.getByText("ops")).toBeInTheDocument();
  });
});

describe("CreatePolicy managed groups", () => {
  /** A team lead: policies of its managed groups alone, granting what
   * it holds (the roles' read, to list them). */
  const lead = (managed: string[] | "all") => ({
    admin: false,
    grants: [
      { capability: "role:read", all: true, ids: [] },
      {
        capability: "policy:create",
        all: managed === "all",
        ids: managed === "all" ? [] : managed,
      },
    ],
  });

  it("offers a member its managed groups alone, without all users", async () => {
    fireEvent.change(await openForm(lead(["payments", "billing"])), {
      target: { value: "payments-readers" },
    });
    expect(queryAllSwitch("All users")).toBeNull();
    expect(
      screen.getByText(
        /^Select groups which gain access by this policy, among the groups you manage\./,
      ),
    ).toBeInTheDocument();
    const groups = screen.getByRole("combobox", { name: "Groups" });
    fireEvent.click(groups);
    expect(
      (await screen.findAllByRole("option")).map((o) => o.textContent),
    ).toEqual(["billing", "payments"]);
    // A policy of no group takes policy:create on every group.
    const button = screen
      .getAllByRole("button", { name: "Create Policy" })
      .at(-1)!;
    expect(button).toBeDisabled();
    fireEvent.click(screen.getByRole("option", { name: "payments" }));
    await waitFor(() => expect(button).toBeEnabled());
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          name: "payments-readers",
          groups: ["payments"],
        }),
      ),
    );
  });

  it("offers all users with policy:create on every group", async () => {
    fireEvent.change(await openForm(lead("all")), {
      target: { value: "everyone" },
    });
    fireEvent.keyDown(allSwitch("All users"), { key: "Enter" });
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({ groups: ["*"] }),
      ),
    );
  });

  /** A draft kept from a session with more access (or another tab)
   * may hold every user: the switch shows to turn it off. */
  it("lets a draft's all users go, holding the submit until a group is picked", async () => {
    localStorage.setItem(
      draftStorageKey("test-user", "create-policy-draft-v3"),
      JSON.stringify({ name: "everyone", groups: ["*"] }),
    );
    await openForm(lead(["payments"]));
    const button = screen
      .getAllByRole("button", { name: "Create Policy" })
      .at(-1)!;
    expect(allSwitch("All users")).toBeChecked();
    expect(button).toBeDisabled();
    fireEvent.click(allSwitch("All users"));
    // Off, it is not offered again.
    expect(queryAllSwitch("All users")).toBeNull();
    expect(button).toBeDisabled();
    fireEvent.click(screen.getByRole("combobox", { name: "Groups" }));
    fireEvent.click(await screen.findByRole("option", { name: "payments" }));
    await waitFor(() => expect(button).toBeEnabled());
  });
});

describe("CreatePolicy all switches", () => {
  it("All environments: Enter flips it, keeping the focus, not submitting", async () => {
    await openForm();
    fireEvent.click(checkbox("reader"));
    allSwitch("All environments").focus();
    // Handled: no implicit submit of the form.
    expect(
      fireEvent.keyDown(allSwitch("All environments"), { key: "Enter" }),
    ).toBe(false);
    expect(allSwitch("All environments")).toBeChecked();
    // The selector gives way to "All environments".
    expect(screen.getByPlaceholderText("All environments")).toBeDisabled();
    // Still the focused element: a second Enter reaches it.
    expect(allSwitch("All environments")).toHaveFocus();
    fireEvent.keyDown(document.activeElement!, { key: "Enter" });
    expect(allSwitch("All environments")).not.toBeChecked();
    expect(screen.getByPlaceholderText("Select environments")).toBeEnabled();
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it('sends "*" alone for every one of a kind', async () => {
    fireEvent.change(await openForm(), { target: { value: "ops" } });
    fireEvent.click(checkbox("writer"));
    fireEvent.click(checkbox("kms-user"));
    fireEvent.keyDown(allSwitch("All environments"), { key: "Enter" });
    fireEvent.keyDown(allSwitch("All encryption keys"), { key: "Enter" });
    expect(screen.getByPlaceholderText("Select filesystems")).toBeEnabled();
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreatePolicy", {
        name: "ops",
        enabled: true,
        groups: [],
        roles: ["writer", "kms-user"],
        capabilities: [],
        environments: ["*"],
        filesystems: [],
        encryption_keys: ["*"],
        providers: [],
        managed_groups: [],
      }),
    );
  });

  it("lets Escape on a switch close the form", async () => {
    await openForm();
    fireEvent.click(checkbox("reader"));
    allSwitch("All environments").focus();
    fireEvent.keyDown(allSwitch("All environments"), { key: "Escape" });
    await waitFor(() =>
      expect(screen.queryByLabelText(/^Name/)).not.toBeInTheDocument(),
    );
  });
});

describe("CreatePolicy effective capabilities", () => {
  it("previews the roles' and the picked capabilities that have a scope", async () => {
    await openForm();
    expect(effective().getByText(/^Nothing/)).toBeInTheDocument();

    fireEvent.click(checkbox("reader"));
    fireEvent.click(checkbox("secret:list"));
    fireEvent.click(allSwitch("All environments"));
    // The file capability lacks its scope: it reaches nothing.
    expect(effective().getByText("secret:list")).toBeInTheDocument();
    expect(effective().getByText("secret:read")).toBeInTheDocument();
    expect(effective().queryByText("file:read")).not.toBeInTheDocument();

    fireEvent.click(allSwitch("All filesystems"));
    expect(effective().getByText("file:read")).toBeInTheDocument();
    // Deduped, in catalog order.
    expect(
      effective()
        .getAllByText(/^[a-z_]+:[a-z]+$/)
        .map((badge) => badge.textContent),
    ).toEqual(["secret:list", "secret:read", "file:read"]);
  });

  /** Write does not imply read: a write-only grant previews as is. */
  it("previews a write-only grant", async () => {
    await openForm();
    fireEvent.click(checkbox("secret:create"));
    fireEvent.click(allSwitch("All environments"));
    expect(
      effective()
        .getAllByText(/^[a-z_]+:[a-z]+$/)
        .map((badge) => badge.textContent),
    ).toEqual(["secret:create"]);
  });
});

describe("CreatePolicy unscoped capabilities", () => {
  /** Core refuses an explicit capability without a scope of its kind
   * (a role's is inert instead). */
  it("holds the submit until the capability has its scope", async () => {
    fireEvent.change(await openForm(), { target: { value: "drop-box" } });
    fireEvent.click(checkbox("secret:create"));
    expect(
      screen.getByText("Capabilities without a scope"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /secret:create applies to nothing\. Pick the environments/,
      ),
    ).toBeInTheDocument();
    const button = screen
      .getAllByRole("button", { name: "Create Policy" })
      .at(-1)!;
    expect(button).toBeDisabled();

    fireEvent.click(allSwitch("All environments"));
    expect(
      screen.queryByText("Capabilities without a scope"),
    ).not.toBeInTheDocument();
    expect(button).toBeEnabled();
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          name: "drop-box",
          roles: [],
          capabilities: ["secret:create"],
          environments: ["*"],
        }),
      ),
    );
  });

  it("lets a role's capability go without its scope", async () => {
    fireEvent.change(await openForm(), { target: { value: "readers" } });
    fireEvent.click(checkbox("reader"));
    fireEvent.click(allSwitch("All environments"));
    // file:read has no filesystems: inert, not refused.
    expect(
      screen.queryByText("Capabilities without a scope"),
    ).not.toBeInTheDocument();
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({ roles: ["reader"], filesystems: [] }),
      ),
    );
  });
});

describe("CreatePolicy subset rule", () => {
  /** A member creating policies for every group, holding `grants`
   * besides (and the roles' read, to list them). */
  const member = (...grants: unknown[]) => ({
    admin: false,
    grants: [
      { capability: "role:read", all: true, ids: [] },
      { capability: "policy:create", all: true, ids: [] },
      ...grants,
    ],
  });

  const option = (name: string) => screen.getByRole("option", { name });

  it("offers the environments the client holds a capability on alone", async () => {
    fireEvent.change(
      await openForm(
        member({ capability: "secret:read", all: false, ids: ["env-prod"] }),
      ),
      { target: { value: "prod-readers" } },
    );
    fireEvent.click(checkbox("secret:read"));
    // Not on every environment: no switch, and a note says why.
    expect(queryAllSwitch("All environments")).toBeNull();
    expect(
      screen.getByText(
        "You can grant only what you hold. The environments you lack secret:read on cannot be added. Everything below an environment takes secret:read on everything below it, or below an environment above it.",
      ),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("combobox", { name: "Environments" }));
    await screen.findByRole("option", { name: "app/dev" });
    expect(option("app/dev")).toHaveAttribute("aria-disabled", "true");
    // Holding it on app/prod alone, not on everything below it.
    expect(option(BELOW_PROD)).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(option("app/prod"));
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          capabilities: ["secret:read"],
          environments: ["env-prod"],
        }),
      ),
    );
    // Holding no subtree, it needs no environment tree.
    expect(mocks.read).not.toHaveBeenCalledWith("ListEnvironments", {
      limit: 0,
    });
  });

  /** Adding a capability grants it on every scope picked of its
   * kind. */
  it("refuses a capability the client lacks on a picked scope", async () => {
    await openForm(
      member(
        { capability: "secret:read", all: true, ids: [] },
        { capability: "secret:update", all: false, ids: ["env-prod"] },
      ),
    );
    fireEvent.click(checkbox("secret:read"));
    fireEvent.click(allSwitch("All environments"));
    expect(checkbox("secret:update")).toBeDisabled();
    expect(
      screen.getByText(
        CAPABILITIES.find((entry) => entry.capability === "secret:update")!
          .description +
          " You do not hold it on all the environments picked below, so you cannot grant it there.",
      ),
    ).toBeInTheDocument();
    // Picked on the environment it holds it on alone, it fits.
    fireEvent.click(allSwitch("All environments"));
    fireEvent.click(screen.getByRole("combobox", { name: "Environments" }));
    fireEvent.click(await screen.findByRole("option", { name: "app/prod" }));
    expect(checkbox("secret:update")).toBeEnabled();
  });

  /** A draft kept from a session with more access holds what the
   * client cannot grant: Core would refuse it. */
  it("names what a kept draft grants beyond the client's, holding the submit", async () => {
    localStorage.setItem(
      draftStorageKey("test-user", "create-policy-draft-v3"),
      JSON.stringify({
        name: "leak",
        capabilities: ["secret:read"],
        environments: ["env-dev"],
      }),
    );
    await openForm(
      member({ capability: "secret:read", all: false, ids: ["env-prod"] }),
    );
    expect(screen.getByText("Grants you do not hold")).toBeInTheDocument();
    expect(screen.getByText("secret:read on env-dev")).toBeInTheDocument();
    const button = screen
      .getAllByRole("button", { name: "Create Policy" })
      .at(-1)!;
    expect(button).toBeDisabled();
  });

  it("offers the managed groups the client holds an identity capability on", async () => {
    fireEvent.change(
      await openForm(
        member({ capability: "user:update", all: false, ids: ["ops", "dev"] }),
      ),
      { target: { value: "ops-helpdesk" } },
    );
    fireEvent.click(checkbox("user:update"));
    expect(queryAllSwitch("All groups")).toBeNull();
    fireEvent.click(screen.getByRole("combobox", { name: "Managed Groups" }));
    expect(
      (await screen.findAllByRole("option")).map((o) => o.textContent),
    ).toEqual(["dev", "ops"]);
    fireEvent.click(option("ops"));
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          capabilities: ["user:update"],
          managed_groups: ["ops"],
        }),
      ),
    );
  });

  it("lets an admin grant anything anywhere", async () => {
    await openForm();
    fireEvent.click(checkbox("secret:update"));
    expect(allSwitch("All environments")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("combobox", { name: "Environments" }));
    await screen.findByRole("option", { name: "app/dev" });
    expect(option("app/dev")).not.toHaveAttribute("aria-disabled");
    expect(option(BELOW_PROD)).not.toHaveAttribute("aria-disabled");
  });

  /** Holding everything below app/prod, and app/dev by itself: the
   * client grants app/prod's subtree, not app/dev's. The tree of the
   * environments it sees tells which subtree is below which. */
  it("offers the subtrees at or below one the client holds", async () => {
    fireEvent.change(
      await openForm(
        member({
          capability: "secret:read",
          all: false,
          ids: ["env-dev"],
          subtrees: ["env-prod"],
        }),
      ),
      { target: { value: "prod-tree" } },
    );
    fireEvent.click(checkbox("secret:read"));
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
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          capabilities: ["secret:read"],
          environments: ["env-prod/*", "env-dev"],
        }),
      ),
    );
  });

  /** A kept draft's subtree the client holds no subtree for. */
  it("names a subtree entry the client lacks", async () => {
    localStorage.setItem(
      draftStorageKey("test-user", "create-policy-draft-v3"),
      JSON.stringify({
        name: "leak",
        capabilities: ["secret:read"],
        environments: ["env-prod/*"],
      }),
    );
    await openForm(
      member({ capability: "secret:read", all: false, ids: ["env-prod"] }),
    );
    expect(screen.getByText("Grants you do not hold")).toBeInTheDocument();
    expect(screen.getByText("secret:read on env-prod/*")).toBeInTheDocument();
  });
});

/**
 * The path entries of the filesystems: a folder or file inside a
 * filesystem, picked from its tree or typed, as `"<id>/<path>/*"`
 * (everything below the folder) or `"<id>/<path>"` (the node).
 */
describe("CreatePolicy path entries", () => {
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

  /** Opens the form granting the reader role, and the add form of a
   * folder or file with the filesystem picked, the client holding
   * `access` (an admin by default). */
  async function openAddForm(access: unknown = ADMIN) {
    mocks.read.mockImplementation(async (type, params) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetMyAccess":
          return access;
        case "ListRoles":
          return ROLES;
        case "ListCapabilities":
          return CAPABILITIES;
        case "ListEnvironments":
          return ENVIRONMENTS;
        case "ListFilesystems":
          return FILESYSTEMS;
        case "GetFilesystem":
          return FILESYSTEMS.find(
            (filesystem) => filesystem.id === (params as { id: string }).id,
          );
        case "ListNodes":
          return (params as { parent: number }).parent === 2
            ? CERTS_NODES
            : ROOT_NODES;
        default:
          return [];
      }
    });
    mocks.write.mockResolvedValue({});
    renderApp(<CreatePolicy />);
    fireEvent.click(screen.getByRole("button", { name: "Create Policy" }));
    fireEvent.change(await screen.findByLabelText(/^Name/), {
      target: { value: "cert-readers" },
    });
    await screen.findByRole("checkbox", { name: "reader" });
    fireEvent.click(checkbox("reader"));
    fireEvent.click(
      await screen.findByRole("button", { name: "Add a folder or file" }),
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
   * hovered entry's hint renders beside them). A draft's entry names
   * its filesystem through a read: the list is awaited. */
  const listed = () =>
    within(screen.getByRole("list", { name: "Folders and files" }))
      .getAllByRole("listitem")
      .map((item) =>
        [...item.querySelectorAll("p")]
          .map((text) => text.textContent)
          .join(""),
      );
  const listedSoon = (entries: string[]) =>
    waitFor(() => expect(listed()).toEqual(entries));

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
    await listedSoon(["configs/certs/*everything below"]);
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
    await listedSoon([
      "configs/certs/*everything below",
      "configs/certs/ca.pemthis node",
    ]);
    expect(
      screen.getByText(
        /everything below a folder \(configs\/certs\/\*\) covers its contents, current and future, but not the folder itself/,
      ),
    ).toBeInTheDocument();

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
    await listedSoon(["configs/certs/*everything below"]);

    // Typed: the node itself.
    fireEvent.change(path, { target: { value: "app.env" } });
    fireEvent.click(
      form.getByRole("radio", { name: "The file or folder itself" }),
    );
    fireEvent.keyDown(path, { key: "Enter" });
    await listedSoon([
      "configs/certs/*everything below",
      "configs/app.envthis node",
    ]);
    // Enter added the entry, not the policy.
    expect(mocks.write).not.toHaveBeenCalled();

    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          roles: ["reader"],
          filesystems: ["fs-configs/certs/*", "fs-configs/app.env"],
        }),
      ),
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
    await listedSoon(["configs/certs/ca.pem/*everything below"]);
    // Listed already.
    fireEvent.change(path, { target: { value: "certs/ca.pem" } });
    expect(form.getByText("Already listed.")).toBeInTheDocument();
    expect(add).toBeDisabled();
  });

  /** The subset rule: a path entry takes the granted capabilities on
   * the filesystem whole, on the same entry, or on a folder entry
   * above it. */
  it("refuses an entry the client may not grant on", async () => {
    const form = await openAddForm({
      admin: false,
      grants: [
        { capability: "role:read", all: true, ids: [] },
        { capability: "policy:create", all: true, ids: [] },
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
    });
    expect(
      screen.getByText(
        "You can grant only what you hold. The filesystems you lack file:read on cannot be added. A folder or file inside a filesystem takes file:read on the filesystem, on the same path, or on a folder above it.",
      ),
    ).toBeInTheDocument();
    const path = form.getByRole("textbox", { name: "Path" });
    const add = form.getByRole("button", { name: "Add" });
    const refusal = /^You can grant only what you hold: you lack/;
    // Below the held folder: taken, the folder itself not.
    fireEvent.change(path, { target: { value: "certs/ca.pem" } });
    expect(add).toBeEnabled();
    expect(form.queryByText(refusal)).toBeNull();
    fireEvent.change(path, { target: { value: "certs" } });
    expect(add).toBeEnabled();
    fireEvent.click(
      form.getByRole("radio", { name: "The file or folder itself" }),
    );
    expect(add).toBeDisabled();
    expect(form.getByText(refusal)).toBeInTheDocument();
    fireEvent.change(path, { target: { value: "app.env" } });
    expect(add).toBeDisabled();
    // The whole filesystem is not held either.
    fireEvent.click(screen.getByRole("combobox", { name: "Filesystems" }));
    expect(
      await screen.findByRole("option", { name: "configs" }),
    ).toHaveAttribute("aria-disabled", "true");
  });
});

describe("CreatePolicy subtrees", () => {
  it("offers everything below each environment, sent as its subtree entry", async () => {
    fireEvent.change(await openForm(), { target: { value: "prod-tree" } });
    fireEvent.click(checkbox("reader"));
    expect(
      screen.getByText(
        /Everything below an environment \(app\/\*\) covers every environment under it, current and future, but not the environment itself: pick both to cover both\.$/,
      ),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("combobox", { name: "Environments" }));
    await screen.findByRole("option", { name: "app/dev" });
    // Each environment, then everything below it.
    expect(
      screen.getAllByRole("option").map((option) => option.textContent),
    ).toEqual([
      "app/prod",
      "app/prod/* everything below",
      "app/dev",
      "app/dev/* everything below",
    ]);
    fireEvent.click(screen.getByRole("option", { name: BELOW_PROD }));
    // The pill names it by its path.
    expect(
      [...document.querySelectorAll(".mantine-MultiSelect-pill")].map(
        (pill) => pill.textContent,
      ),
    ).toEqual(["app/prod/*"]);
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          roles: ["reader"],
          environments: ["env-prod/*"],
        }),
      ),
    );
  });
});
