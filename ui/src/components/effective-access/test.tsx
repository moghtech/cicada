import { useMyAccess } from "@/lib/access";
import { CAPABILITIES } from "@/test/catalog";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { EffectiveAccessSection } from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The viewer's admin flag. */
  admin: true,
  /** The viewer's grants (GetMyAccess), for a member. */
  grants: [] as { capability: string; all: boolean; ids: string[] }[],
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
      getUser: async () => ({
        id: "user_viewer",
        username: "viewer",
        enabled: true,
        admin: mocks.admin,
      }),
    }),
  };
});

const { Policy, Role, Implied } = Types.AccessSourceKind;
const { SecretRead } = Types.Capability;

const source = (over: Partial<Types.AccessSource>): Types.AccessSource => ({
  kind: Policy,
  all: false,
  ids: [],
  names: [],
  subtrees: [],
  subtree_names: [],
  paths: [],
  path_names: [],
  all_kinds: [],
  ...over,
});

/** No path entry, the fields of a capability held. */
const NO_PATHS = { paths: [], path_names: [] };

/** Nothing below a subtree and no path entry, the fields of a
 * capability held. */
const NO_SUBTREES = { subtrees: [], subtree_names: [], ...NO_PATHS };

/** The policy granting the writer role over app/prod. */
const DEPLOY = {
  policy: "policy_deploy",
  policy_name: "deploy",
  role: "writer",
  role_name: "writer",
};

/** The secrets of app/prod through deploy's writer role, and of app1
 * by group name. */
const PROD = { ids: ["env_prod"], names: ["app/prod"] };
const APP1 = { ids: ["env_app1"], names: ["app1"] };
const BOTH = { ids: ["env_app1", "env_prod"], names: ["app1", "app/prod"] };

/** alice's access: the secrets of app/prod (writer, through deploy)
 * and of app1 (by group name), the list both give with their read,
 * the users of ops (a capability helpdesk names itself), and search
 * (the base role, global). */
const ALICE: Types.GetEffectiveAccessResponse = {
  id: "user_alice",
  name: "alice",
  enabled: true,
  admin: false,
  groups: ["ops", "app1"],
  implied_access: true,
  capabilities: [
    {
      capability: Types.Capability.SecretList,
      all: false,
      ...BOTH,
      ...NO_SUBTREES,
      all_kinds: [],
      sources: [
        source({ kind: Role, ...DEPLOY, ...PROD }),
        source({ kind: Implied, ...APP1 }),
      ],
    },
    {
      capability: Types.Capability.SecretRead,
      all: false,
      ...BOTH,
      ...NO_SUBTREES,
      all_kinds: [],
      sources: [
        source({ kind: Role, ...DEPLOY, ...PROD }),
        source({ kind: Implied, ...APP1 }),
      ],
    },
    {
      capability: Types.Capability.UserUpdate,
      all: false,
      ids: ["ops"],
      names: ["ops"],
      ...NO_SUBTREES,
      all_kinds: [],
      sources: [
        source({
          policy: "policy_helpdesk",
          policy_name: "helpdesk",
          ids: ["ops"],
          names: ["ops"],
        }),
      ],
    },
    {
      capability: Types.Capability.SearchRead,
      all: true,
      ids: [],
      names: [],
      ...NO_SUBTREES,
      all_kinds: [],
      sources: [
        source({
          kind: Role,
          policy: "policy_base",
          policy_name: "base",
          role: "base",
          role_name: "base",
          all: true,
        }),
      ],
    },
  ],
};

const ENVIRONMENTS = [
  { id: "env_prod", name: "prod", path: "app/prod" },
  { id: "env_app1", name: "app1", path: "app1" },
];
const FILESYSTEMS = [{ id: "fs_configs", name: "configs" }];
/** The nodes of configs: the folder certs and the file app.env at
 * its root, the file ca.pem inside certs. */
const ROOT_NODES = [
  {
    id: "node_certs",
    filesystem: "fs_configs",
    inode: 2,
    parent: 1,
    name: "certs",
    kind: "Folder",
  },
  {
    id: "node_app",
    filesystem: "fs_configs",
    inode: 3,
    parent: 1,
    name: "app.env",
    kind: "File",
  },
];
const CERTS_NODES = [
  {
    id: "node_ca",
    filesystem: "fs_configs",
    inode: 4,
    parent: 2,
    name: "ca.pem",
    kind: "File",
  },
];
const USERS = [
  { id: "user_bob", username: "bob", enabled: true, admin: false },
];
const DEVICES = [{ id: "dev_build", name: "build-runner", enabled: true }];
const POLICIES = [
  {
    id: "policy_payments",
    name: "payments-readers",
    enabled: true,
    groups: ["payments", "ops"],
  },
];

const answer = (
  over: Partial<Types.ExplainAccessResponse>,
): Types.ExplainAccessResponse => ({
  allowed: false,
  admin: false,
  enabled: true,
  matched: [],
  elsewhere: [],
  outside_groups: [],
  ...over,
});

/** Core's reads: `effective` answers GetEffectiveAccess (or the
 * error it throws), `explain` answers ExplainAccess. */
function serve({
  effective = ALICE,
  explain = answer({ allowed: true }),
}: {
  effective?: Types.GetEffectiveAccessResponse | { status: number };
  explain?: Types.ExplainAccessResponse;
} = {}) {
  mocks.read.mockImplementation(async (type, params) => {
    const { id, environment, parent } = params as {
      id?: string;
      environment?: string;
      parent?: number;
    };
    switch (type) {
      case "GetMyAccess":
        return { admin: mocks.admin, grants: mocks.grants };
      case "ListCapabilities":
        return CAPABILITIES;
      case "GetEffectiveAccess":
        if ("status" in effective) {
          throw { ...effective, result: { error: "Permission denied" } };
        }
        return effective;
      case "ExplainAccess":
        return explain;
      case "ListEnvironments":
        return ENVIRONMENTS;
      case "GetEnvironment":
        return ENVIRONMENTS.find((env) => env.id === environment);
      case "ListFilesystems":
        return FILESYSTEMS;
      case "GetFilesystem":
        return FILESYSTEMS.find((fs) => fs.id === id);
      case "ListNodes":
        return parent === 2 ? CERTS_NODES : ROOT_NODES;
      case "ListUsers":
        return USERS;
      case "GetUser":
        return USERS.find((user) => user.id === id);
      case "ListDevices":
        return DEVICES;
      case "GetDevice":
        return DEVICES.find((device) => device.id === id);
      case "ListPolicies":
        return POLICIES;
      case "GetPolicy":
        return POLICIES.find((policy) => policy.id === id);
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** Shows once the viewer's access is known. */
function AccessKnown() {
  return useMyAccess().loaded ? <span>access known</span> : null;
}

function renderSection(
  principal: Types.AccessPrincipal = { type: "User", id: "user_alice" },
) {
  renderApp(
    <>
      <AccessKnown />
      <EffectiveAccessSection principal={principal} />
    </>,
  );
}

/** The table row of `capability`, once shown. */
function row(capability: string) {
  return waitFor(() => {
    const rows = screen
      .queryAllByRole("row")
      .filter(
        (row) =>
          within(row).queryAllByRole("cell")[0]?.textContent === capability,
      );
    expect(rows).toHaveLength(1);
    return rows[0];
  });
}

/** The reads made, by type. */
const reads = () => mocks.read.mock.calls.map(([type]) => type);

/** A member viewer holding `capabilities` everywhere. */
function asMember(...capabilities: string[]) {
  mocks.admin = false;
  mocks.grants = capabilities.map((capability) => ({
    capability,
    all: true,
    ids: [],
  }));
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
  mocks.grants = [];
});

describe("EffectiveAccessSection", () => {
  it("lists each capability with where it is held and the grants it comes from", async () => {
    serve();
    renderSection();

    const list = await row("secret:list");
    // Held on both environments, linked by path.
    const where = within(list).getAllByRole("cell")[1];
    expect(
      within(where)
        .getAllByRole("link")
        .map((link) => [link.textContent, link.getAttribute("href")]),
    ).toEqual([
      ["app1", "/environments/env_app1"],
      ["app/prod", "/environments/env_prod"],
    ]);
    // The policy and its role, the implied access, each with its own
    // part of where, and the capability each gives the list with.
    const from = within(list).getAllByRole("cell")[2];
    expect(within(from).getByRole("link", { name: "deploy" })).toHaveAttribute(
      "href",
      "/policies/policy_deploy",
    );
    expect(within(from).getByRole("link", { name: "writer" })).toHaveAttribute(
      "href",
      "/roles/writer",
    );
    expect(within(from).getByText("Implied")).toBeInTheDocument();
    expect(within(from).getByText("by group name")).toBeInTheDocument();
    expect(
      within(from).getByRole("link", { name: "app/prod" }),
    ).toHaveAttribute("href", "/environments/env_prod");
    expect(
      within(from).getByRole("link", { name: "app1" }),
    ).toBeInTheDocument();

    // The read itself, given directly.
    const read = await row("secret:read");
    expect(
      within(read).getByRole("link", { name: "deploy" }),
    ).toBeInTheDocument();

    // A managed group by name, a grant covering all of it (no where
    // of its own).
    const users = await row("user:update");
    expect(within(users).getByText("ops")).toBeInTheDocument();
    expect(
      within(users).getByRole("link", { name: "helpdesk" }),
    ).toHaveAttribute("href", "/policies/policy_helpdesk");
    expect(within(users).queryByText("on")).not.toBeInTheDocument();

    // A global capability, from a role of the policy for every user:
    // the policy and the role, both named base.
    const search = await row("search:read");
    expect(within(search).getByText("Global")).toBeInTheDocument();
    expect(
      within(search)
        .getAllByRole("link", { name: "base" })
        .map((link) => link.getAttribute("href")),
    ).toEqual(["/policies/policy_base", "/roles/base"]);

    // The areas, by their verbs, and the groups the grants derive
    // from.
    expect(screen.getByRole("button", { name: /^Secrets/ })).toHaveTextContent(
      "Secretslistread",
    );
    const status = screen.getByText("Groups").parentElement!;
    expect(within(status).getByText("ops")).toBeInTheDocument();
    expect(within(status).getByText("app1")).toBeInTheDocument();
    expect(reads()).toContain("ListCapabilities");
  });

  /** Implied access gives no encryption key use: Core grants no key
   * by a group's name, to users or devices. */
  it("explains implied access without a key", async () => {
    serve();
    renderSection();
    const list = await row("secret:list");
    // The badge is the tooltip's target.
    fireEvent.mouseEnter(
      within(list).getByText("Implied").closest(".mantine-Badge-root")!,
    );
    const hint = await screen.findByText(
      "A group reads the environment and filesystem named like it, without a policy.",
    );
    expect(hint).not.toHaveTextContent(/key/i);
  });

  it("asks for the principal it is given", async () => {
    serve();
    renderSection({ type: "Device", id: "dev_1" });
    await row("secret:read");
    expect(mocks.read).toHaveBeenCalledWith("GetEffectiveAccess", {
      principal: { type: "Device", id: "dev_1" },
    });
    expect(
      screen.getByText("Inspect the access held by this device."),
    ).toBeInTheDocument();
  });

  it("shows an admin as such, without a capability list", async () => {
    serve({
      effective: { ...ALICE, admin: true, groups: [], capabilities: [] },
    });
    renderSection();
    expect(await screen.findByText("Admin")).toBeInTheDocument();
    expect(
      screen.getByText(
        "This user is an admin. An admin holds every capability on everything, without a policy.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.queryByText(/holds no capability/)).not.toBeInTheDocument();
  });

  it("lists a disabled user's grants as they apply once it is enabled", async () => {
    serve({ effective: { ...ALICE, enabled: false } });
    renderSection();
    expect(await screen.findByText("Disabled")).toBeInTheDocument();
    expect(
      screen.getByText(
        "This user is disabled. Core refuses it before any capability counts. The capabilities below apply once it is enabled.",
      ),
    ).toBeInTheDocument();
    expect(await row("secret:read")).toBeInTheDocument();
  });

  it("says when nothing is granted", async () => {
    serve({ effective: { ...ALICE, capabilities: [], implied_access: false } });
    renderSection();
    expect(
      await screen.findByText(
        "This user holds no capability. No enabled policy grants it one.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Implied group access is off for users."),
    ).toBeInTheDocument();
  });

  it("is hidden without policy:read", async () => {
    asMember("user:read", "role:read");
    serve();
    renderSection();
    await screen.findByText("access known");
    expect(screen.queryByText("Effective Access")).not.toBeInTheDocument();
    expect(reads()).not.toContain("GetEffectiveAccess");
    expect(reads()).not.toContain("ListCapabilities");
  });

  it("explains Core's refusal of the principal", async () => {
    asMember("policy:read");
    serve({ effective: { status: 403 } });
    renderSection();
    expect(
      await screen.findByText(
        "Viewing this user's access takes policy:read and user:read on its groups. Only admins may view another admin's access.",
      ),
    ).toBeInTheDocument();
  });

  /** The role pages take role:read: without it the roles have no page
   * to link. The catalog takes nothing. */
  it("names the roles without linking them without role:read", async () => {
    asMember("policy:read", "user:read");
    serve();
    renderSection();
    const search = await row("search:read");
    expect(await within(search).findByText("Global")).toBeInTheDocument();
    // The policy links, its role shows by name.
    expect(
      within(search)
        .getAllByRole("link")
        .map((link) => link.getAttribute("href")),
    ).toEqual(["/policies/policy_base"]);
    expect(
      within(search).getByText("base", { selector: "p" }),
    ).toBeInTheDocument();
    const read = await row("secret:read");
    expect(within(read).getByText("writer")).toBeInTheDocument();
    expect(
      within(read).queryByRole("link", { name: "writer" }),
    ).not.toBeInTheDocument();
    expect(reads()).toContain("ListCapabilities");
    // Explaining picks from the catalog.
    await pickCapability("log:read");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_alice" },
        capability: "log:read",
      }),
    );
  });

  /** Until the catalog is in, `all` has no kind to name, the ids tell
   * their kind, and there is no capability to explain. */
  it("lists the access before the catalog is in", async () => {
    serve();
    const served = mocks.read.getMockImplementation()!;
    mocks.read.mockImplementation((type, params) =>
      type === "ListCapabilities"
        ? new Promise(() => {})
        : served(type, params),
    );
    renderSection();
    const search = await row("search:read");
    expect(within(search).getByText("All")).toBeInTheDocument();
    const where = within(await row("secret:list")).getAllByRole("cell")[1];
    expect(
      within(where)
        .getAllByRole("link")
        .map((link) => link.getAttribute("href")),
    ).toEqual(["/environments/env_app1", "/environments/env_prod"]);
    expect(screen.getByRole("combobox", { name: "Capability" })).toBeDisabled();
  });

  it("folds a long list into its areas", async () => {
    const held = (capability: Types.Capability): Types.EffectiveCapability => ({
      capability,
      all: true,
      ids: [],
      names: [],
      ...NO_SUBTREES,
      all_kinds: [],
      sources: [
        source({ policy: "policy_ops", policy_name: "ops", all: true }),
      ],
    });
    serve({
      effective: {
        ...ALICE,
        capabilities: [
          Types.Capability.SecretList,
          Types.Capability.SecretRead,
          Types.Capability.SecretCreate,
          Types.Capability.FileList,
          Types.Capability.FileRead,
          Types.Capability.FileCreate,
          Types.Capability.EnvironmentList,
        ].map(held),
      },
    });
    renderSection();
    const secrets = await screen.findByRole("button", { name: /^Secrets/ });
    expect(screen.getByRole("button", { name: /^Files/ })).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();

    fireEvent.click(secrets);
    const create = await row("secret:create");
    expect(within(create).getByText("All environments")).toBeInTheDocument();
    // The other areas stay folded.
    expect(screen.getAllByRole("table")).toHaveLength(1);
  });

  /** A subtree covers every environment below its anchor: the read
   * lists those too, as they are now, and the subtree stands for
   * them. */
  it("shows a subtree as <path>/*, leaving out the environments below it", async () => {
    /** deploy's writer role over everything below app. */
    const BELOW_APP = {
      ids: ["env_prod", "env_eu"],
      names: ["app/prod", "app/prod/eu"],
      subtrees: ["env_app"],
      subtree_names: ["app"],
      ...NO_PATHS,
    };
    /** app and everything below it. */
    const APP_TREE = {
      ...BELOW_APP,
      ids: ["env_app", ...BELOW_APP.ids],
      names: ["app", ...BELOW_APP.names],
    };
    serve({
      effective: {
        ...ALICE,
        capabilities: [
          {
            capability: Types.Capability.SecretList,
            all: false,
            ...APP_TREE,
            all_kinds: [],
            sources: [source({ kind: Role, ...DEPLOY, ...APP_TREE })],
          },
          {
            capability: SecretRead,
            all: false,
            ...BELOW_APP,
            ids: ["env_app1", ...BELOW_APP.ids],
            names: ["app1", ...BELOW_APP.names],
            all_kinds: [],
            sources: [
              source({ kind: Role, ...DEPLOY, ...BELOW_APP }),
              source({ kind: Implied, ...APP1 }),
            ],
          },
        ],
      },
    });
    renderSection();
    // A subtree shows right after its anchor.
    const list = within(await row("secret:list")).getAllByRole("cell")[1];
    expect(
      within(list)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["app", "app/*"]);
    const read = await row("secret:read");
    // The subtree links its anchor. app1 shares app's name as a
    // prefix, not its tree.
    const where = within(read).getAllByRole("cell")[1];
    expect(
      within(where)
        .getAllByRole("link")
        .map((link) => [link.textContent, link.getAttribute("href")]),
    ).toEqual([
      ["app1", "/environments/env_app1"],
      ["app/*", "/environments/env_app"],
    ]);
    fireEvent.mouseEnter(within(where).getByRole("link", { name: "app/*" }));
    expect(
      await screen.findByText(
        "Every environment below app, current and future, but not app itself.",
      ),
    ).toBeInTheDocument();
    // Each grant on its own part: deploy's through the subtree.
    const from = within(read).getAllByRole("cell")[2];
    expect(
      within(from)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["deploy", "writer", "app/*", "app1"]);
  });

  /** A path entry of a filesystem, named `<filesystem>/<path>`, links
   * the filesystem it is inside. */
  it("shows a path entry as <filesystem>/<path>, linking its filesystem", async () => {
    const CERTS = {
      ids: [],
      names: [],
      ...NO_SUBTREES,
      paths: ["fs_configs/certs/*", "fs_configs/app.env"],
      path_names: ["configs/certs/*", "configs/app.env"],
    };
    serve({
      effective: {
        ...ALICE,
        capabilities: [
          {
            capability: Types.Capability.FileRead,
            all: false,
            ...CERTS,
            all_kinds: [],
            sources: [source({ kind: Role, ...DEPLOY, ...CERTS })],
          },
        ],
      },
    });
    renderSection();
    const read = await row("file:read");
    const where = within(read).getAllByRole("cell")[1];
    expect(
      within(where)
        .getAllByRole("link")
        .map((link) => [link.textContent, link.getAttribute("href")]),
    ).toEqual([
      ["configs/certs/*", "/filesystems/fs_configs"],
      ["configs/app.env", "/filesystems/fs_configs"],
    ]);
    fireEvent.mouseEnter(
      within(where).getByRole("link", { name: "configs/certs/*" }),
    );
    expect(
      await screen.findByText(
        "Everything below the folder certs of configs, current and future, but not the folder itself.",
      ),
    ).toBeInTheDocument();
    // The grant applies where the capability is held: no where of
    // its own.
    const from = within(read).getAllByRole("cell")[2];
    expect(
      within(from).queryByRole("link", { name: "configs/certs/*" }),
    ).not.toBeInTheDocument();
    // Named by the read: nothing fetched.
    expect(reads()).not.toContain("GetFilesystem");
  });

  /** A policy for every environment gives a checkpoint capability
   * there, and on the filesystems it names alone. */
  it("shows a checkpoint capability held on one container kind whole", async () => {
    serve({
      effective: {
        ...ALICE,
        capabilities: [
          {
            capability: Types.Capability.CheckpointDelete,
            all: false,
            ids: ["fs_logs"],
            names: ["logs"],
            ...NO_SUBTREES,
            all_kinds: [Types.ScopeKind.Environment],
            sources: [
              source({
                policy: "policy_ops",
                policy_name: "ops",
                ids: ["fs_logs"],
                names: ["logs"],
                all_kinds: [Types.ScopeKind.Environment],
              }),
            ],
          },
        ],
      },
    });
    renderSection();
    const held = await row("checkpoint:delete");
    expect(within(held).getByText("All environments")).toBeInTheDocument();
    expect(within(held).getByRole("link", { name: "logs" })).toHaveAttribute(
      "href",
      "/filesystems/fs_logs",
    );
    expect(
      within(held).queryByText("All environments and filesystems"),
    ).not.toBeInTheDocument();
  });
});

/** Picks `capability` in the explain form. */
async function pickCapability(capability: string) {
  fireEvent.click(await screen.findByRole("combobox", { name: "Capability" }));
  fireEvent.click(await screen.findByRole("option", { name: capability }));
}

/** Picks the target option named `name`, once the options are in
 * (the picker waits for them). */
async function pickTarget(name: string) {
  const target = await screen.findByRole("button", { name: /^Target/ });
  await waitFor(() => expect(target).toBeEnabled());
  fireEvent.click(target);
  fireEvent.click(await screen.findByRole("option", { name }));
}

/** The answer of the explain form. */
const theAnswer = async () =>
  within(await screen.findByRole("group", { name: "Answer" }));

describe("EffectiveAccessSection explain", () => {
  it("sends the principal and the target, each tagged, and shows an allowed answer", async () => {
    serve({
      explain: answer({
        allowed: true,
        matched: [source({ kind: Role, ...DEPLOY, ...PROD })],
      }),
    });
    renderSection();
    await pickCapability("secret:read");
    expect(
      screen.getByText(
        CAPABILITIES.find((entry) => entry.capability === "secret:read")!
          .description,
      ),
    ).toBeInTheDocument();
    await pickTarget("app/prod");

    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_alice" },
        capability: "secret:read",
        target: { type: "Environment", id: "env_prod" },
      }),
    );
    const result = await theAnswer();
    expect(result.getByText("ALLOWED")).toBeInTheDocument();
    expect(
      result.getByText("A grant gives it on the target."),
    ).toBeInTheDocument();
    expect(result.getByText("Grants on the target")).toBeInTheDocument();
    expect(result.getByRole("link", { name: "deploy" })).toBeInTheDocument();
    expect(result.getByRole("link", { name: "app/prod" })).toBeInTheDocument();
  });

  it("names the subtree a grant on the target comes through", async () => {
    serve({
      explain: answer({
        allowed: true,
        matched: [
          source({
            kind: Role,
            ...DEPLOY,
            ids: ["env_prod"],
            names: ["app/prod"],
            subtrees: ["env_app"],
            subtree_names: ["app"],
          }),
        ],
      }),
    });
    renderSection();
    await pickCapability("secret:read");
    await pickTarget("app/prod");
    const result = await theAnswer();
    expect(result.getByText("Grants on the target")).toBeInTheDocument();
    expect(result.getByRole("link", { name: "app/*" })).toHaveAttribute(
      "href",
      "/environments/env_app",
    );
    // The subtree stands for the target below it.
    expect(
      result.queryByRole("link", { name: "app/prod" }),
    ).not.toBeInTheDocument();
  });

  it("names the path entry a grant on the target comes through", async () => {
    serve({
      explain: answer({
        allowed: true,
        matched: [
          source({
            kind: Role,
            ...DEPLOY,
            paths: ["fs_configs/certs/*"],
            path_names: ["configs/certs/*"],
          }),
        ],
      }),
    });
    renderSection();
    await pickCapability("file:read");
    await pickTarget("configs");
    const result = await theAnswer();
    expect(result.getByText("Grants on the target")).toBeInTheDocument();
    expect(
      result.getByRole("link", { name: "configs/certs/*" }),
    ).toHaveAttribute("href", "/filesystems/fs_configs");
  });

  it("sends no target for a global capability", async () => {
    serve({
      explain: answer({
        allowed: true,
        matched: [
          source({ policy: "policy_audit", policy_name: "audit", all: true }),
        ],
      }),
    });
    renderSection();
    await pickCapability("log:read");
    expect(
      screen.getByText("A global capability takes no target."),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /^Target/ }),
    ).not.toBeInTheDocument();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_alice" },
        capability: "log:read",
      }),
    );
    const result = await theAnswer();
    expect(result.getByText("Granted by")).toBeInTheDocument();
    expect(result.getByRole("link", { name: "audit" })).toBeInTheDocument();
    // A global grant applies everywhere: no where of its own.
    expect(result.queryByText("on")).not.toBeInTheDocument();
  });

  it("shows a denial and the grants elsewhere", async () => {
    serve({
      explain: answer({
        denial: Types.AccessDenial.NotGranted,
        elsewhere: [source({ kind: Role, ...DEPLOY, ...PROD })],
      }),
    });
    renderSection();
    await pickCapability("secret:update");
    await pickTarget("app1");
    const result = await theAnswer();
    expect(result.getByText("DENIED")).toBeInTheDocument();
    expect(
      result.getByText("No grant gives it on the target."),
    ).toBeInTheDocument();
    expect(result.getByText("Grants elsewhere")).toBeInTheDocument();
    expect(result.getByRole("link", { name: "writer" })).toBeInTheDocument();
    expect(result.getByText("on")).toBeInTheDocument();
    expect(result.getByRole("link", { name: "app/prod" })).toHaveAttribute(
      "href",
      "/environments/env_prod",
    );
  });

  it("names the target's groups no grant covers", async () => {
    serve({
      explain: answer({
        denial: Types.AccessDenial.NotGranted,
        matched: [
          source({
            policy: "policy_helpdesk",
            policy_name: "helpdesk",
            ids: ["ops"],
            names: ["ops"],
          }),
        ],
        outside_groups: ["prod"],
      }),
    });
    renderSection();
    // An identity capability takes the principal it acts on.
    await pickCapability("user:update");
    await pickTarget("bob");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_alice" },
        capability: "user:update",
        target: { type: "User", id: "user_bob" },
      }),
    );
    const result = await theAnswer();
    expect(
      result.getByText("No grant covers all of the target's groups."),
    ).toBeInTheDocument();
    expect(
      result.getByText("Grants covering the target's groups"),
    ).toBeInTheDocument();
    expect(result.getByText("Groups no grant covers")).toBeInTheDocument();
    expect(result.getByText("prod")).toBeInTheDocument();
  });

  /** A policy write reaches a policy by its groups, as an identity
   * capability reaches a principal. */
  it("takes the policy a policy write acts on", async () => {
    serve({
      explain: answer({
        denial: Types.AccessDenial.NotGranted,
        matched: [
          source({
            policy: "policy_leads",
            policy_name: "leads",
            ids: ["payments"],
            names: ["payments"],
          }),
        ],
        outside_groups: ["ops"],
      }),
    });
    renderSection();
    await pickCapability("policy:update");
    await pickTarget("payments-readers");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_alice" },
        capability: "policy:update",
        target: { type: "Policy", id: "policy_payments" },
      }),
    );
    const result = await theAnswer();
    expect(
      result.getByText("No grant covers all of the target's groups."),
    ).toBeInTheDocument();
    expect(
      result.getByText("Grants covering the target's groups"),
    ).toBeInTheDocument();
    expect(result.getByText("ops")).toBeInTheDocument();

    // An identity capability keeps its principal.
    await pickCapability("user:delete");
    await pickTarget("bob");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_alice" },
        capability: "user:delete",
        target: { type: "User", id: "user_bob" },
      }),
    );
  });

  /** The path entry's grant on the target. */
  const BELOW_CERTS = source({
    kind: Role,
    ...DEPLOY,
    paths: ["fs_configs/certs/*"],
    path_names: ["configs/certs/*"],
  });

  /** A file capability on one file or folder: by its path, picked
   * from the filesystem's tree, which heads the answer. */
  it("takes a file or folder for a file capability, naming it by its path", async () => {
    serve({ explain: answer({ allowed: true, matched: [BELOW_CERTS] }) });
    renderSection();
    await pickCapability("file:read");
    // The filesystem whole, or one of its nodes: no environment.
    expect(screen.getByRole("radio", { name: "Filesystem" })).toBeChecked();
    expect(
      screen.queryByRole("radio", { name: "Environment" }),
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("radio", { name: "File or folder" }));
    expect(
      screen.getByText("The capability on that file or folder."),
    ).toBeInTheDocument();
    const picker = within(
      screen.getByRole("group", { name: "File or folder" }),
    );
    expect(
      picker.getByText("Pick a filesystem, then a file or folder of it."),
    ).toBeInTheDocument();
    const filesystem = picker.getByRole("button", {
      name: "Filesystem Select filesystem",
    });
    await waitFor(() => expect(filesystem).toBeEnabled());
    fireEvent.click(filesystem);
    fireEvent.click(await screen.findByRole("option", { name: /configs/ }));
    // Nothing is asked before a node is picked.
    expect(
      await picker.findByText("Pick a file or folder above."),
    ).toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ExplainAccess",
      expect.anything(),
    );
    fireEvent.click(await picker.findByRole("button", { name: "Open certs" }));
    fireEvent.click(await picker.findByRole("button", { name: "Pick ca.pem" }));
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_alice" },
        capability: "file:read",
        target: { type: "Node", id: "node_ca" },
      }),
    );
    // The pick, as <filesystem>/<path>, linked to the file's page.
    expect(
      picker.getByRole("link", { name: "configs/certs/ca.pem" }),
    ).toHaveAttribute("href", "/filesystems/fs_configs/4");
    expect(picker.getByRole("button", { name: "Pick ca.pem" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    // The answer, headed by the capability on the path.
    const result = await theAnswer();
    expect(result.getByText("file:read")).toBeInTheDocument();
    expect(
      result.getByRole("link", { name: "configs/certs/ca.pem" }),
    ).toHaveAttribute("href", "/filesystems/fs_configs/4");
    expect(result.getByText("ALLOWED")).toBeInTheDocument();
    expect(result.getByText("Grants on the target")).toBeInTheDocument();
    expect(
      result.getByRole("link", { name: "configs/certs/*" }),
    ).toHaveAttribute("href", "/filesystems/fs_configs");

    // A checkpoint capability takes a file or folder too, and keeps
    // the pick.
    await pickCapability("checkpoint:update");
    expect(
      screen.getByRole("radio", { name: "Environment" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "File or folder" })).toBeChecked();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_alice" },
        capability: "checkpoint:update",
        target: { type: "Node", id: "node_ca" },
      }),
    );
  });

  /** On the filesystem whole, a path entry's holder is denied, the
   * entry among the grants elsewhere. */
  it("shows a path entry's holder denied on the whole filesystem", async () => {
    serve({
      explain: answer({
        denial: Types.AccessDenial.NotGranted,
        elsewhere: [BELOW_CERTS],
      }),
    });
    renderSection();
    await pickCapability("file:read");
    expect(
      screen.getByText("The capability on the whole filesystem."),
    ).toBeInTheDocument();
    await pickTarget("configs");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_alice" },
        capability: "file:read",
        target: { type: "Filesystem", id: "fs_configs" },
      }),
    );
    const result = await theAnswer();
    expect(result.getByText("DENIED")).toBeInTheDocument();
    expect(result.getByText("Grants elsewhere")).toBeInTheDocument();
    expect(
      result.getByRole("link", { name: "configs/certs/*" }),
    ).toBeInTheDocument();
    // The filesystem picker names the target: no path heads the
    // answer.
    expect(result.queryByText("file:read")).not.toBeInTheDocument();
  });

  it("takes an environment or a filesystem for a checkpoint capability", async () => {
    serve();
    renderSection();
    await pickCapability("checkpoint:update");
    fireEvent.click(await screen.findByRole("radio", { name: "Filesystem" }));
    await pickTarget("configs");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_alice" },
        capability: "checkpoint:update",
        target: { type: "Filesystem", id: "fs_configs" },
      }),
    );
    expect((await theAnswer()).getByText("ALLOWED")).toBeInTheDocument();
  });

  it("explains a device's denial in plain words", async () => {
    serve({
      explain: answer({ denial: Types.AccessDenial.DeviceCapability }),
    });
    renderSection({ type: "Device", id: "dev_1" });
    await pickCapability("role:read");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "Device", id: "dev_1" },
        capability: "role:read",
      }),
    );
    const result = await theAnswer();
    expect(result.getByText("DENIED")).toBeInTheDocument();
    expect(
      result.getByText(
        "A device holds the secret and file capabilities alone. No grant gives it another.",
      ),
    ).toBeInTheDocument();
  });

  it("says a disabled principal is refused although granted", async () => {
    serve({
      explain: answer({
        denial: Types.AccessDenial.Disabled,
        enabled: false,
        matched: [
          source({ policy: "policy_audit", policy_name: "audit", all: true }),
        ],
      }),
    });
    renderSection();
    await pickCapability("log:read");
    expect(
      (await theAnswer()).getByText(
        "The grants give it. But this user is disabled, and Core refuses it before any capability counts.",
      ),
    ).toBeInTheDocument();
  });

  it("says a workload user is refused a credential write although granted", async () => {
    serve({
      explain: answer({
        denial: Types.AccessDenial.WorkloadCredential,
        matched: [
          source({ policy: "policy_ci", policy_name: "ci", all: true }),
        ],
      }),
    });
    renderSection({ type: "User", id: "user_ci" });
    await pickCapability("device:create");
    await pickTarget("build-runner");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ExplainAccess", {
        principal: { type: "User", id: "user_ci" },
        capability: "device:create",
        target: { type: "Device", id: "dev_build" },
      }),
    );
    const result = await theAnswer();
    expect(result.getByText("DENIED")).toBeInTheDocument();
    expect(
      result.getByText(
        "The grants give it, but a workload user cannot create credentials.",
      ),
    ).toBeInTheDocument();
  });

  it("shows Core's refusal of a target out of sight", async () => {
    serve();
    mocks.read.mockImplementation(async (type) => {
      if (type === "GetMyAccess") return { admin: true, grants: [] };
      if (type === "ListCapabilities") return CAPABILITIES;
      if (type === "GetEffectiveAccess") return ALICE;
      if (type === "ExplainAccess") {
        throw {
          status: 403,
          result: { error: "Permission denied: outside your managed groups" },
        };
      }
      throw new Error(`unexpected read ${type}`);
    });
    renderSection();
    await pickCapability("log:read");
    expect(
      await screen.findByText("Permission denied: outside your managed groups"),
    ).toBeInTheDocument();
  });

  /** Clear drops the capability and the targets kept per kind, and
   * hands the focus to the capability for the next check. */
  it("clears every pick to check something else", async () => {
    serve();
    renderSection();
    const capability = await screen.findByRole("combobox", {
      name: "Capability",
    });
    // Nothing to clear yet.
    expect(
      screen.queryByRole("button", { name: "Clear" }),
    ).not.toBeInTheDocument();
    await pickCapability("secret:read");
    await pickTarget("app/prod");
    expect((await theAnswer()).getByText("ALLOWED")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    await waitFor(() => expect(capability).toHaveValue(""));
    expect(capability).toHaveFocus();
    expect(
      screen.queryByRole("group", { name: "Answer" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /^Target/ }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Clear" }),
    ).not.toBeInTheDocument();

    // The target went with the capability: the same capability
    // answers nothing before a target is picked again.
    await pickCapability("secret:read");
    const target = await screen.findByRole("button", { name: /^Target/ });
    await waitFor(() => expect(target).toBeEnabled());
    expect(target).not.toHaveTextContent("app/prod");
    expect(
      screen.queryByRole("group", { name: "Answer" }),
    ).not.toBeInTheDocument();
  });

  /** A file or folder target is dropped with its filesystem. */
  it("clears a file or folder pick with its filesystem", async () => {
    serve();
    renderSection();
    await pickCapability("file:read");
    fireEvent.click(screen.getByRole("radio", { name: "File or folder" }));
    const filesystem = within(
      screen.getByRole("group", { name: "File or folder" }),
    ).getByRole("button", { name: "Filesystem Select filesystem" });
    await waitFor(() => expect(filesystem).toBeEnabled());
    fireEvent.click(filesystem);
    fireEvent.click(await screen.findByRole("option", { name: /configs/ }));
    fireEvent.click(
      await screen.findByRole("button", { name: "Pick app.env" }),
    );
    expect((await theAnswer()).getByText("ALLOWED")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    await pickCapability("file:read");
    // The target kind starts over too.
    expect(screen.getByRole("radio", { name: "Filesystem" })).toBeChecked();
    fireEvent.click(screen.getByRole("radio", { name: "File or folder" }));
    expect(
      within(screen.getByRole("group", { name: "File or folder" })).getByText(
        "Pick a filesystem, then a file or folder of it.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("group", { name: "Answer" }),
    ).not.toBeInTheDocument();
  });
});
