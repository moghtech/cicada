import { useRead } from "@/lib/hooks";
import { CAPABILITIES } from "@/test/catalog";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { AccessSection } from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The viewer: an admin, unless a test makes it a member. */
  admin: true,
  /** `GetMyAccess`'s grants for a member. */
  grants: [] as unknown[],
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
      getUser: async () => ({ id: "viewer", admin: mocks.admin }),
    }),
  };
});

const policy = (over: Partial<Types.PolicyRecord>): Types.PolicyRecord => ({
  id: "pol",
  name: "policy",
  enabled: true,
  groups: [],
  roles: [],
  role_names: [],
  capabilities: [],
  effective_capabilities: [],
  environments: [],
  environment_names: [],
  filesystems: [],
  filesystem_names: [],
  encryption_keys: [],
  encryption_key_names: [],
  providers: [],
  provider_names: [],
  managed_groups: [],
  created_at: "2026-10-08T10:00:00Z",
  updated_at: "2026-10-08T10:00:00Z",
  ...over,
});

const group = (
  name: string,
  over: Partial<Types.GroupEntity> = {},
): Types.GroupEntity => ({
  name,
  users: [],
  devices: [],
  policies: [],
  onboarding_keys: [],
  ...over,
});

const POLICIES = [
  policy({
    id: "pol-deploy",
    name: "deploy",
    groups: ["ops"],
    roles: ["writer"],
    role_names: ["writer"],
    capabilities: [Types.Capability.EncryptionKeyWrap],
    effective_capabilities: [
      Types.Capability.SecretRead,
      Types.Capability.SecretCreate,
      Types.Capability.SecretUpdate,
      Types.Capability.EncryptionKeyWrap,
    ],
    environments: ["env-prod"],
    environment_names: ["app1/prod"],
    encryption_keys: ["key-kms"],
    encryption_key_names: ["kms"],
  }),
  policy({
    id: "pol-old",
    name: "old",
    enabled: false,
    groups: ["ops", "elsewhere"],
    roles: ["reader"],
    role_names: ["reader"],
    effective_capabilities: [Types.Capability.FileRead],
    filesystems: ["fs-configs"],
    filesystem_names: ["configs"],
  }),
  policy({ id: "pol-other", name: "unrelated", groups: ["other"] }),
];

/** The groups as Core lists them with implied group access on: the
 * active environment at each group's path and the filesystem of its
 * name. */
const GROUPS = [
  group("app1", { environment: "env-app1", filesystem: "fs-app1" }),
  group("logs", { filesystem: "fs-logs" }),
  group("ops"),
  group("other", { environment: "env-other", filesystem: "fs-other" }),
  group("signer"),
];

/** The encryption keys the links fetch (by id). `plain` lacks the
 * kms flag: the api refuses it until a custodian flags it. */
const KEYS = [
  { id: "key-kms", name: "kms", initialized: true, kms: true },
  { id: "key-plain", name: "plain", initialized: true, kms: false },
];

/** What Core enforces for the principal (GetEffectiveAccess): the
 * secrets of app1, read by group name. */
const EFFECTIVE: Types.GetEffectiveAccessResponse = {
  id: "principal",
  name: "principal",
  enabled: true,
  admin: false,
  groups: ["app1", "ops"],
  implied_access: true,
  capabilities: [
    {
      capability: Types.Capability.SecretRead,
      all: false,
      ids: ["env-app1"],
      names: ["app1"],
      subtrees: [],
      subtree_names: [],
      paths: [],
      path_names: [],
      all_kinds: [],
      sources: [
        {
          kind: Types.AccessSourceKind.Implied,
          all: false,
          ids: ["env-app1"],
          names: ["app1"],
          subtrees: [],
          subtree_names: [],
          paths: [],
          path_names: [],
          all_kinds: [],
        },
      ],
    },
  ],
};

/** Core's reads. With implied group access disabled for users and
 * devices alike, Core leaves the groups' implied targets out; off
 * for one kind alone, it still lists them. */
function serve({
  implied = true,
  users = implied,
  devices = implied,
  policies = POLICIES,
}: {
  implied?: boolean;
  users?: boolean;
  devices?: boolean;
  policies?: Types.PolicyRecord[];
} = {}) {
  mocks.read.mockImplementation(async (type, params) => {
    switch (type) {
      case "GetMyAccess":
        return { admin: mocks.admin, grants: mocks.grants };
      case "GetEncryptionKey": {
        const { id } = params as { id: string };
        const key = KEYS.find((key) => key.id === id);
        if (!key) throw new Error(`unexpected key ${id}`);
        return key;
      }
      case "GetCoreInfo":
        return {
          title: "Cicada",
          implied_group_access: users || devices,
          user_implied_group_access: users,
          device_implied_group_access: devices,
        };
      case "ListPolicies": {
        // Core's group filter: the policies naming one of the groups
        // (`*` names the policies for everyone), every policy
        // without one.
        const { groups = [] } = params as { groups?: string[] };
        return groups.length
          ? policies.filter((policy) =>
              policy.groups.some((group) => groups.includes(group)),
            )
          : policies;
      }
      case "ListGroups": {
        const { names = [] } = params as { names?: string[] };
        const listed = names.length
          ? GROUPS.filter((group) => names.includes(group.name))
          : GROUPS;
        return users || devices
          ? listed
          : listed.map(({ environment, filesystem, ...rest }) => rest);
      }
      // The reads of the views picked through the switch.
      case "GetEffectiveAccess":
        return EFFECTIVE;
      case "ListCapabilities":
        return CAPABILITIES;
      case "ExplainAccess":
        return {
          allowed: true,
          admin: false,
          enabled: true,
          matched: [],
          elsewhere: [],
          outside_groups: [],
        };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** Shows once the section's reads are answered. The same queries
 * (the policies of the groups and everyone's; the groups by name),
 * so the section renders their data in the same
 * pass: without it, the policy wording (implied access unknown, so
 * off) would pass for the disabled case before Core's info arrives.
 * A query the section makes for no group is not awaited. */
function Answered({ groups }: { groups: string[] }) {
  const reads = [
    useRead("GetCoreInfo", {}),
    useRead("ListPolicies", { limit: 0, groups: [...groups, "*"] }),
    useRead(
      "ListGroups",
      { limit: 0, names: groups },
      { enabled: groups.length > 0 },
    ),
  ];
  const awaited = [true, true, groups.length > 0];
  return reads.every((read, i) => !awaited[i] || read.isSuccess) ? (
    <span>reads answered</span>
  ) : null;
}

/** The device / user the section is rendered for. */
const principal = (entity: "device" | "user"): Types.AccessPrincipal =>
  entity === "device"
    ? { type: "Device", id: "dev_1" }
    : { type: "User", id: "user_1" };

async function renderSection(
  groups: string[],
  props: { entity?: "device" | "user"; description?: string } = {},
) {
  renderApp(
    <>
      <Answered groups={groups} />
      <AccessSection
        tableKey="test-access-table"
        groups={groups}
        principal={principal(props.entity ?? "user")}
        description={props.description}
      />
    </>,
  );
  await screen.findByText("reads answered");
}

/** Picks a view through the section's switch. */
function pickView(view: "Policies" | "Capabilities" | "Explain") {
  fireEvent.click(
    within(screen.getByRole("radiogroup", { name: "Access view" })).getByRole(
      "radio",
      { name: view },
    ),
  );
}

/** The reads made, by type. */
const reads = () => mocks.read.mock.calls.map(([type]) => type);

/** The table rows naming `text`. */
function rowsWith(text: string) {
  return screen
    .getAllByRole("row")
    .filter((row) => within(row).queryAllByText(text).length > 0);
}

/** The implied access row of `group`. */
function impliedRow(group: string) {
  const rows = rowsWith("Implied").filter(
    (row) => within(row).queryAllByText(group).length > 0,
  );
  expect(rows).toHaveLength(1);
  return rows[0];
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
  mocks.grants = [];
});

describe("AccessSection implied access", () => {
  it("lists the environment and filesystem a group reaches by its name", async () => {
    serve();
    await renderSection(["app1", "ops", "logs"]);

    const app1 = impliedRow("app1");
    // Both named like the group, which labels the environment and
    // filesystem links.
    await waitFor(() =>
      expect(within(app1).getAllByRole("link", { name: "app1" })).toHaveLength(
        2,
      ),
    );
    expect(
      within(app1)
        .getAllByRole("link", { name: "app1" })
        .map((link) => link.getAttribute("href")),
    ).toEqual(["/filesystems/fs-app1", "/environments/env-app1"]);
    expect(within(app1).getAllByText("Read only")).toHaveLength(2);
    // A group's name grants no key.
    expect(within(app1).queryByText("Wrap / Unwrap")).not.toBeInTheDocument();
    expect(within(app1).getByText("by group name")).toBeInTheDocument();

    // A filesystem alone: no environment at the group's path.
    const logs = impliedRow("logs");
    expect(within(logs).getByRole("link", { name: "logs" })).toHaveAttribute(
      "href",
      "/filesystems/fs-logs",
    );
    expect(within(logs).getAllByText("Read only")).toHaveLength(1);
    expect(within(logs).queryByText("Wrap / Unwrap")).not.toBeInTheDocument();
    expect(within(logs).getAllByText("None")).toHaveLength(2);

    // The environment and filesystem are labelled without reads of
    // their own.
    const reads = mocks.read.mock.calls.map(([type]) => type);
    expect(reads).not.toContain("GetEnvironment");
    expect(reads).not.toContain("GetFilesystem");
  });

  /** The WrapKey / UnwrapKey api refuses devices: a device's access
   * has no encryption key column, and a group without an
   * environment or filesystem of its name makes no row. */
  it("keeps the encryption keys off a device's access", async () => {
    serve();
    await renderSection(["app1", "signer"], { entity: "device" });

    expect(screen.getAllByText("Implied")).toHaveLength(1);
    expect(impliedRow("app1")).toBeInTheDocument();
    expect(screen.queryByText("signer")).not.toBeInTheDocument();
    expect(screen.queryByText("Encryption Keys")).not.toBeInTheDocument();
    expect(screen.queryByText("Wrap / Unwrap")).not.toBeInTheDocument();
    expect(
      screen
        .getAllByRole("link")
        .map((link) => link.getAttribute("href"))
        .filter((href) => href?.startsWith("/encryption-keys/")),
    ).toEqual([]);
    const reads = mocks.read.mock.calls.map(([type]) => type);
    expect(reads).not.toContain("GetEncryptionKey");
  });

  it("leaves out a group implying nothing, and the groups the entity is not in", async () => {
    serve();
    await renderSection(["app1", "ops", "logs"]);

    expect(screen.getAllByText("Implied")).toHaveLength(2);
    // `ops` reaches no environment or filesystem by its name: only
    // its policies list it.
    expect(rowsWith("ops")).toHaveLength(2);
    for (const row of rowsWith("ops")) {
      expect(within(row).queryByText("Implied")).not.toBeInTheDocument();
    }
    // `other` implies access to its own members only.
    expect(screen.queryByText("other")).not.toBeInTheDocument();
    expect(
      screen
        .getAllByRole("link")
        .map((link) => link.getAttribute("href"))
        .filter((href) => href?.endsWith("-other")),
    ).toEqual([]);
  });

  it("lists no implied access while it is disabled", async () => {
    serve({ implied: false });
    await renderSection(["app1", "ops", "logs"]);

    expect(screen.getByRole("link", { name: "deploy" })).toBeInTheDocument();
    expect(screen.queryByText("Implied")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "app1" }),
    ).not.toBeInTheDocument();
  });

  /** Core still lists the groups' implied targets while implied
   * access is off for one kind alone: the entity's kind decides
   * whether they make rows. */
  it("lists no implied access for a device while it is off for devices alone", async () => {
    serve({ devices: false });
    await renderSection(["app1", "ops", "logs"], { entity: "device" });

    expect(screen.getByRole("link", { name: "deploy" })).toBeInTheDocument();
    expect(screen.queryByText("Implied")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "app1" }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByText("The access this device gets through its groups."),
    ).toBeInTheDocument();
  });

  it("lists a user's implied access while it is off for devices alone", async () => {
    serve({ devices: false });
    await renderSection(["app1", "ops", "logs"], { entity: "user" });

    expect(screen.getByRole("link", { name: "deploy" })).toBeInTheDocument();
    const app1 = impliedRow("app1");
    await waitFor(() =>
      expect(within(app1).getAllByRole("link", { name: "app1" })).toHaveLength(
        2,
      ),
    );
    expect(
      within(app1)
        .getAllByRole("link", { name: "app1" })
        .map((link) => link.getAttribute("href")),
    ).toEqual(["/filesystems/fs-app1", "/environments/env-app1"]);
  });
});

describe("AccessSection policies", () => {
  it("lists the policies of the entity's groups, then the implied access", async () => {
    serve();
    await renderSection(["app1", "ops"]);

    expect(screen.getByRole("link", { name: "deploy" })).toHaveAttribute(
      "href",
      "/policies/pol-deploy",
    );
    const [deployRow] = rowsWith("deploy");
    expect(
      within(deployRow).getByRole("link", { name: "app1/prod" }),
    ).toHaveAttribute("href", "/environments/env-prod");
    expect(within(deployRow).getByText("Read / Write")).toBeInTheDocument();
    // The keys it grants the WrapKey / UnwrapKey api of.
    expect(
      await within(deployRow).findByRole("link", { name: "kms" }),
    ).toHaveAttribute("href", "/encryption-keys/key-kms");
    expect(within(deployRow).getByText("Wrap / Unwrap")).toBeInTheDocument();
    expect(
      within(deployRow).queryByText("No KMS flag"),
    ).not.toBeInTheDocument();

    // Disabled, flagged: it grants nothing, but explains itself.
    const [oldRow] = rowsWith("old");
    expect(within(oldRow).getByText("Disabled")).toBeInTheDocument();
    expect(
      within(oldRow).getByRole("link", { name: "configs" }),
    ).toHaveAttribute("href", "/filesystems/fs-configs");
    // The matched groups only, not the policy's other groups.
    expect(within(oldRow).getByText("ops")).toBeInTheDocument();
    expect(within(oldRow).queryByText("elsewhere")).not.toBeInTheDocument();

    expect(
      screen.queryByRole("link", { name: "unrelated" }),
    ).not.toBeInTheDocument();
    // The header, the two policies, then app1's implied access.
    const rows = screen.getAllByRole("row");
    expect(rows).toHaveLength(4);
    expect(within(rows[3]).getByText("Implied")).toBeInTheDocument();
  });

  /** Core grants any active key of the name, and the selector lists
   * every key, so a grant can name a key the api refuses. */
  it("marks a granted key lacking the kms flag", async () => {
    serve({
      policies: [
        policy({
          id: "pol-signing",
          name: "signing",
          groups: ["ops"],
          capabilities: [Types.Capability.EncryptionKeyWrap],
          effective_capabilities: [Types.Capability.EncryptionKeyWrap],
          encryption_keys: ["key-kms", "key-plain"],
          encryption_key_names: ["kms", "plain"],
        }),
      ],
    });
    await renderSection(["ops"]);

    const [row] = rowsWith("signing");
    const plain = await within(row).findByRole("link", { name: "plain" });
    const kms = await within(row).findByRole("link", { name: "kms" });
    expect(plain).toHaveAttribute("href", "/encryption-keys/key-plain");
    // Next to the unflagged key alone; the row's badge stays.
    expect(within(row).getAllByText("No KMS flag")).toHaveLength(1);
    expect(
      within(plain.parentElement!).getByText("No KMS flag"),
    ).toBeInTheDocument();
    expect(
      within(kms.parentElement!).queryByText("No KMS flag"),
    ).not.toBeInTheDocument();
    expect(within(row).getByText("Wrap / Unwrap")).toBeInTheDocument();
  });

  it("shows a policy granting every encryption key", async () => {
    serve({
      policies: [
        policy({
          id: "pol-all-keys",
          name: "all-keys",
          groups: ["ops"],
          capabilities: [Types.Capability.EncryptionKeyWrap],
          effective_capabilities: [Types.Capability.EncryptionKeyWrap],
          encryption_keys: ["*"],
          encryption_key_names: ["*"],
        }),
      ],
    });
    await renderSection(["ops"]);

    const [row] = rowsWith("All encryption keys");
    expect(within(row).getByText("Wrap / Unwrap")).toBeInTheDocument();
    // The list is bypassed, so it is not shown.
    expect(
      within(row).queryByRole("link", { name: "kms" }),
    ).not.toBeInTheDocument();
    const reads = mocks.read.mock.calls.map(([type]) => type);
    expect(reads).not.toContain("GetEncryptionKey");
  });

  /** A subtree entry (`"<id>/*"`, named `<path>/*`) covers every
   * environment below its anchor, not the anchor: the policy lists
   * both to cover both. */
  it("shows a subtree entry by the environment it is anchored at", async () => {
    serve({
      policies: [
        policy({
          id: "pol-app",
          name: "app-team",
          groups: ["ops"],
          roles: ["reader"],
          role_names: ["reader"],
          effective_capabilities: [Types.Capability.SecretRead],
          environments: ["env-app", "env-app/*"],
          environment_names: ["app", "app/*"],
        }),
      ],
    });
    await renderSection(["ops"]);

    const [row] = rowsWith("app-team");
    expect(
      within(row)
        .getAllByRole("link")
        .filter((link) =>
          link.getAttribute("href")?.startsWith("/environments/"),
        )
        .map((link) => [link.textContent, link.getAttribute("href")]),
    ).toEqual([
      ["app", "/environments/env-app"],
      ["app/*", "/environments/env-app"],
    ]);
    fireEvent.mouseEnter(within(row).getByRole("link", { name: "app/*" }));
    expect(
      await screen.findByText(
        "Every environment below app, current and future, but not app itself.",
      ),
    ).toBeInTheDocument();
    expect(within(row).getByText("Read only")).toBeInTheDocument();
    // Named by the record: nothing fetched.
    const reads = mocks.read.mock.calls.map(([type]) => type);
    expect(reads).not.toContain("GetEnvironment");
  });

  it("shows a path entry by its name, linking the filesystem it is inside", async () => {
    serve({
      policies: [
        policy({
          id: "pol-certs",
          name: "cert-readers",
          groups: ["ops"],
          roles: ["reader"],
          role_names: ["reader"],
          effective_capabilities: [Types.Capability.FileRead],
          filesystems: ["fs-configs/certs/*", "fs-configs/app.env"],
          filesystem_names: ["configs/certs/*", "configs/app.env"],
        }),
      ],
    });
    await renderSection(["ops"]);

    const [row] = rowsWith("cert-readers");
    expect(
      within(row)
        .getAllByRole("link")
        .filter((link) =>
          link.getAttribute("href")?.startsWith("/filesystems/"),
        )
        .map((link) => [link.textContent, link.getAttribute("href")]),
    ).toEqual([
      ["configs/certs/*", "/filesystems/fs-configs"],
      ["configs/app.env", "/filesystems/fs-configs"],
    ]);
    fireEvent.mouseEnter(
      within(row).getByRole("link", { name: "configs/app.env" }),
    );
    expect(
      await screen.findByText(
        "The file or folder at app.env of configs alone: a folder's modes and settings, not its contents nor its name.",
      ),
    ).toBeInTheDocument();
    expect(within(row).getByText("Read only")).toBeInTheDocument();
    // Named by the record: nothing fetched.
    const reads = mocks.read.mock.calls.map(([type]) => type);
    expect(reads).not.toContain("GetFilesystem");
  });

  /** Write does not imply read: the badge tells write-only access,
   * and a scope its capabilities give nothing over. */
  it("shows the access the policy's capabilities give over each scope", async () => {
    serve({
      policies: [
        policy({
          id: "pol-drop",
          name: "drop-box",
          groups: ["ops"],
          capabilities: [Types.Capability.SecretCreate],
          effective_capabilities: [Types.Capability.SecretCreate],
          environments: ["*"],
          environment_names: ["*"],
          filesystems: ["fs-configs"],
          filesystem_names: ["configs"],
        }),
      ],
    });
    await renderSection(["ops"]);

    const [row] = rowsWith("drop-box");
    expect(within(row).getByText("All environments")).toBeInTheDocument();
    expect(within(row).getByText("Write only")).toBeInTheDocument();
    // The filesystem is scoped, but no file capability reaches it.
    expect(
      within(row).getByRole("link", { name: "configs" }),
    ).toBeInTheDocument();
    expect(within(row).getByText("No capabilities")).toBeInTheDocument();
  });
});

describe("AccessSection everyone", () => {
  /** `groups = ["*"]` applies a policy to every user and every
   * device, whatever their groups. */
  const EVERYONE = policy({
    id: "pol-everyone",
    name: "everyone",
    groups: ["*"],
    roles: ["base"],
    role_names: ["base"],
  });

  it("lists it for any user", async () => {
    serve({ policies: [EVERYONE] });
    await renderSection(["logs"], { entity: "user" });
    const [row] = rowsWith("everyone");
    expect(within(row).getByText("Everyone")).toBeInTheDocument();
  });

  it("lists it for a device too", async () => {
    serve({ policies: [EVERYONE] });
    await renderSection(["logs"], { entity: "device" });
    const [row] = rowsWith("everyone");
    expect(within(row).getByText("Everyone")).toBeInTheDocument();
  });
});

describe("AccessSection descriptions", () => {
  it("describes the access through the groups", async () => {
    serve();
    await renderSection(["app1", "ops"], { entity: "device" });

    expect(
      screen.getByText("The access this device gets through its groups."),
    ).toBeInTheDocument();
  });

  it("describes a user's access through its groups", async () => {
    serve();
    await renderSection(["app1", "ops"], { entity: "user" });

    expect(
      screen.getByText("The access this user gets through its groups."),
    ).toBeInTheDocument();
  });

  it("says when there is no access through the groups", async () => {
    serve({ policies: [] });
    await renderSection(["ops"]);

    expect(
      screen.getByText("This user gets no access through its groups."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("says when a device has no access through its groups", async () => {
    serve({ policies: [] });
    await renderSection(["ops"], { entity: "device" });

    expect(
      screen.getByText("This device gets no access through its groups."),
    ).toBeInTheDocument();
  });

  it("keeps to the policies while implied group access is disabled", async () => {
    serve({ implied: false });
    await renderSection(["app1", "ops"], { entity: "device" });

    expect(
      screen.getByText("The access this device gets through its groups."),
    ).toBeInTheDocument();
  });

  it("keeps to the policies when none applies and implied group access is disabled", async () => {
    serve({ implied: false, policies: [] });
    await renderSection(["app1"]);

    expect(
      screen.getByText("This user gets no access through its groups."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("shows a given description instead", async () => {
    serve();
    await renderSection(["app1"], {
      description: "Listed for reference only.",
    });

    expect(screen.getAllByText("Implied")).toHaveLength(1);
    expect(screen.getByText("Listed for reference only.")).toBeInTheDocument();
    expect(
      screen.queryByText(/gets through its groups/),
    ).not.toBeInTheDocument();
  });
});

describe("AccessSection granting nothing", () => {
  it("marks a policy whose grants reach no scope", async () => {
    serve({
      policies: [
        // The role's user capabilities have no managed groups.
        policy({
          id: "pol-empty",
          name: "empty",
          groups: ["ops"],
          roles: ["user-manager"],
          role_names: ["user-manager"],
        }),
        POLICIES[0],
      ],
    });
    await renderSection(["ops"]);

    const [empty] = rowsWith("empty");
    expect(within(empty).getByText("No capabilities")).toBeInTheDocument();
    // A policy granting something carries no mark.
    const [deploy] = rowsWith("deploy");
    expect(
      within(deploy).queryByText("No capabilities"),
    ).not.toBeInTheDocument();
  });
});

describe("AccessSection policy:read", () => {
  /** The section renders alone: its policy listing is never made. */
  const renderAlone = (groups: string[], entity: "device" | "user") =>
    renderApp(
      <AccessSection
        tableKey="test-access-table"
        groups={groups}
        principal={principal(entity)}
      />,
    );

  /** A user manager sees the user, not the policies. */
  it("says the policies take policy:read, listing the implied access", async () => {
    mocks.admin = false;
    mocks.grants = [{ capability: "user:read", all: true, ids: [] }];
    serve();
    renderAlone(["app1", "ops"], "user");

    expect(
      await screen.findByText(
        "Listing the policies of this user takes policy:read.",
      ),
    ).toBeInTheDocument();
    await waitFor(() => expect(impliedRow("app1")).toBeInTheDocument());
    expect(
      screen.queryByRole("link", { name: "deploy" }),
    ).not.toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListPolicies",
      expect.anything(),
    );
  });

  it("claims no access it cannot see", async () => {
    mocks.admin = false;
    mocks.grants = [{ capability: "device:read", all: true, ids: [] }];
    serve({ implied: false });
    renderAlone(["ops"], "device");

    expect(
      await screen.findByText(
        "Listing the policies of this device takes policy:read.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/gets no access/)).not.toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  /** The capabilities and the explain form are inspection reads,
   * which take policy:read too. */
  it("offers no other view without policy:read", async () => {
    mocks.admin = false;
    mocks.grants = [{ capability: "user:read", all: true, ids: [] }];
    serve();
    renderAlone(["app1", "ops"], "user");

    await screen.findByText(
      "Listing the policies of this user takes policy:read.",
    );
    await waitFor(() => expect(impliedRow("app1")).toBeInTheDocument());
    expect(screen.queryByRole("radiogroup")).not.toBeInTheDocument();
    expect(reads()).not.toContain("GetEffectiveAccess");
    expect(reads()).not.toContain("ListCapabilities");
  });

  it("lists the policies to a member holding policy:read", async () => {
    mocks.admin = false;
    mocks.grants = [{ capability: "policy:read", all: true, ids: [] }];
    serve();
    await renderSection(["app1", "ops"]);

    expect(
      await screen.findByRole("link", { name: "deploy" }),
    ).toBeInTheDocument();
    expect(screen.queryByText(/takes policy:read/)).not.toBeInTheDocument();
  });
});

describe("AccessSection views", () => {
  /** The policies show first. The other views take reads of their
   * own, made once the view is picked. */
  it("shows one view at a time, reading a view once it is picked", async () => {
    serve();
    await renderSection(["app1", "ops"], { entity: "device" });

    expect(screen.getByRole("radio", { name: "Policies" })).toBeChecked();
    expect(screen.getByRole("link", { name: "deploy" })).toBeVisible();
    expect(reads()).not.toContain("GetEffectiveAccess");
    expect(reads()).not.toContain("ListCapabilities");

    // What Core enforces, read for the device.
    pickView("Capabilities");
    expect(
      screen.getByText("The capabilities this device holds."),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("button", { name: /^Secrets/ }),
    ).toBeVisible();
    expect(mocks.read).toHaveBeenCalledWith("GetEffectiveAccess", {
      principal: { type: "Device", id: "dev_1" },
    });
    // The policies are out of the way.
    expect(screen.getByText("deploy")).not.toBeVisible();
    expect(
      screen.queryByText(/gets through its groups/),
    ).not.toBeInTheDocument();

    pickView("Explain");
    expect(
      screen.getByText("Check one capability on one target."),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("combobox", { name: "Capability" }),
    ).toBeVisible();
    expect(
      screen.getByRole("button", { name: /^Secrets/, hidden: true }),
    ).not.toBeVisible();
    expect(screen.getByText("deploy")).not.toBeVisible();

    pickView("Policies");
    expect(screen.getByRole("link", { name: "deploy" })).toBeVisible();
    expect(
      screen.getByText("The access this device gets through its groups."),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("combobox", { name: "Capability", hidden: true }),
    ).not.toBeVisible();
  });

  it("finds a view as it was left", async () => {
    serve();
    await renderSection(["app1", "ops"]);

    // A global capability takes no target: it is answered once picked.
    pickView("Explain");
    fireEvent.click(
      await screen.findByRole("combobox", { name: "Capability" }),
    );
    fireEvent.click(await screen.findByRole("option", { name: "search:read" }));
    expect(await screen.findByText("ALLOWED")).toBeVisible();

    pickView("Policies");
    expect(screen.getByText("ALLOWED")).not.toBeVisible();
    pickView("Explain");
    expect(screen.getByRole("combobox", { name: "Capability" })).toHaveValue(
      "search:read",
    );
    expect(screen.getByText("ALLOWED")).toBeVisible();
    // Asked once: the form was kept, not made again.
    expect(reads().filter((type) => type === "ExplainAccess")).toHaveLength(1);
  });

  it("keeps a given description to the policies", async () => {
    serve();
    await renderSection(["app1"], {
      description: "Listed for reference only.",
    });

    pickView("Capabilities");
    expect(
      screen.getByText("The capabilities this user holds."),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("Listed for reference only."),
    ).not.toBeInTheDocument();

    pickView("Policies");
    expect(screen.getByText("Listed for reference only.")).toBeInTheDocument();
  });
});
