import { useRead } from "@/lib/hooks";
import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { GroupPoliciesSection } from "./group-policies";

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
  return { ...actual, CicadaClient: () => ({ read: mocks.read }) };
});

const policy = (over: Partial<Types.PolicyRecord>): Types.PolicyRecord => ({
  id: "pol",
  name: "policy",
  enabled: true,
  groups: [],
  environments: [],
  environment_names: [],
  all_environments: false,
  secret_write: false,
  filesystems: [],
  filesystem_names: [],
  all_filesystems: false,
  filesystem_write: false,
  encryption_keys: [],
  encryption_key_names: [],
  all_encryption_keys: false,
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
    environments: ["env-prod"],
    environment_names: ["app1/prod"],
    secret_write: true,
    encryption_keys: ["key-kms"],
    encryption_key_names: ["kms"],
  }),
  policy({
    id: "pol-old",
    name: "old",
    enabled: false,
    groups: ["ops", "elsewhere"],
    filesystems: ["fs-configs"],
    filesystem_names: ["configs"],
  }),
  policy({ id: "pol-other", name: "unrelated", groups: ["other"] }),
];

/** The groups as Core lists them with implied group access on: the
 * active environment at each group's path, the filesystem and the
 * encryption key of its name. */
const GROUPS = [
  group("app1", {
    environment: "env-app1",
    filesystem: "fs-app1",
    encryption_key: "key-app1",
  }),
  group("logs", { filesystem: "fs-logs" }),
  group("ops"),
  group("other", { environment: "env-other", filesystem: "fs-other" }),
  group("signer", { encryption_key: "key-signer" }),
  group("plain", { encryption_key: "key-plain" }),
];

/** The encryption keys the links fetch (by id). `plain` lacks the
 * kms flag: the api refuses it until a super admin flags it. */
const KEYS = [
  { id: "key-app1", name: "app1", initialized: true, kms: true },
  { id: "key-signer", name: "signer", initialized: true, kms: true },
  { id: "key-kms", name: "kms", initialized: true, kms: true },
  { id: "key-plain", name: "plain", initialized: true, kms: false },
];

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
      case "ListPolicies":
        return policies;
      case "ListGroups":
        return users || devices
          ? GROUPS
          : GROUPS.map(
              ({ environment, filesystem, encryption_key, ...rest }) => rest,
            );
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** Shows once the section's reads are answered. The same queries,
 * so the section renders their data in the same pass: without it,
 * the policy wording (implied access unknown, so off) would pass
 * for the disabled case before Core's info arrives. */
function Answered() {
  const reads = [
    useRead("GetCoreInfo", {}),
    useRead("ListPolicies", { limit: 0 }),
    useRead("ListGroups", { limit: 0 }),
  ];
  return reads.every((read) => read.isSuccess) ? (
    <span>reads answered</span>
  ) : null;
}

async function renderSection(
  groups: string[],
  props: { entity?: "device" | "user"; description?: string } = {},
) {
  renderApp(
    <>
      <Answered />
      <GroupPoliciesSection
        tableKey="test-access-table"
        groups={groups}
        entity={props.entity ?? "user"}
        description={props.description}
      />
    </>,
  );
  await screen.findByText("reads answered");
}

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
afterEach(() => vi.clearAllMocks());

describe("GroupPoliciesSection implied access", () => {
  it("lists the environment, filesystem and encryption key a group reaches by its name", async () => {
    serve();
    await renderSection(["app1", "ops", "logs"]);

    const app1 = impliedRow("app1");
    // All named like the group, which labels the environment and
    // filesystem links; the key link fetches its key.
    await waitFor(() =>
      expect(within(app1).getAllByRole("link", { name: "app1" })).toHaveLength(
        3,
      ),
    );
    expect(
      within(app1)
        .getAllByRole("link", { name: "app1" })
        .map((link) => link.getAttribute("href")),
    ).toEqual([
      "/filesystems/fs-app1",
      "/environments/env-app1",
      "/encryption-keys/key-app1",
    ]);
    expect(within(app1).getAllByText("Read only")).toHaveLength(2);
    expect(within(app1).getByText("Wrap / Unwrap")).toBeInTheDocument();
    expect(within(app1).getByText("by group name")).toBeInTheDocument();

    // A filesystem alone: no environment at the group's path, no
    // key of its name.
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

  it("lists a group reaching an encryption key alone, for a user", async () => {
    serve();
    await renderSection(["signer"]);

    const signer = impliedRow("signer");
    expect(
      await within(signer).findByRole("link", { name: "signer" }),
    ).toHaveAttribute("href", "/encryption-keys/key-signer");
    expect(within(signer).getByText("Wrap / Unwrap")).toBeInTheDocument();
    // Fetched (named), and flagged.
    expect(within(signer).queryByText("No KMS flag")).not.toBeInTheDocument();
    expect(within(signer).getAllByText("None")).toHaveLength(2);
    expect(screen.getByText("Encryption Keys")).toBeInTheDocument();
  });

  /** The WrapKey / UnwrapKey api refuses devices: the keys a group
   * reaches by its name make no row, and no column. */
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
      screen.getByText(
        "All the policies applied to this device through its groups. Only enabled policies grant access.",
      ),
    ).toBeInTheDocument();
  });

  it("lists a user's implied access while it is off for devices alone", async () => {
    serve({ devices: false });
    await renderSection(["app1", "ops", "logs"], { entity: "user" });

    expect(screen.getByRole("link", { name: "deploy" })).toBeInTheDocument();
    const app1 = impliedRow("app1");
    await waitFor(() =>
      expect(within(app1).getAllByRole("link", { name: "app1" })).toHaveLength(
        3,
      ),
    );
    expect(
      within(app1)
        .getAllByRole("link", { name: "app1" })
        .map((link) => link.getAttribute("href")),
    ).toEqual([
      "/filesystems/fs-app1",
      "/environments/env-app1",
      "/encryption-keys/key-app1",
    ]);
  });
});

describe("GroupPoliciesSection policies", () => {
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
          encryption_keys: ["key-kms", "key-plain"],
          encryption_key_names: ["kms", "plain"],
        }),
      ],
    });
    await renderSection(["ops", "plain"]);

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

    // The key a group reaches by its name likewise.
    const implied = impliedRow("plain");
    await within(implied).findByRole("link", { name: "plain" });
    expect(within(implied).getByText("No KMS flag")).toBeInTheDocument();
    expect(within(implied).getByText("Wrap / Unwrap")).toBeInTheDocument();
  });

  it("shows a policy granting every encryption key", async () => {
    serve({
      policies: [
        policy({
          id: "pol-all-keys",
          name: "all-keys",
          groups: ["ops"],
          all_encryption_keys: true,
          encryption_keys: ["key-kms"],
          encryption_key_names: ["kms"],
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
});

describe("GroupPoliciesSection descriptions", () => {
  it("names both sources of access", async () => {
    serve();
    await renderSection(["app1", "ops"], { entity: "device" });

    expect(
      screen.getByText(
        "The access this device gets through its groups: their policies (only enabled ones grant access), and read access to the environment and filesystem named like each group.",
      ),
    ).toBeInTheDocument();
  });

  it("names the encryption key among a user's sources of access", async () => {
    serve();
    await renderSection(["app1", "ops"], { entity: "user" });

    expect(
      screen.getByText(
        "The access this user gets through its groups: their policies (only enabled ones grant access), and read access to the environment and filesystem named like each group, plus the WrapKey / UnwrapKey API of the encryption key named like it.",
      ),
    ).toBeInTheDocument();
  });

  it("names both ways to grant access when there is none", async () => {
    serve({ policies: [] });
    await renderSection(["ops"]);

    expect(
      screen.getByText(
        "This user gets no access through its groups. Add it to a group with a policy, or to a group named like an environment, filesystem or encryption key.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("keeps a device's description to the environment and filesystem", async () => {
    serve({ policies: [] });
    await renderSection(["ops"], { entity: "device" });

    expect(
      screen.getByText(
        "This device gets no access through its groups. Add it to a group with a policy, or to a group named like an environment or filesystem.",
      ),
    ).toBeInTheDocument();
  });

  it("keeps to the policies while implied group access is disabled", async () => {
    serve({ implied: false });
    await renderSection(["app1", "ops"], { entity: "device" });

    expect(
      screen.getByText(
        "All the policies applied to this device through its groups. Only enabled policies grant access.",
      ),
    ).toBeInTheDocument();
  });

  it("keeps to the policies when none applies and implied group access is disabled", async () => {
    serve({ implied: false, policies: [] });
    await renderSection(["app1"]);

    expect(
      screen.getByText(
        "No policies apply to this user. Add it to a group with a policy.",
      ),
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
