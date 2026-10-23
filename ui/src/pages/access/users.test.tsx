import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import UsersPage from "./users";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The client's admin flag. */
  admin: true,
  /** Local logins, which the create button takes. */
  local: false,
  /** The client's grants (GetMyAccess), for a member. */
  grants: [] as { capability: string; all: boolean; ids: string[] }[],
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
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
      getUser: async () => ({
        id: "me",
        username: "me",
        enabled: true,
        admin: mocks.admin,
      }),
    }),
  };
});
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  // The auth api's login options: no local logins, no create button
  // (unless a test turns them on).
  useLoginOptions: () => ({ data: { local: mocks.local } }),
}));
// Only whether the table disables them, the groups offered, and an
// emptied pick matter here.
vi.mock("@/components/group-multi-selector", () => ({
  default: ({
    disabled,
    within,
    onChange,
  }: {
    disabled?: boolean;
    within?: "all" | string[];
    onChange?: (groups: string[]) => void;
  }) => (
    <>
      <input
        aria-label="groups"
        disabled={disabled}
        data-within={JSON.stringify(within)}
      />
      <button
        aria-label="clear groups"
        disabled={disabled}
        onClick={() => onChange?.([])}
      />
    </>
  ),
}));
// The create form has reads of its own.
vi.mock("@/create/user", () => ({
  default: () => <button>Create User</button>,
}));
vi.mock("@/components/cidr-whitelist-input", () => ({
  default: ({ disabled }: { disabled?: boolean }) => (
    <input aria-label="source ips" disabled={disabled} />
  ),
}));

const user = (over: Partial<Types.UserListItem>) =>
  ({
    avatar: "",
    enabled: true,
    groups: [],
    admin: false,
    created_at: "2026-09-25T10:00:00Z",
    updated_at: "2026-09-25T10:00:00Z",
    ...over,
  }) as Types.UserListItem;

const USERS = [
  user({ id: "me", username: "me", admin: true }),
  user({ id: "u1", username: "plain" }),
  user({
    id: "w1",
    username: "deployer",
    groups: ["deployers"],
    workload: { issuer_id: "github", rule_id: "deploy", last_subject: "" },
  }),
  user({ id: "a1", username: "ops", admin: true }),
  user({ id: "o1", username: "operator", groups: ["ops"] }),
  user({ id: "m1", username: "mixed", groups: ["ops", "prod"] }),
];

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
  mocks.local = false;
  mocks.grants = [];
});

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListUsers":
        return USERS;
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** The enabled / admin switches and the groups and source ip inputs
 * of `username`'s row, as disabled or not. */
async function rowControls(username: string) {
  const row = (await screen.findByText(username)).closest("tr")!;
  // The caller loads after the rows: wait for its rules to apply.
  await screen.findAllByRole("switch");
  const switches = within(row).getAllByRole("switch");
  // One flag: no super admin switch next to the admin one.
  expect(switches).toHaveLength(2);
  const [enabled, admin] = switches;
  return {
    enabled: (enabled as HTMLInputElement).disabled,
    admin: (admin as HTMLInputElement).disabled,
    groups: (within(row).getByLabelText("groups") as HTMLInputElement).disabled,
    sourceIps: (within(row).getByLabelText("source ips") as HTMLInputElement)
      .disabled,
  };
}

describe("UsersPage", () => {
  it("shows one admin column", async () => {
    serve();
    renderApp(<UsersPage />);
    await screen.findByText("plain");
    expect(
      screen.getByRole("columnheader", { name: /^Admin/ }),
    ).toBeInTheDocument();
    expect(screen.queryByText("Super Admin")).not.toBeInTheDocument();
  });

  it("leaves a workload user's access to its rule", async () => {
    serve();
    renderApp(<UsersPage />);
    // Core refuses enabled, groups and the admin flag of a workload
    // user (its rule sets them, and it is never an admin); its source
    // ips stay the admin's.
    await vi.waitFor(async () =>
      expect(await rowControls("deployer")).toEqual({
        enabled: true,
        admin: true,
        groups: true,
        sourceIps: false,
      }),
    );
    expect(await rowControls("plain")).toEqual({
      enabled: false,
      admin: false,
      groups: false,
      sourceIps: false,
    });
  });

  it("doesn't let users disable or demote themselves", async () => {
    serve();
    renderApp(<UsersPage />);
    await vi.waitFor(async () =>
      expect(await rowControls("me")).toEqual({
        enabled: true,
        admin: true,
        groups: false,
        sourceIps: false,
      }),
    );
  });

  it("lets an admin manage another admin", async () => {
    serve();
    renderApp(<UsersPage />);
    await vi.waitFor(async () =>
      expect(await rowControls("ops")).toEqual({
        enabled: false,
        admin: false,
        groups: false,
        sourceIps: false,
      }),
    );
  });

  it("sends the admin flag alone", async () => {
    serve();
    mocks.write.mockResolvedValue({});
    renderApp(<UsersPage />);
    await vi.waitFor(async () =>
      expect((await rowControls("plain")).admin).toBe(false),
    );
    const row = screen.getByText("plain").closest("tr")!;
    const [, admin] = within(row).getAllByRole("switch");
    fireEvent.click(admin);
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateUser", {
        id: "u1",
        admin: true,
      }),
    );
  });
});

describe("UsersPage capabilities", () => {
  /** A member managing the users of `ops`: GetMyAccess, not the
   * admin flag, decides. */
  const OPS_MANAGER = [
    { capability: "user:read", all: false, ids: ["ops"] },
    { capability: "user:update", all: false, ids: ["ops"] },
  ];
  const LOCKED = {
    enabled: true,
    admin: true,
    groups: true,
    sourceIps: true,
  };

  it("edits the users whose groups all fall within the managed groups", async () => {
    mocks.admin = false;
    mocks.grants = OPS_MANAGER;
    serve();
    renderApp(<UsersPage />);
    await vi.waitFor(async () =>
      expect(await rowControls("operator")).toEqual({
        enabled: false,
        // The admin flag is an admin's alone.
        admin: true,
        groups: false,
        sourceIps: false,
      }),
    );
    // Its groups picker offers the managed groups alone.
    const row = (await screen.findByText("operator")).closest("tr")!;
    expect(within(row).getByLabelText("groups")).toHaveAttribute(
      "data-within",
      '["ops"]',
    );
    // A group outside them, or an admin: out of reach.
    expect(await rowControls("mixed")).toEqual(LOCKED);
    expect(await rowControls("ops")).toEqual(LOCKED);
    expect(await rowControls("me")).toEqual(LOCKED);
  });

  /** Core reaches a user of no group with user:update on every
   * group alone. */
  it("keeps a group on a user it edits", async () => {
    mocks.admin = false;
    mocks.grants = OPS_MANAGER;
    serve();
    renderApp(<UsersPage />);
    await vi.waitFor(async () =>
      expect((await rowControls("operator")).groups).toBe(false),
    );
    const row = screen.getByText("operator").closest("tr")!;
    fireEvent.click(within(row).getByRole("button", { name: "clear groups" }));
    expect(notifications.show).toHaveBeenCalledWith({
      message:
        "Pick at least one group. Only user:update on every group reaches a user of no group.",
      color: "red",
    });
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("never reaches an admin, even with user:update on every group", async () => {
    mocks.admin = false;
    mocks.grants = [
      { capability: "user:read", all: true, ids: [] },
      { capability: "user:update", all: true, ids: [] },
      { capability: "user:delete", all: true, ids: [] },
    ];
    serve();
    renderApp(<UsersPage />);
    await vi.waitFor(async () =>
      expect(await rowControls("plain")).toEqual({
        enabled: false,
        admin: true,
        groups: false,
        sourceIps: false,
      }),
    );
    expect(await rowControls("ops")).toEqual(LOCKED);
    // Nor selects one for the batch delete.
    const checkbox = (username: string) =>
      within(screen.getByText(username).closest("tr")!).queryByRole(
        "checkbox",
      ) as HTMLInputElement | null;
    expect(checkbox("plain")?.disabled).toBe(false);
    expect(checkbox("ops")?.disabled ?? true).toBe(true);
    // On every group, it leaves a user without groups.
    mocks.write.mockResolvedValue({});
    const row = screen.getByText("operator").closest("tr")!;
    fireEvent.click(within(row).getByRole("button", { name: "clear groups" }));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateUser", {
        id: "o1",
        groups: [],
      }),
    );
  });

  it("edits nobody without user:update", async () => {
    mocks.admin = false;
    mocks.grants = [{ capability: "user:read", all: true, ids: [] }];
    serve();
    renderApp(<UsersPage />);
    await screen.findByText("operator");
    await vi.waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(await rowControls("operator")).toEqual(LOCKED);
    expect(await rowControls("plain")).toEqual(LOCKED);
  });

  it("offers the create with user:create alone", async () => {
    mocks.admin = false;
    mocks.local = true;
    mocks.grants = OPS_MANAGER;
    serve();
    const { unmount } = renderApp(<UsersPage />);
    await screen.findByText("operator");
    await vi.waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(
      screen.queryByRole("button", { name: "Create User" }),
    ).not.toBeInTheDocument();
    // Nor the batch delete, without user:delete.
    expect(
      screen.queryByRole("button", { name: /^Delete Users?$/ }),
    ).not.toBeInTheDocument();
    unmount();

    mocks.grants = [
      ...OPS_MANAGER,
      { capability: "user:create", all: false, ids: ["ops"] },
      { capability: "user:delete", all: false, ids: ["ops"] },
    ];
    renderApp(<UsersPage />);
    expect(
      await screen.findByRole("button", { name: "Create User" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("button", { name: /^Delete Users?$/ }),
    ).toBeInTheDocument();
  });
});
