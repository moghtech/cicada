import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import UserPage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The client's admin flag. */
  admin: true,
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
// The sections around the config have their own reads and no part
// in these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/group-policies", () => ({
  GroupPoliciesSection: () => null,
}));
vi.mock("@/components/effective-access", () => ({
  EffectiveAccessSection: () => null,
}));
// The groups picker is a button emptying the groups, beside the
// error the page gives it.
vi.mock("@/components/group-multi-selector", () => ({
  default: ({
    onChange,
    error,
    disabled,
  }: {
    onChange: (groups: string[]) => void;
    error?: string | null;
    disabled?: boolean;
  }) => (
    <>
      <button onClick={() => onChange([])} disabled={disabled}>
        Clear groups
      </button>
      {error && <p>{error}</p>}
    </>
  ),
}));

const user = (over: Partial<Types.UserEntity>) =>
  ({
    id: "u1",
    username: "someone",
    avatar: "",
    enabled: true,
    password: false,
    groups: [],
    admin: false,
    external_logins: [],
    passkey: false,
    totp: false,
    external_skip_2fa: true,
    cidr_whitelist: [],
    created_at: "2026-09-25T10:00:00Z",
    updated_at: "2026-09-25T10:00:00Z",
    ...over,
  }) as Types.UserEntity;

const WORKLOAD: Types.UserWorkload = {
  issuer_id: "github",
  rule_id: "deploy",
  last_subject: "repo:acme/app:ref:refs/heads/main",
};

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
  mocks.grants = [];
});

function serve(served: Types.UserEntity, { implied = true } = {}) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return {
          title: "Cicada",
          implied_group_access: implied,
          user_implied_group_access: implied,
          device_implied_group_access: implied,
        };
      case "GetUser":
        return served;
      case "GetMyAccess":
        return { admin: mocks.admin, grants: mocks.grants };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** The config's enabled switch (its first). */
async function enabledSwitch() {
  const [enabled] = await screen.findAllByRole("switch");
  return enabled as HTMLInputElement;
}

function renderUser() {
  renderApp(<UserPage />, { path: "/users/:user", at: "/users/u1" });
}

describe("UserPage", () => {
  it("leaves a workload user's enabled state to its rule", async () => {
    serve(user({ username: "deployer", workload: WORKLOAD }));
    renderUser();
    const enabled = await enabledSwitch();
    // Core refuses it: the next save of its issuer would set it back.
    await waitFor(() => expect(enabled).toBeDisabled());
    expect(
      screen.getByText(
        /Enabled and disabled with its workload identity rule\./,
      ),
    ).toBeInTheDocument();
  });

  it("says why a disabled workload user is disabled", async () => {
    serve(user({ username: "deployer", workload: WORKLOAD, enabled: false }));
    renderUser();
    expect(
      await screen.findByText(/Disabled with its rule\./),
    ).toBeInTheDocument();
  });

  it("lets an admin disable a user without admin", async () => {
    serve(user({}));
    renderUser();
    const enabled = await enabledSwitch();
    await waitFor(() => expect(enabled).toBeEnabled());
    expect(
      screen.getByText("A disabled user cannot log in."),
    ).toBeInTheDocument();
  });

  it("lets an admin disable another admin", async () => {
    serve(user({ username: "ops", admin: true }));
    renderUser();
    const enabled = await enabledSwitch();
    await waitFor(() => expect(enabled).toBeEnabled());
  });

  it("shows one admin flag, an admin's to change", async () => {
    serve(user({}));
    renderUser();
    const [, admin] = await screen.findAllByRole("switch");
    await waitFor(() => expect(admin).toBeEnabled());
    // One flag: no super admin switch next to it.
    expect(screen.getAllByRole("switch")).toHaveLength(2);
    expect(screen.queryByText(/super admin/i)).not.toBeInTheDocument();
    expect(
      screen.getByText(/^Holds every capability on everything\.$/),
    ).toBeInTheDocument();
  });

  it("doesn't let an admin change their own flag", async () => {
    serve(user({ id: "me", username: "me", admin: true }));
    renderApp(<UserPage />, { path: "/users/:user", at: "/users/me" });
    const [enabled, admin] = await screen.findAllByRole("switch");
    await waitFor(() =>
      expect(screen.getByTitle("Rename")).toBeInTheDocument(),
    );
    expect(enabled).toBeDisabled();
    expect(admin).toBeDisabled();
    expect(
      screen.getByText(/You cannot change your own flag\.$/),
    ).toBeInTheDocument();
  });

  it("says a workload user is never an admin", async () => {
    serve(user({ username: "deployer", workload: WORKLOAD }));
    renderUser();
    const [, admin] = await screen.findAllByRole("switch");
    await waitFor(() => expect(admin).toBeDisabled());
    expect(
      screen.getByText(/A workload user is never an admin\.$/),
    ).toBeInTheDocument();
  });
});

/** Renames through the entity header: opens the name input, types
 * `name` and submits it with Enter. */
async function rename(name: string) {
  fireEvent.click(await screen.findByTitle("Rename"));
  const input = screen.getByPlaceholderText("Enter name");
  fireEvent.change(input, { target: { value: name } });
  fireEvent.keyDown(input, { key: "Enter" });
}

describe("UserPage rename", () => {
  /** Core's UpdateUsername applies the auth server's username rule,
   * as CreateUser does. */
  it.each([
    ["a space", "bob smith", /alphanumeric/],
    ["an id's shape", "0123456789abcdef01234567", /24 hex digits/],
    ["more than 100 characters", "a".repeat(101), /at most 100/],
  ])("refuses a username with %s before sending it", async (_, name, error) => {
    serve(user({}));
    renderUser();
    await rename(name);
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "Invalid name",
          message: expect.stringMatching(error),
        }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("renames to a username Core takes", async () => {
    serve(user({}));
    mocks.write.mockResolvedValue(user({ username: "bob.smith@ops" }));
    renderUser();
    await rename("bob.smith@ops");
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateUser", {
        id: "u1",
        username: "bob.smith@ops",
      }),
    );
  });
});

describe("UserPage groups", () => {
  const POLICIES_ONLY = "The groups the user belongs to.";

  // A title left by an earlier test would pass for this one's.
  beforeEach(() => {
    document.title = "";
  });

  /** Core's info is read: the title follows it, as the implied
   * group access flag does. */
  async function coreInfoRead() {
    await waitFor(() => expect(document.title).toBe("someone | User | Cicada"));
  }

  it("describes the groups with implied group access on", async () => {
    serve(user({}));
    renderUser();
    await coreInfoRead();
    expect(await screen.findByText(POLICIES_ONLY)).toBeInTheDocument();
  });

  it("describes the groups with implied group access off", async () => {
    serve(user({}), { implied: false });
    renderUser();
    await coreInfoRead();
    expect(await screen.findByText(POLICIES_ONLY)).toBeInTheDocument();
  });
});

describe("UserPage capabilities", () => {
  /** A member managing the users of `ops`. */
  function asOpsManager(extra: string[] = []) {
    mocks.admin = false;
    mocks.grants = ["user:read", "user:update", ...extra].map((capability) => ({
      capability,
      all: false,
      ids: ["ops"],
    }));
  }
  const trash = () => document.querySelector("[class*='lucide-trash']");

  it("lets user:update edit a user within the managed groups", async () => {
    asOpsManager();
    serve(user({ groups: ["ops"] }));
    renderUser();
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
    await waitFor(async () => expect(await enabledSwitch()).toBeEnabled());
    // The admin flag is an admin's alone.
    const [, admin] = screen.getAllByRole("switch");
    expect(admin).toBeDisabled();
    expect(screen.getByText(/Admins only\.$/)).toBeInTheDocument();
    // Deleting takes user:delete.
    expect(trash()).toBeNull();
  });

  it("leaves a user with a group outside them alone", async () => {
    asOpsManager(["user:delete"]);
    serve(user({ groups: ["ops", "prod"] }));
    renderUser();
    const enabled = await enabledSwitch();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(enabled).toBeDisabled();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    // Offered (user:delete is held), but not on this user.
    await waitFor(() => expect(trash()).not.toBeNull());
    expect(trash()!.closest("button")).toBeDisabled();
  });

  it("leaves an admin to an admin", async () => {
    asOpsManager(["user:delete"]);
    serve(user({ groups: ["ops"], admin: true }));
    renderUser();
    const enabled = await enabledSwitch();
    await waitFor(() => expect(trash()).not.toBeNull());
    expect(enabled).toBeDisabled();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(trash()!.closest("button")).toBeDisabled();
  });

  /** Core reaches a user of no group with user:update on every group
   * alone: the save keeps a group. */
  it("keeps a group on a user it saves", async () => {
    asOpsManager();
    serve(user({ groups: ["ops"] }));
    renderUser();
    const clear = await screen.findByRole("button", { name: "Clear groups" });
    await waitFor(() => expect(clear).toBeEnabled());
    fireEvent.click(clear);
    const rule = "Pick at least one of your managed groups.";
    expect(await screen.findByText(rule)).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: rule, color: "red" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("lets user:update on every group leave a user without groups", async () => {
    mocks.admin = false;
    mocks.grants = ["user:read", "user:update"].map((capability) => ({
      capability,
      all: true,
      ids: [],
    }));
    serve(user({ groups: ["ops"] }));
    mocks.write.mockResolvedValue(user({ groups: [] }));
    renderUser();
    const clear = await screen.findByRole("button", { name: "Clear groups" });
    await waitFor(() => expect(clear).toBeEnabled());
    fireEvent.click(clear);
    expect(screen.queryByText(/Pick at least one group/)).toBeNull();
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateUser", {
        id: "u1",
        groups: [],
      }),
    );
  });
});
