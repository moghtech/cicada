import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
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
import UserPage from "./user";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  superAdmin: { value: true },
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
        admin: true,
        super_admin: mocks.superAdmin.value,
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
vi.mock("@/components/group-multi-selector", () => ({ default: () => null }));

const user = (over: Partial<Types.UserEntity>) =>
  ({
    id: "u1",
    username: "someone",
    avatar: "",
    enabled: true,
    password: false,
    groups: [],
    admin: false,
    super_admin: false,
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
  mocks.superAdmin.value = true;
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
      screen.getByText(/enabled and disabled with its workload identity rule/),
    ).toBeInTheDocument();
  });

  it("says why a disabled workload user is disabled", async () => {
    serve(user({ username: "deployer", workload: WORKLOAD, enabled: false }));
    renderUser();
    expect(
      await screen.findByText(/disabled, as its rule or trusted issuer is/),
    ).toBeInTheDocument();
  });

  it("lets an admin disable a user without admin", async () => {
    mocks.superAdmin.value = false;
    serve(user({}));
    renderUser();
    const enabled = await enabledSwitch();
    await waitFor(() => expect(enabled).toBeEnabled());
    expect(
      screen.getByText("Disabled users cannot log in and have no API access."),
    ).toBeInTheDocument();
  });

  it("leaves another admin to a super admin", async () => {
    mocks.superAdmin.value = false;
    serve(user({ username: "ops", admin: true }));
    renderUser();
    const enabled = await enabledSwitch();
    // Core refuses a plain admin any edit of another admin.
    await waitFor(() => expect(enabled).toBeDisabled());
  });

  it("lets a super admin disable another admin", async () => {
    serve(user({ username: "ops", admin: true }));
    renderUser();
    const enabled = await enabledSwitch();
    await waitFor(() => expect(enabled).toBeEnabled());
  });
});

describe("UserPage groups", () => {
  const POLICIES_ONLY =
    "Add the user to a group to inherit its filesystem and secret access policies.";

  // A title left by an earlier test would pass for this one's.
  beforeEach(() => {
    document.title = "";
  });

  /** Core's info is read: the title follows it, as the implied
   * group access flag does. */
  async function coreInfoRead() {
    await waitFor(() => expect(document.title).toBe("someone | User | Cicada"));
  }

  it("says a group reads the environment and filesystem named like it", async () => {
    serve(user({}));
    renderUser();
    await coreInfoRead();
    expect(
      await screen.findByText(
        `${POLICIES_ONLY} A group also reads the environment and filesystem named like it, and uses the encryption key named like it through the WrapKey / UnwrapKey API.`,
      ),
    ).toBeInTheDocument();
  });

  it("names the policies alone while implied group access is disabled", async () => {
    serve(user({}), { implied: false });
    renderUser();
    await coreInfoRead();
    expect(await screen.findByText(POLICIES_ONLY)).toBeInTheDocument();
  });
});
