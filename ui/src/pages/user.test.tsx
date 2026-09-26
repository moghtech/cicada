import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import UserPage from "./user";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

// The app entry (mounts the app and imports its styles).
vi.mock("@/main", () => ({ CICADA_BASE_URL: "http://cicada.test" }));
vi.mock("mogh_auth_client", async () => ({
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
        super_admin: true,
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
afterEach(() => vi.clearAllMocks());

function serve(served: Types.UserEntity) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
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

  it("lets an admin disable any other user", async () => {
    serve(user({}));
    renderUser();
    const enabled = await enabledSwitch();
    await waitFor(() => expect(enabled).toBeEnabled());
    expect(
      screen.getByText("Disabled users cannot log in and have no API access."),
    ).toBeInTheDocument();
  });
});
