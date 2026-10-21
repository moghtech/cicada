import { installDomShims, renderApp } from "@/test/render";
import { screen, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import UsersPage from "./users";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  superAdmin: { value: false },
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
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  // The auth api's login options: no local logins, no create button.
  useLoginOptions: () => ({ data: { local: false } }),
}));
// Only whether the table disables them matters here.
vi.mock("@/components/group-multi-selector", () => ({
  default: ({ disabled }: { disabled?: boolean }) => (
    <input aria-label="groups" disabled={disabled} />
  ),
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
    super_admin: false,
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
  user({ id: "s1", username: "root", admin: true, super_admin: true }),
];

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.superAdmin.value = false;
});

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListUsers":
        return USERS;
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** The enabled / admin / super admin switches and the groups and
 * source ip inputs of `username`'s row, as disabled or not. */
async function rowControls(username: string) {
  const row = (await screen.findByText(username)).closest("tr")!;
  // The caller loads after the rows: wait for its rules to apply.
  await screen.findAllByRole("switch");
  const [enabled, admin, superAdmin] = within(row).getAllByRole("switch");
  return {
    enabled: (enabled as HTMLInputElement).disabled,
    admin: (admin as HTMLInputElement).disabled,
    superAdmin: (superAdmin as HTMLInputElement).disabled,
    groups: (within(row).getByLabelText("groups") as HTMLInputElement).disabled,
    sourceIps: (within(row).getByLabelText("source ips") as HTMLInputElement)
      .disabled,
  };
}

describe("UsersPage", () => {
  it("leaves a workload user's access to its rule", async () => {
    mocks.superAdmin.value = true;
    serve();
    renderApp(<UsersPage />);
    // Core refuses enabled, groups and the flags of a workload user
    // (its rule sets them); its source ips stay the admin's.
    await vi.waitFor(async () =>
      expect(await rowControls("deployer")).toEqual({
        enabled: true,
        admin: true,
        superAdmin: true,
        groups: true,
        sourceIps: false,
      }),
    );
    expect(await rowControls("plain")).toEqual({
      enabled: false,
      admin: false,
      superAdmin: false,
      groups: false,
      sourceIps: false,
    });
  });

  it("doesn't let users disable or demote themselves", async () => {
    mocks.superAdmin.value = true;
    serve();
    renderApp(<UsersPage />);
    await vi.waitFor(async () =>
      expect(await rowControls("me")).toEqual({
        enabled: true,
        admin: true,
        superAdmin: true,
        groups: false,
        sourceIps: false,
      }),
    );
  });

  it("leaves admin flags and other admins to a super admin", async () => {
    serve();
    renderApp(<UsersPage />);
    await vi.waitFor(async () =>
      expect(await rowControls("plain")).toEqual({
        enabled: false,
        admin: true,
        superAdmin: true,
        groups: false,
        sourceIps: false,
      }),
    );
    // Admins manage the users without admin: another admin, a super
    // admin included, is the super admin's.
    for (const username of ["ops", "root"]) {
      expect(await rowControls(username)).toEqual({
        enabled: true,
        admin: true,
        superAdmin: true,
        groups: true,
        sourceIps: true,
      });
    }
  });

  it("lets a super admin manage another admin", async () => {
    mocks.superAdmin.value = true;
    serve();
    renderApp(<UsersPage />);
    await vi.waitFor(async () =>
      expect(await rowControls("ops")).toEqual({
        enabled: false,
        admin: false,
        superAdmin: false,
        groups: false,
        sourceIps: false,
      }),
    );
  });
});
