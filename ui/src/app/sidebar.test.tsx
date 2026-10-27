import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import Sidebar from "./sidebar";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  user: { admin: true },
  /** The global capabilities `GetMyAccess` lists for a member. */
  grants: [] as string[],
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
      getUser: async () => ({ id: "user", admin: mocks.user.admin }),
    }),
  };
});

beforeAll(installDomShims);
beforeEach(() => {
  mocks.read.mockImplementation(async (type) => {
    if (type !== "GetMyAccess") throw new Error(`unexpected read ${type}`);
    return {
      admin: false,
      grants: mocks.grants.map((capability) => ({
        capability,
        all: true,
        ids: [],
      })),
    };
  });
});
afterEach(() => {
  vi.clearAllMocks();
  mocks.user.admin = true;
  mocks.grants = [];
});

const renderSidebar = (at = "/") =>
  renderApp(<Sidebar close={() => {}} />, { path: "*", at });

/** The sidebar's links, as `[label, href]`. */
const links = () =>
  screen
    .getAllByRole("link")
    .map((link) => [link.textContent, link.getAttribute("href")]);

const selected = () =>
  screen
    .getAllByRole("link")
    .filter((link) => link.getAttribute("data-variant") === "default")
    .map((link) => link.textContent);

describe("sidebar", () => {
  it("links every page on its own route", async () => {
    renderSidebar();
    // The access links wait for the user to load.
    await screen.findByRole("link", { name: "Logs" });
    expect(links()).toEqual([
      ["Dashboard", "/"],
      ["Environments", "/environments"],
      ["Filesystems", "/filesystems"],
      ["Encryption Keys", "/encryption-keys"],
      ["Providers", "/providers"],
      ["Users", "/users"],
      ["Login", "/logins"],
      ["Devices", "/devices"],
      ["Onboard", "/onboarding-keys"],
      ["Policies", "/policies"],
      ["Roles", "/roles"],
      ["Logs", "/logs"],
      ["Archive", "/archive"],
      ["Supporter", "/supporter"],
    ]);
    // One divider between each of the five groups.
    expect(screen.getAllByRole("separator")).toHaveLength(4);
    // No filesystems list: the sidebar reads the client's access
    // alone.
    expect(
      [...new Set(mocks.read.mock.calls.map(([type]) => type))].filter(
        (type) => type !== "GetMyAccess",
      ),
    ).toEqual([]);
  });

  it("hides the access pages and the archive from a member holding nothing", async () => {
    mocks.user.admin = false;
    renderSidebar();
    await screen.findByRole("link", { name: "Providers" });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    // Give the access time to load: granted links would show up.
    await expect(
      screen.findByRole("link", { name: "Users" }, { timeout: 200 }),
    ).rejects.toThrow();
    expect(links().map(([label]) => label)).toEqual([
      "Dashboard",
      "Environments",
      "Filesystems",
      "Encryption Keys",
      "Providers",
    ]);
    expect(screen.getAllByRole("separator")).toHaveLength(2);
  });

  /** Each access page shows to the clients holding its listing's
   * capability. The Login page and the supporter stay admin only. */
  it("shows a member the access pages its capabilities list", async () => {
    mocks.user.admin = false;
    mocks.grants = ["user:read", "role:read", "log:read", "archive:list"];
    renderSidebar();
    await screen.findByRole("link", { name: "Logs" });
    expect(links().map(([label]) => label)).toEqual([
      "Dashboard",
      "Environments",
      "Filesystems",
      "Encryption Keys",
      "Providers",
      "Users",
      "Roles",
      "Logs",
      "Archive",
    ]);
  });

  /** The device and onboarding key listings take their lists, as the
   * other access pages take theirs. */
  it("shows the device and onboarding key pages to their lists", async () => {
    mocks.user.admin = false;
    mocks.grants = ["device:list", "onboarding_key:list"];
    renderSidebar();
    await screen.findByRole("link", { name: "Devices" });
    expect(links().map(([label]) => label)).toEqual([
      "Dashboard",
      "Environments",
      "Filesystems",
      "Encryption Keys",
      "Providers",
      "Devices",
      "Onboard",
    ]);
  });

  /** A capability grants nothing beyond itself: another one of the
   * area opens no listing. */
  it("hides the device and onboarding key pages from their other capabilities", async () => {
    mocks.user.admin = false;
    mocks.grants = ["device:credential", "onboarding_key:create", "log:read"];
    renderSidebar();
    await screen.findByRole("link", { name: "Logs" });
    expect(links().map(([label]) => label)).toEqual([
      "Dashboard",
      "Environments",
      "Filesystems",
      "Encryption Keys",
      "Providers",
      "Logs",
    ]);
  });

  it.each([
    ["/", "Dashboard"],
    ["/environments/env_1", "Environments"],
    ["/secrets/secret_1", "Environments"],
    ["/secret-mappings/mapping_1", "Environments"],
    ["/filesystems/fs_1/12", "Filesystems"],
    ["/encryption-keys/key_1", "Encryption Keys"],
    ["/providers", "Providers"],
    ["/providers/provider_1", "Providers"],
    ["/logins", "Login"],
    ["/login-providers/provider_1", "Login"],
    ["/trusted-issuers/issuer_1", "Login"],
    ["/logs", "Logs"],
    ["/supporter", "Supporter"],
    ["/onboarding-keys/key_1", "Onboard"],
    ["/roles", "Roles"],
    ["/roles/role_1", "Roles"],
    ["/archive", "Archive"],
  ])("at %s selects %s alone", async (at, label) => {
    renderSidebar(at);
    await screen.findByRole("link", { name: "Logs" });
    expect(selected()).toEqual([label]);
  });
});
