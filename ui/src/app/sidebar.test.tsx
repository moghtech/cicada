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
      ["Users", "/users"],
      ["Devices", "/devices"],
      ["Onboard", "/onboarding-keys"],
      ["Policies", "/policies"],
      ["Roles", "/roles"],
      ["Logs", "/logs"],
      ["Archive", "/archive"],
      ["Settings", "/settings"],
    ]);
    // One divider between each of the four groups.
    expect(screen.getAllByRole("separator")).toHaveLength(3);
    // No filesystems list: the sidebar reads the client's access
    // alone.
    expect(
      [...new Set(mocks.read.mock.calls.map(([type]) => type))].filter(
        (type) => type !== "GetMyAccess",
      ),
    ).toEqual([]);
  });

  it("shows a member holding nothing the dashboard alone", async () => {
    mocks.user.admin = false;
    renderSidebar();
    await screen.findByRole("link", { name: "Dashboard" });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    // Give the access time to load: granted links would show up.
    await expect(
      screen.findByRole("link", { name: "Environments" }, { timeout: 200 }),
    ).rejects.toThrow();
    expect(links().map(([label]) => label)).toEqual(["Dashboard"]);
    expect(screen.queryAllByRole("separator")).toHaveLength(0);
  });

  /** Each content page shows to the clients holding its listing's
   * capability, as the access pages do: the base role holds none of
   * them. */
  it("shows a member the content pages its capabilities list", async () => {
    mocks.user.admin = false;
    mocks.grants = ["environment:list", "encryption_key:list"];
    renderSidebar();
    await screen.findByRole("link", { name: "Encryption Keys" });
    expect(links()).toEqual([
      ["Dashboard", "/"],
      ["Environments", "/environments"],
      ["Encryption Keys", "/encryption-keys"],
    ]);
    expect(screen.getAllByRole("separator")).toHaveLength(1);
  });

  /** A capability grants nothing beyond itself: another one of the
   * area opens no listing. */
  it("hides the content pages from their other capabilities", async () => {
    mocks.user.admin = false;
    mocks.grants = [
      "environment:create",
      "secret:read",
      "filesystem:create",
      "file:read",
      "encryption_key:read",
      "log:read",
    ];
    renderSidebar();
    await screen.findByRole("link", { name: "Logs" });
    expect(links().map(([label]) => label)).toEqual(["Dashboard", "Logs"]);
  });

  /** Each access page shows to the clients holding its listing's
   * capability. The settings take one of their tabs': no capability
   * here opens one. */
  it("shows a member the access pages its capabilities list", async () => {
    mocks.user.admin = false;
    mocks.grants = ["user:read", "role:read", "log:read", "archive:list"];
    renderSidebar();
    await screen.findByRole("link", { name: "Logs" });
    expect(links().map(([label]) => label)).toEqual([
      "Dashboard",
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
    expect(links().map(([label]) => label)).toEqual(["Dashboard", "Logs"]);
  });

  /** The Settings page shows to a client who may open one of its
   * tabs: the Providers tab takes `provider:list`. */
  it("shows the settings to a member holding provider:list", async () => {
    mocks.user.admin = false;
    mocks.grants = ["provider:list"];
    renderSidebar();
    await screen.findByRole("link", { name: "Settings" });
    expect(links()).toEqual([
      ["Dashboard", "/"],
      ["Settings", "/settings"],
    ]);
  });

  it("hides the settings from the other provider capabilities", async () => {
    mocks.user.admin = false;
    mocks.grants = ["provider:read", "provider:create", "log:read"];
    renderSidebar();
    await screen.findByRole("link", { name: "Logs" });
    expect(links().map(([label]) => label)).toEqual(["Dashboard", "Logs"]);
  });

  it.each([
    ["/", "Dashboard"],
    ["/environments/env_1", "Environments"],
    ["/secrets/secret_1", "Environments"],
    ["/secret-mappings/mapping_1", "Environments"],
    ["/filesystems/fs_1/12", "Filesystems"],
    ["/encryption-keys/key_1", "Encryption Keys"],
    ["/settings", "Settings"],
    ["/settings/login", "Settings"],
    ["/providers/provider_1", "Settings"],
    ["/login-providers/provider_1", "Settings"],
    ["/trusted-issuers/issuer_1", "Settings"],
    ["/logs", "Logs"],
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
