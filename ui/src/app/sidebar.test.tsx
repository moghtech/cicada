import { installDomShims, renderApp } from "@/test/render";
import { screen } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import Sidebar from "./sidebar";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  user: { admin: true },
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
afterEach(() => {
  vi.clearAllMocks();
  mocks.user.admin = true;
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
      ["Secret Providers", "/secret-providers"],
      ["Filesystems", "/filesystems"],
      ["File Providers", "/filesystem-providers"],
      ["Encryption Keys", "/encryption-keys"],
      ["Key Providers", "/key-providers"],
      ["Users", "/users"],
      ["Login", "/logins"],
      ["Devices", "/devices"],
      ["Onboard", "/onboarding-keys"],
      ["Policies", "/policies"],
      ["Logs", "/logs"],
      ["Archive", "/archive"],
      ["Supporter", "/supporter"],
    ]);
    // One divider between each of the six groups.
    expect(screen.getAllByRole("separator")).toHaveLength(5);
    // No filesystems list: the sidebar reads nothing.
    expect(mocks.read).not.toHaveBeenCalled();
  });

  it("hides the access pages from a user who is not an admin", async () => {
    mocks.user.admin = false;
    renderSidebar();
    await screen.findByRole("link", { name: "Key Providers" });
    // Give the user time to load: an admin's links would show up.
    await expect(
      screen.findByRole("link", { name: "Users" }, { timeout: 200 }),
    ).rejects.toThrow();
    expect(links().map(([label]) => label)).toEqual([
      "Dashboard",
      "Environments",
      "Secret Providers",
      "Filesystems",
      "File Providers",
      "Encryption Keys",
      "Key Providers",
      "Archive",
    ]);
    expect(screen.getAllByRole("separator")).toHaveLength(4);
  });

  it.each([
    ["/", "Dashboard"],
    ["/environments/env_1", "Environments"],
    ["/secrets/secret_1", "Environments"],
    ["/secret-mappings/mapping_1", "Environments"],
    ["/secret-providers/provider_1", "Secret Providers"],
    ["/filesystems/fs_1/12", "Filesystems"],
    ["/filesystem-providers", "File Providers"],
    ["/encryption-keys/key_1", "Encryption Keys"],
    ["/key-providers/provider_1", "Key Providers"],
    ["/logins", "Login"],
    ["/login-providers/provider_1", "Login"],
    ["/trusted-issuers/issuer_1", "Login"],
    ["/logs", "Logs"],
    ["/supporter", "Supporter"],
    ["/onboarding-keys/key_1", "Onboard"],
    ["/archive", "Archive"],
  ])("at %s selects %s alone", async (at, label) => {
    renderSidebar(at);
    await screen.findByRole("link", { name: "Logs" });
    expect(selected()).toEqual([label]);
  });
});
