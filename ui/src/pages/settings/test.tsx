import { installDomShims, renderApp } from "@/test/render";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import Settings from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
  /** The global capabilities `GetMyAccess` lists for a member, or
   * undefined for an answer still on its way. */
  grants: [] as string[] | undefined,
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
      getUser: async () => ({ id: "user", admin: mocks.admin }),
    }),
  };
});
// The tabs have their own reads: a line stands in for each.
vi.mock("./providers", () => ({ default: () => <p>the providers tab</p> }));
vi.mock("./login", () => ({ default: () => <p>the login tab</p> }));
vi.mock("./supporter", () => ({ default: () => <p>the supporter tab</p> }));

function serve() {
  mocks.read.mockImplementation(async (type) => {
    if (type !== "GetMyAccess") throw new Error(`unexpected read ${type}`);
    if (!mocks.grants) return new Promise(() => {});
    return {
      admin: false,
      grants: mocks.grants.map((capability) => ({
        capability,
        all: true,
        ids: [],
      })),
    };
  });
}

const renderSettings = (at = "/settings") => {
  serve();
  return renderApp(<Settings />, { path: "/settings/:view?", at });
};

/** The tabs offered, by label. */
const tabs = () => screen.getAllByRole("tab").map((tab) => tab.textContent);

const NOT_FOUND = "404: Page not found";

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
  mocks.grants = [];
});

describe("Settings", () => {
  it("offers an admin every tab, the first one open", async () => {
    mocks.admin = true;
    renderSettings();
    expect(await screen.findByText("the providers tab")).toBeInTheDocument();
    expect(tabs()).toEqual(["Providers", "Login", "Supporter"]);
    expect(screen.queryByText("the login tab")).not.toBeInTheDocument();
    expect(screen.queryByText("the supporter tab")).not.toBeInTheDocument();
  });

  it.each([
    ["/settings/providers", "Providers", "the providers tab"],
    ["/settings/login", "Login", "the login tab"],
    ["/settings/supporter", "Supporter", "the supporter tab"],
  ])("opens the tab of %s", async (at, label, content) => {
    mocks.admin = true;
    renderSettings(at);
    expect(await screen.findByText(content)).toBeInTheDocument();
    expect(
      screen
        .getAllByRole("tab", { selected: true })
        .map((tab) => tab.textContent),
    ).toEqual([label]);
  });

  it("moves to a tab's url on its click", async () => {
    mocks.admin = true;
    renderSettings();
    await screen.findByText("the providers tab");
    fireEvent.click(screen.getByRole("tab", { name: "Supporter" }));
    expect(await screen.findByText("the supporter tab")).toBeInTheDocument();
    expect(screen.queryByText("the providers tab")).not.toBeInTheDocument();
  });

  it("follows a link from one tab to another", async () => {
    mocks.admin = true;
    const { navigate } = renderSettings("/settings/providers");
    await screen.findByText("the providers tab");
    await navigate("/settings/login");
    expect(await screen.findByText("the login tab")).toBeInTheDocument();
  });

  /** The Providers tab takes `provider:list`. The Login and Supporter
   * tabs stay an admin's: no capability opens them. */
  it("offers a member holding provider:list the Providers tab alone", async () => {
    mocks.grants = ["provider:list", "user:update", "log:read"];
    renderSettings();
    expect(await screen.findByText("the providers tab")).toBeInTheDocument();
    expect(tabs()).toEqual(["Providers"]);
  });

  it.each(["/settings/login", "/settings/supporter"])(
    "answers 404 at %s to a member, whatever it holds",
    async (at) => {
      mocks.grants = ["provider:list", "user:update", "role:update"];
      renderSettings(at);
      expect(await screen.findByText(NOT_FOUND)).toBeInTheDocument();
      expect(screen.queryByText(/^the \w+ tab$/)).not.toBeInTheDocument();
      expect(screen.queryByRole("tab")).not.toBeInTheDocument();
    },
  );

  /** A capability grants nothing beyond itself: another one of the
   * area opens no tab. */
  it.each(["/settings", "/settings/providers"])(
    "answers 404 at %s to a member without provider:list",
    async (at) => {
      mocks.grants = ["provider:read", "provider:create", "log:read"];
      renderSettings(at);
      expect(await screen.findByText(NOT_FOUND)).toBeInTheDocument();
      expect(screen.queryByText("the providers tab")).not.toBeInTheDocument();
    },
  );

  it("answers 404 at a tab it does not have", async () => {
    mocks.admin = true;
    renderSettings("/settings/users");
    expect(await screen.findByText(NOT_FOUND)).toBeInTheDocument();
  });

  it.each(["/settings", "/settings/providers"])(
    "waits at %s for the access rather than 404 while it loads",
    async (at) => {
      mocks.grants = undefined;
      renderSettings(at);
      await waitFor(() =>
        expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
      );
      await act(() => new Promise((resolve) => setTimeout(resolve, 50)));
      expect(screen.queryByText(NOT_FOUND)).not.toBeInTheDocument();
      expect(screen.queryByText("the providers tab")).not.toBeInTheDocument();
    },
  );
});
