import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import { Suspense } from "react";
import { MemoryRouter, Outlet, Route, Routes } from "react-router-dom";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { fakeLoginTokens } from "@/test/login-tokens";
import { installDomShims } from "@/test/render";
import { RequireAccess, RequireAuth, Router } from "./router";

const mocks = vi.hoisted(() => ({
  getUser: vi.fn<() => Promise<unknown>>(),
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  tokens: undefined as ReturnType<typeof fakeLoginTokens> | undefined,
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  get LOGIN_TOKENS() {
    return mocks.tokens;
  },
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({ getUser: mocks.getUser, read: mocks.read }),
  };
});

// The app's shell (topbar, sidebar) and the content list pages have
// reads of their own: the routes around them are what count here.
vi.mock("@/app", () => ({
  App: () => (
    <Suspense fallback={null}>
      <Outlet />
    </Suspense>
  ),
}));
vi.mock("@/pages/environments/environments", () => ({
  default: () => <p>the environments page</p>,
}));
vi.mock("@/pages/filesystems/filesystems", () => ({
  default: () => <p>the filesystems page</p>,
}));
vi.mock("@/pages/encryption/keys", () => ({
  default: () => <p>the encryption keys page</p>,
}));

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

/** The app's routes around `RequireAuth`, at `/` (the session is
 * module state: every test signs in with its own token). */
function renderApp(jwt: string) {
  mocks.tokens = fakeLoginTokens(jwt);
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <MantineProvider env="test">
        <MemoryRouter initialEntries={["/"]}>
          <Routes>
            <Route path="login" element={<p>login page</p>} />
            <Route element={<RequireAuth />}>
              <Route path="/" element={<p>the app</p>} />
            </Route>
          </Routes>
        </MemoryRouter>
      </MantineProvider>
    </QueryClientProvider>,
  );
  return client;
}

describe("RequireAuth", () => {
  beforeEach(() => {
    vi.spyOn(console, "log").mockImplementation(() => {});
  });

  it.each([
    [1, "Failed to fetch"],
    [429, "Too many attempts | Try again in 15s"],
    [502, "Request failed with status 502"],
    // An auth gateway in front of Core (no `server` mark): its 401
    // says nothing of Core's session.
    [401, "Request failed with status 401"],
  ])(
    "retries rather than signing out while Core answers %i",
    async (status, error) => {
      mocks.getUser.mockRejectedValue({ status, result: { error } });
      renderApp(`unreachable-${status}`);
      expect(
        await screen.findByText("Core is unreachable, retrying..."),
      ).toBeInTheDocument();
      expect(screen.getByText(error)).toBeInTheDocument();
      expect(screen.queryByText("login page")).not.toBeInTheDocument();
    },
  );

  it.each([401, 403])(
    "signs out when Core refuses the token (%i)",
    async (status) => {
      // Core's own answer (`server`), as the client rejects with it.
      mocks.getUser.mockRejectedValue({
        status,
        result: { error: "Invalid", trace: [] },
        server: true,
      });
      renderApp(`refused-${status}`);
      expect(await screen.findByText("login page")).toBeInTheDocument();
    },
  );

  it("keeps the page when refreshing the signed in user fails", async () => {
    mocks.getUser.mockResolvedValueOnce({ id: "u", enabled: true });
    const client = renderApp("blip-jwt");
    expect(await screen.findByText("the app")).toBeInTheDocument();

    mocks.getUser.mockRejectedValue({ status: 502, result: {} });
    await act(() => client.refetchQueries({ queryKey: ["GetUser"] }));
    expect(mocks.getUser).toHaveBeenCalledTimes(2);
    expect(client.getQueryState(["GetUser"])?.status).toBe("error");
    // The query's observers are notified on a timer.
    await act(() => new Promise((resolve) => setTimeout(resolve, 10)));
    expect(screen.getByText("the app")).toBeInTheDocument();
    expect(screen.queryByText("login page")).not.toBeInTheDocument();
  });
});

describe("RequireAccess", () => {
  /** The users page behind `RequireAccess` (and a page behind the
   * admin gate), for a member whose `GetMyAccess` answers with
   * `access` (never, while unset), or an admin. */
  function renderUsers(
    jwt: string,
    access?: { capability: string; all: boolean; ids: string[] }[],
    { admin = false, at = "/users" } = {},
  ) {
    mocks.tokens = fakeLoginTokens(jwt);
    mocks.getUser.mockResolvedValue({ id: "u", enabled: true, admin });
    mocks.read.mockImplementation(async (type) => {
      if (type !== "GetMyAccess") throw new Error(`unexpected read ${type}`);
      if (!access) return new Promise(() => {});
      return { admin, grants: access };
    });
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <MantineProvider env="test">
          <MemoryRouter initialEntries={[at]}>
            <Routes>
              <Route element={<RequireAccess requires="user:read" />}>
                <Route path="users" element={<p>the users page</p>} />
              </Route>
              <Route element={<RequireAccess requires="admin" />}>
                <Route path="admins" element={<p>the admin page</p>} />
              </Route>
              <Route element={<RequireAccess requires="device:list" />}>
                <Route path="devices" element={<p>the devices page</p>} />
              </Route>
            </Routes>
          </MemoryRouter>
        </MantineProvider>
      </QueryClientProvider>,
    );
  }

  it("opens a page to a member holding its listing's capability", async () => {
    renderUsers("access-granted", [
      { capability: "user:read", all: false, ids: ["ops"] },
    ]);
    expect(await screen.findByText("the users page")).toBeInTheDocument();
  });

  /** The device listing takes `device:list`, held on some groups
   * or on every one. */
  it("opens the devices page to a member holding device:list", async () => {
    renderUsers(
      "list-granted",
      [{ capability: "device:list", all: false, ids: ["ops"] }],
      { at: "/devices" },
    );
    expect(await screen.findByText("the devices page")).toBeInTheDocument();
  });

  it("answers 404 on the devices page to a member without device:list", async () => {
    renderUsers(
      "list-denied",
      [{ capability: "device:credential", all: false, ids: ["ops"] }],
      { at: "/devices" },
    );
    expect(await screen.findByText("404: Page not found")).toBeInTheDocument();
    expect(screen.queryByText("the devices page")).not.toBeInTheDocument();
  });

  it("answers 404 to a member without it", async () => {
    renderUsers("access-denied", [
      { capability: "log:read", all: true, ids: [] },
    ]);
    expect(await screen.findByText("404: Page not found")).toBeInTheDocument();
    expect(screen.queryByText("the users page")).not.toBeInTheDocument();
  });

  it("waits for the access rather than 404 while it loads", async () => {
    renderUsers("access-pending");
    await act(() => new Promise((resolve) => setTimeout(resolve, 50)));
    expect(screen.queryByText("404: Page not found")).not.toBeInTheDocument();
    expect(screen.queryByText("the users page")).not.toBeInTheDocument();
  });

  it("opens an admin page to an admin", async () => {
    renderUsers("admin-page-admin", [], { admin: true, at: "/admins" });
    expect(await screen.findByText("the admin page")).toBeInTheDocument();
  });

  it("answers 404 on an admin page to a member, whatever it holds", async () => {
    // No capability grants an admin-only power.
    renderUsers(
      "admin-page-member",
      ["user:update", "policy:update", "role:update", "log:read"].map(
        (capability) => ({ capability, all: true, ids: [] }),
      ),
      { at: "/admins" },
    );
    expect(await screen.findByText("404: Page not found")).toBeInTheDocument();
    expect(screen.queryByText("the admin page")).not.toBeInTheDocument();
  });
});

describe("Router", () => {
  /** The app's own routes at `at`, for a member whose `GetMyAccess`
   * answers with the global `grants`. */
  function renderRoutes(jwt: string, at: string, grants: string[]) {
    mocks.tokens = fakeLoginTokens(jwt);
    mocks.getUser.mockResolvedValue({ id: "u", enabled: true, admin: false });
    mocks.read.mockImplementation(async (type) => {
      if (type !== "GetMyAccess") throw new Error(`unexpected read ${type}`);
      return {
        admin: false,
        grants: grants.map((capability) => ({
          capability,
          all: true,
          ids: [],
        })),
      };
    });
    window.history.replaceState(null, "", at);
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <MantineProvider env="test">
          <Router />
        </MantineProvider>
      </QueryClientProvider>,
    );
  }
  afterEach(() => window.history.replaceState(null, "", "/"));

  /** The content pages are gated like the access pages: the base
   * role holds none of their listings. */
  it.each([
    ["/environments", "environment:list", "the environments page"],
    ["/filesystems", "filesystem:list", "the filesystems page"],
    ["/encryption-keys", "encryption_key:list", "the encryption keys page"],
  ])("opens %s to a member holding %s", async (at, capability, page) => {
    renderRoutes(`content-granted-${capability}`, at, [capability]);
    expect(await screen.findByText(page)).toBeInTheDocument();
  });

  it.each([
    ["/environments", "secret:read", "the environments page"],
    ["/filesystems", "file:read", "the filesystems page"],
    ["/encryption-keys", "encryption_key:read", "the encryption keys page"],
  ])(
    "answers 404 on %s to a member holding %s alone",
    async (at, capability, page) => {
      renderRoutes(`content-denied-${capability}`, at, [capability]);
      expect(
        await screen.findByText("404: Page not found"),
      ).toBeInTheDocument();
      expect(screen.queryByText(page)).not.toBeInTheDocument();
    },
  );
});
