import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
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
import { RequireAccess, RequireAuth } from "./router";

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
  /** The users page behind `RequireAccess` (and the Login page behind
   * its admin gate), for a member whose `GetMyAccess` answers with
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
                <Route path="logins" element={<p>the login page</p>} />
              </Route>
              <Route element={<RequireAccess requires={{ area: "device" }} />}>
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

  /** The device listing takes any device capability: acting on a
   * device needs seeing it. */
  it("opens an area's page to a member holding any of its capabilities", async () => {
    renderUsers(
      "area-granted",
      [{ capability: "device:credential", all: false, ids: ["ops"] }],
      { at: "/devices" },
    );
    expect(await screen.findByText("the devices page")).toBeInTheDocument();
  });

  it("answers 404 on an area's page to a member holding none of them", async () => {
    renderUsers(
      "area-denied",
      [{ capability: "user:read", all: true, ids: [] }],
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
    renderUsers("admin-page-admin", [], { admin: true, at: "/logins" });
    expect(await screen.findByText("the login page")).toBeInTheDocument();
  });

  it("answers 404 on an admin page to a member, whatever it holds", async () => {
    // No capability grants an admin-only power.
    renderUsers(
      "admin-page-member",
      ["user:update", "policy:update", "role:update", "log:read"].map(
        (capability) => ({ capability, all: true, ids: [] }),
      ),
      { at: "/logins" },
    );
    expect(await screen.findByText("404: Page not found")).toBeInTheDocument();
    expect(screen.queryByText("the login page")).not.toBeInTheDocument();
  });
});
