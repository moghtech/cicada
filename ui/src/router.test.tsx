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
import { RequireAuth } from "./router";

const mocks = vi.hoisted(() => ({
  getUser: vi.fn<() => Promise<unknown>>(),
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
  return { ...actual, CicadaClient: () => ({ getUser: mocks.getUser }) };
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
