import { installDomShims, renderApp } from "@/test/render";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { spotlight } from "@mantine/spotlight";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import OmniSearch, { OmniSearchSpotlight } from ".";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: true,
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
      getUser: async () => ({
        id: "admin",
        admin: mocks.admin,
        enabled: true,
      }),
    }),
  };
});

beforeAll(installDomShims);
afterEach(() => {
  vi.useRealTimers();
  act(() => spotlight.close());
  vi.clearAllMocks();
  mocks.admin = true;
});

/** Closes the search, runs the close transition (whose end clears
 * the query, if set to), and opens it again. */
async function closeAndReopen() {
  vi.useFakeTimers({
    toFake: [
      "setTimeout",
      "clearTimeout",
      "requestAnimationFrame",
      "cancelAnimationFrame",
    ],
  });
  act(() => spotlight.close());
  act(() => {
    vi.advanceTimersByTime(1000);
  });
  vi.useRealTimers();
  act(() => spotlight.open());
  return screen.findByPlaceholderText("search...");
}

/** The hint for a query the server would not search. */
const TOO_SHORT = "Type at least 3 letters or digits in a row to search.";

describe("OmniSearch", () => {
  it("opens no search of its own, however many buttons the topbar shows", async () => {
    mocks.read.mockResolvedValue([]);
    renderApp(
      <>
        <OmniSearch />
        <OmniSearch />
      </>,
    );
    act(() => spotlight.open());
    expect(screen.queryAllByPlaceholderText("search...")).toHaveLength(0);
  });

  it("names the small screen's icon button", () => {
    renderApp(<OmniSearch />);
    // The icon-only button (below lg) next to the labelled one.
    expect(
      screen.getByRole("button", { name: "Search", hidden: true }),
    ).toBeInTheDocument();
  });

  it("reads the filesystems only to name the files a search found", async () => {
    mocks.read.mockImplementation(async (type) =>
      type === "Search"
        ? {
            nodes: [
              {
                id: "node-1",
                name: "app.env",
                filesystem: "fs-1",
                inode: 2,
                kind: "File",
              },
            ],
          }
        : [{ id: "fs-1", name: "configs" }],
    );
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    await screen.findAllByPlaceholderText("search...");
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListFilesystems",
      expect.anything(),
    );

    fireEvent.change(screen.getByPlaceholderText("search..."), {
      target: { value: "app" },
    });
    expect(await screen.findByText("Filesystem: configs")).toBeInTheDocument();
    expect(mocks.read).toHaveBeenCalledWith("ListFilesystems", { limit: 0 });
  });

  it("names no filesystem it does not know (the listing loading or failed)", async () => {
    mocks.read.mockImplementation(async (type) => {
      if (type === "Search") {
        return {
          nodes: [
            {
              id: "node-1",
              name: "app.env",
              filesystem: "fs-1",
              inode: 2,
              kind: "File",
            },
          ],
        };
      }
      throw { status: 403, result: { error: "forbidden" } };
    });
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    fireEvent.change((await screen.findAllByPlaceholderText("search..."))[0], {
      target: { value: "app" },
    });
    expect(await screen.findByText("app.env")).toBeInTheDocument();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ListFilesystems", { limit: 0 }),
    );
    expect(screen.queryByText(/^Filesystem:/)).not.toBeInTheDocument();
  });

  it("shows at most seven results", async () => {
    mocks.read.mockImplementation(async (type) =>
      type === "Search"
        ? {
            secrets: Array.from({ length: 10 }, (_, i) => ({
              id: `secret-${i}`,
              name: `TOKEN_${i}`,
            })),
          }
        : [],
    );
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    fireEvent.change(await screen.findByPlaceholderText("search..."), {
      target: { value: "token_" },
    });
    await screen.findByText("TOKEN_0");
    expect(screen.getAllByText(/^TOKEN_\d$/)).toHaveLength(7);
  });

  it("lists the settings and their tabs for admins, as the sidebar does", async () => {
    mocks.read.mockResolvedValue([]);
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    const input = await screen.findByPlaceholderText("search...");
    fireEvent.change(input, { target: { value: "supp" } });
    expect(await screen.findByText("Supporter")).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "sett" } });
    expect(await screen.findByText("Settings")).toBeInTheDocument();
  });

  /** A settings tab shows to the clients who may open it: the
   * Providers tab takes provider:list, the others an admin. */
  it("lists a member the settings tabs it may open", async () => {
    mocks.admin = false;
    mocks.read.mockImplementation(async (type) =>
      type === "GetMyAccess"
        ? {
            admin: false,
            grants: [{ capability: "provider:list", all: false, ids: ["p1"] }],
          }
        : [],
    );
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    const input = await screen.findByPlaceholderText("search...");
    fireEvent.change(input, { target: { value: "providers" } });
    expect(await screen.findByText("Providers")).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "settings" } });
    expect(await screen.findByText("Settings")).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "login" } });
    await act(() => new Promise((resolve) => setTimeout(resolve, 300)));
    expect(screen.queryByText("Login")).not.toBeInTheDocument();
  });

  it("leaves the settings out for a member who may open none of their tabs", async () => {
    mocks.admin = false;
    mocks.read.mockImplementation(async (type) =>
      type === "GetMyAccess"
        ? {
            admin: false,
            grants: [
              { capability: "provider:read", all: true, ids: [] },
              { capability: "user:read", all: true, ids: [] },
            ],
          }
        : [],
    );
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    const input = await screen.findByPlaceholderText("search...");
    // The access is in once a page it opens shows.
    fireEvent.change(input, { target: { value: "users" } });
    expect(await screen.findByText("Users")).toBeInTheDocument();
    for (const query of ["settings", "providers"]) {
      fireEvent.change(input, { target: { value: query } });
      await act(() => new Promise((resolve) => setTimeout(resolve, 300)));
      expect(screen.queryByText(/^(Settings|Providers)$/)).toBeNull();
    }
  });

  /** The content pages show as the sidebar links do: each to its
   * listing's capability, held on one entity or on all. */
  it("lists a member the content pages its capabilities list", async () => {
    mocks.admin = false;
    mocks.read.mockImplementation(async (type) =>
      type === "GetMyAccess"
        ? {
            admin: false,
            grants: [
              { capability: "environment:list", all: false, ids: ["env_1"] },
              { capability: "filesystem:create", all: true, ids: [] },
            ],
          }
        : [],
    );
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    const input = await screen.findByPlaceholderText("search...");
    fireEvent.change(input, { target: { value: "environments" } });
    expect(await screen.findByText("Environments")).toBeInTheDocument();
    for (const query of ["filesystems", "encryption"]) {
      fireEvent.change(input, { target: { value: query } });
      await act(() => new Promise((resolve) => setTimeout(resolve, 300)));
      expect(screen.queryByText(/^(Filesystems|Encryption Keys)$/)).toBeNull();
    }
  });

  it("lists the Roles page to a member holding role:read", async () => {
    mocks.admin = false;
    mocks.read.mockImplementation(async (type) =>
      type === "GetMyAccess"
        ? {
            admin: false,
            grants: [{ capability: "role:read", all: true, ids: [] }],
          }
        : [],
    );
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    fireEvent.change(await screen.findByPlaceholderText("search..."), {
      target: { value: "roles" },
    });
    expect(await screen.findByText("Roles")).toBeInTheDocument();
  });

  /** The device listing takes device:list, as the sidebar link does:
   * on some groups is enough, another device capability is not. */
  it("lists the Devices page to a member holding device:list", async () => {
    mocks.admin = false;
    mocks.read.mockImplementation(async (type) =>
      type === "GetMyAccess"
        ? {
            admin: false,
            grants: [{ capability: "device:list", all: false, ids: ["ops"] }],
          }
        : [],
    );
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    fireEvent.change(await screen.findByPlaceholderText("search..."), {
      target: { value: "devices" },
    });
    expect(await screen.findByText("Devices")).toBeInTheDocument();
  });

  it("leaves the Devices page out for a member holding another device capability", async () => {
    mocks.admin = false;
    mocks.read.mockImplementation(async (type) =>
      type === "GetMyAccess"
        ? {
            admin: false,
            grants: [
              { capability: "device:command", all: false, ids: ["ops"] },
              { capability: "user:read", all: true, ids: [] },
            ],
          }
        : [],
    );
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    const input = await screen.findByPlaceholderText("search...");
    // The access is in once a page it opens shows.
    fireEvent.change(input, { target: { value: "users" } });
    expect(await screen.findByText("Users")).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "devices" } });
    await act(() => new Promise((resolve) => setTimeout(resolve, 300)));
    expect(screen.queryByText("Devices")).not.toBeInTheDocument();
  });

  /** The search takes `search:read`, each access page its listing's
   * capability: a member without them still finds the pages it may
   * open. */
  it("leaves the search to search:read, and the pages to their capabilities", async () => {
    mocks.admin = false;
    mocks.read.mockImplementation(async (type) =>
      type === "GetMyAccess"
        ? {
            admin: false,
            grants: [{ capability: "user:read", all: true, ids: [] }],
          }
        : [],
    );
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    const input = await screen.findByPlaceholderText("search...");
    fireEvent.change(input, { target: { value: "users" } });
    expect(await screen.findByText("Users")).toBeInTheDocument();
    expect(
      screen.getByText(/^Searching the resources takes search:read/),
    ).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "logs" } });
    await act(() => new Promise((resolve) => setTimeout(resolve, 300)));
    expect(screen.queryByText("Logs")).not.toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith("Search", expect.anything());
  });

  it("hints instead of searching a query without a 3 character term", async () => {
    mocks.read.mockResolvedValue([]);
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    const input = await screen.findByPlaceholderText("search...");
    // Core searches a term only by a run of 3 letters or digits:
    // punctuation alone, or split runs, find nothing.
    for (const value of ["ab", "ab cd", " a b ", "---", "a-b", "ab.cd"]) {
      fireEvent.change(input, { target: { value } });
      expect(await screen.findByText(TOO_SHORT)).toBeInTheDocument();
      // Past the debounce: still nothing sent.
      await act(() => new Promise((resolve) => setTimeout(resolve, 300)));
      expect(mocks.read).not.toHaveBeenCalledWith("Search", expect.anything());
    }
    // A term of 3 characters searches, its shorter neighbours along.
    fireEvent.change(input, { target: { value: "ab cde" } });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("Search", { keyword: "ab cde" }),
    );
    expect(screen.queryByText(TOO_SHORT)).not.toBeInTheDocument();
    // A run inside punctuation searches too.
    fireEvent.change(input, { target: { value: "--- db_password" } });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("Search", {
        keyword: "--- db_password",
      }),
    );
  });

  it("never sends more than Core's 256 characters", async () => {
    mocks.read.mockResolvedValue([]);
    renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    const input = await screen.findByPlaceholderText("search...");
    fireEvent.change(input, { target: { value: "é".repeat(300) } });
    expect(input).toHaveValue("é".repeat(256));
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("Search", {
        keyword: "é".repeat(256),
      }),
    );
  });

  it("clears the query on close unless switched off, remembering the choice", async () => {
    mocks.read.mockResolvedValue([]);
    const { unmount } = renderApp(<OmniSearchSpotlight />);
    act(() => spotlight.open());
    expect(
      await screen.findByRole("switch", { name: "Clear on close" }),
    ).toBeChecked();
    fireEvent.change(screen.getByPlaceholderText("search..."), {
      target: { value: "token" },
    });
    expect(await closeAndReopen()).toHaveValue("");

    fireEvent.click(screen.getByRole("switch", { name: "Clear on close" }));
    expect(localStorage.getItem("omnisearch.clearOnClose")).toBe("false");
    fireEvent.change(screen.getByPlaceholderText("search..."), {
      target: { value: "token" },
    });
    expect(await closeAndReopen()).toHaveValue("token");

    unmount();
    renderApp(<OmniSearchSpotlight />);
    expect(
      await screen.findByRole("switch", { name: "Clear on close" }),
    ).not.toBeChecked();
  });

  it("opens the one search", async () => {
    mocks.read.mockResolvedValue([]);
    renderApp(
      <>
        <OmniSearch />
        <OmniSearch />
        <OmniSearchSpotlight />
      </>,
    );
    act(() => spotlight.open());
    expect(await screen.findAllByPlaceholderText("search...")).toHaveLength(1);
    // The pages show once the admin is known.
    expect(await screen.findByText("Filesystems")).toBeInTheDocument();
  });
});
