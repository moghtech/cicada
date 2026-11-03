import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import * as MoghAuth from "mogh_auth_client";
import type { fakeLoginTokens } from "@/test/login-tokens";
import UserDropdown from "./user-dropdown";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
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
        id: "test-user",
        username: "ada",
        avatar: "",
        enabled: true,
      }),
    }),
  };
});

/** The fake store of the `mogh_auth_client` mock. */
const tokens = () =>
  MoghAuth.LOGIN_TOKENS as unknown as ReturnType<typeof fakeLoginTokens>;

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  tokens().setOthers([]);
});

describe("UserDropdown", () => {
  it("is mogh_ui's account menu over Core's users", async () => {
    // The other accounts' rows are named by GetUsername.
    mocks.read.mockImplementation(async (type) =>
      type === "GetUsername" ? { username: "ada" } : undefined,
    );
    renderApp(<UserDropdown />);
    // This tab's user, from GetUser, names the button.
    fireEvent.click(await screen.findByRole("button", { name: /ada/ }));
    expect(await screen.findByText("Switch accounts")).toBeInTheDocument();
    expect(mocks.read).toHaveBeenCalledWith("GetUsername", {
      user_id: "test-user",
    });
    expect(screen.getByRole("button", { name: /Add/ })).toBeInTheDocument();
  });
});

describe("UserDropdown sign out", () => {
  it("removes every account's drafts on Log Out All", async () => {
    mocks.read.mockImplementation(async (type) =>
      type === "GetUsername" ? { username: "ada" } : undefined,
    );
    // jsdom has no navigation: the reload after the sign out is a no-op.
    vi.spyOn(console, "error").mockImplementation(() => {});
    localStorage.setItem(draftStorageKey("test-user", "policy:p1"), "{}");
    localStorage.setItem(draftStorageKey("other-user", "user:u1"), "{}");
    localStorage.setItem("create-policy-draft-v1", "{}");
    localStorage.setItem("data-table-users-table-v2", "[]");
    renderApp(<UserDropdown />);
    fireEvent.click(await screen.findByRole("button", { name: /ada/ }));
    fireEvent.click(
      await screen.findByRole("button", { name: "Log out accounts" }),
    );
    fireEvent.click(await screen.findByRole("button", { name: "Log Out All" }));
    expect(Object.keys(localStorage)).toEqual(["data-table-users-table-v2"]);
  });
});

describe("UserDropdown other accounts", () => {
  const other = { user_id: "other-user", jwt: "other-jwt" };
  beforeEach(() => {
    // Signed in again: the sign out test above signed the shared
    // fake store out.
    tokens().set("test-jwt");
    tokens().setOthers([other]);
  });
  /** GetUsername: this tab's user is named, the other account's token
   * is refused with `refusal`. */
  const naming = (refusal: unknown) =>
    mocks.read.mockImplementation(async (type, params) => {
      if (type !== "GetUsername") return undefined;
      if ((params as { user_id: string }).user_id === other.user_id) {
        throw refusal;
      }
      return { username: "ada" };
    });
  const openMenu = async () => {
    renderApp(<UserDropdown />);
    fireEvent.click(await screen.findByRole("button", { name: /ada/ }));
    await screen.findByText("Switch accounts");
  };
  const accountIds = () =>
    tokens()
      .accounts()
      .map((account) => account.user_id);

  it("signs an account out of the store when Core refuses its token", async () => {
    // Core's own 401: a session which is over, in every tab.
    naming({
      status: 401,
      result: { error: "Invalid client credentials", trace: [] },
      server: true,
    });
    await openMenu();
    await waitFor(() => expect(accountIds()).toEqual(["test-user"]));
    expect(mocks.read).toHaveBeenCalledWith("GetUsername", {
      user_id: other.user_id,
    });
    // This tab's own session is untouched.
    expect(tokens().sendableJwt()).toBe("test-jwt");
  });

  it("keeps an account a proxy refused, shown by its id", async () => {
    // A 401 which isn't Core's answer says nothing about the token.
    naming({ status: 401, result: { error: "Unauthorized", trace: [] } });
    await openMenu();
    expect(await screen.findByText(other.user_id)).toBeInTheDocument();
    expect(accountIds()).toEqual(["test-user", other.user_id]);
  });

  it("shows the stored id while Core is rate limited", async () => {
    naming({
      status: 429,
      result: { error: "Too many attempts | Try again in 6s", trace: [] },
      server: true,
    });
    await openMenu();
    expect(await screen.findByText(other.user_id)).toBeInTheDocument();
    expect(accountIds()).toEqual(["test-user", other.user_id]);
  });
});
