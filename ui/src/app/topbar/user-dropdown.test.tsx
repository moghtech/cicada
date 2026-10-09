import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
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

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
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
