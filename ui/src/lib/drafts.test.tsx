import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fakeLoginTokens } from "@/test/login-tokens";
import {
  draftStorageKey,
  purgeDrafts,
  purgeLegacyDrafts,
  useDraft,
} from "./drafts";

const mocks = vi.hoisted(() => ({
  /** What the mocked auth client exposes as `LOGIN_TOKENS`. */
  tokens: undefined as ReturnType<typeof fakeLoginTokens> | undefined,
  /** The signed in accounts `purgeDrafts` sees, when set. */
  accounts: undefined as string[] | undefined,
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  get LOGIN_TOKENS() {
    const tokens = mocks.tokens!;
    return mocks.accounts
      ? {
          ...tokens,
          accounts: () =>
            mocks.accounts!.map((user_id) => ({ user_id, jwt: user_id })),
        }
      : tokens;
  },
}));

beforeEach(() => {
  mocks.tokens = fakeLoginTokens("ada-jwt");
  // Ada is signed in.
  act(() => mocks.tokens!.set("ada-jwt", "ada"));
  mocks.accounts = undefined;
});
afterEach(() => localStorage.clear());

const stored = (user: string, name: string) =>
  localStorage.getItem(draftStorageKey(user, name));

describe("useDraft", () => {
  it("keeps a draft for the signed in user only", () => {
    const { result } = renderHook(() =>
      useDraft("create-policy-draft-v1", { name: "" }),
    );
    act(() => result.current[1]({ name: "ops-write" }));
    expect(result.current[0]).toEqual({ name: "ops-write" });
    expect(JSON.parse(stored("ada", "create-policy-draft-v1")!)).toEqual({
      name: "ops-write",
    });

    // Another account of the browser doesn't see it...
    act(() => mocks.tokens!.set("bob-jwt", "bob"));
    expect(result.current[0]).toEqual({ name: "" });
    act(() => result.current[1]((draft) => ({ ...draft, name: "bob's" })));
    expect(JSON.parse(stored("bob", "create-policy-draft-v1")!)).toEqual({
      name: "bob's",
    });
    // ...and the first one finds hers again.
    act(() => mocks.tokens!.set("ada-jwt", "ada"));
    expect(result.current[0]).toEqual({ name: "ops-write" });
  });

  it("stores no empty draft", () => {
    const { result } = renderHook(() => useDraft("policy:p1", {}));
    act(() => result.current[1]({ enabled: false }));
    expect(stored("ada", "policy:p1")).not.toBeNull();
    act(() => result.current[1]({}));
    expect(stored("ada", "policy:p1")).toBeNull();
    expect(result.current[0]).toEqual({});
  });

  it("neither stores nor removes a draft set to what it holds", () => {
    // A form stripping a secret typed into it sets the same draft on
    // each keystroke: nothing to write, nobody to notify.
    const { result } = renderHook(() => useDraft("policy:p1", {}));
    act(() => result.current[1]({ enabled: false }));
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    const removeItem = vi.spyOn(Storage.prototype, "removeItem");
    try {
      act(() => result.current[1]({ enabled: false }));
      expect(setItem).not.toHaveBeenCalled();
      act(() => result.current[1]({}));
      expect(removeItem).toHaveBeenCalledTimes(1);
      act(() => result.current[1]({}));
      expect(removeItem).toHaveBeenCalledTimes(1);
    } finally {
      setItem.mockRestore();
      removeItem.mockRestore();
    }
  });

  it("stores nothing until the entity is known", () => {
    const { result, rerender } = renderHook(
      ({ name }: { name: string | undefined }) => useDraft(name, {}),
      { initialProps: { name: undefined as string | undefined } },
    );
    act(() => result.current[1]({ admin: true }));
    expect(Object.keys(localStorage)).toEqual([]);
    rerender({ name: "user:u1" });
    expect(result.current[0]).toEqual({});
  });

  it("follows a change made in another tab", () => {
    const { result } = renderHook(() => useDraft("device:d1", {}));
    act(() => {
      localStorage.setItem(
        draftStorageKey("ada", "device:d1"),
        JSON.stringify({ groups: ["ops"] }),
      );
      window.dispatchEvent(
        new StorageEvent("storage", {
          key: draftStorageKey("ada", "device:d1"),
        }),
      );
    });
    expect(result.current[0]).toEqual({ groups: ["ops"] });
  });
});

describe("purgeDrafts", () => {
  function seed() {
    for (const user of ["ada", "bob"]) {
      localStorage.setItem(draftStorageKey(user, "policy:p1"), "{}");
      localStorage.setItem(draftStorageKey(user, "create-x-draft-v1"), "{}");
    }
    localStorage.setItem("data-table-users-table-v2", "[]");
  }

  it("removes the drafts of the account signed out, while others stay", () => {
    seed();
    mocks.accounts = ["bob"];
    purgeDrafts(["ada"]);
    expect(stored("ada", "policy:p1")).toBeNull();
    expect(stored("ada", "create-x-draft-v1")).toBeNull();
    expect(stored("bob", "policy:p1")).not.toBeNull();
    // Not a draft.
    expect(localStorage.getItem("data-table-users-table-v2")).toBe("[]");
  });

  it("removes every account's once none is signed in (Log Out All)", () => {
    seed();
    localStorage.setItem(draftStorageKey("carol", "user:u1"), "{}");
    mocks.accounts = [];
    purgeDrafts(["ada", "bob"]);
    expect(
      Object.keys(localStorage).filter((key) =>
        key.startsWith("cicada-draft:"),
      ),
    ).toEqual([]);
    expect(localStorage.getItem("data-table-users-table-v2")).toBe("[]");
  });

  it("removes the drafts older versions kept for every account", () => {
    const legacy = [
      "create-policy-draft-v1",
      "create-encryption-key-draft-v4-kp_1",
      "policy_1-update-v1",
      "node-n_1-config-v1",
      "filesystem-fs_1-config-v1",
      "node-n_1-environments-v1",
      "secret_1-edit-v1",
    ];
    for (const key of legacy) localStorage.setItem(key, "{}");
    localStorage.setItem("u1-notifications-seen-v1", "x");
    localStorage.setItem("omnisearch.clearOnClose", "true");
    purgeLegacyDrafts();
    expect(Object.keys(localStorage).sort()).toEqual([
      "omnisearch.clearOnClose",
      "u1-notifications-seen-v1",
    ]);
  });
});
