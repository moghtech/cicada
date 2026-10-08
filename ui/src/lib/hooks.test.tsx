import {
  focusManager,
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fakeLoginTokens } from "@/test/login-tokens";
import {
  errorTrace,
  forbiddenMessage,
  loginTokens,
  requestErrorBody,
  requestErrorMessage,
  useAccounts,
  useEndSessionOnRefusal,
  useNodeAncestors,
  useRead,
  useResetOnUserChange,
  useSendableJwt,
  useUser,
  useWriteAny,
} from "./hooks";
import { CICADA_BASE_URL } from "./base-url";
import { sendableJwt, TRUSTED_FOR_MS } from "./session";

const mocks = vi.hoisted(() => ({
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  getUser: vi.fn<() => Promise<unknown>>(),
  CicadaClient: vi.fn(),
  /** What the mocked auth client exposes as `LOGIN_TOKENS`. */
  tokens: undefined as ReturnType<typeof fakeLoginTokens> | undefined,
}));

vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));
vi.mock("mogh_auth_client", () => ({
  get LOGIN_TOKENS() {
    return mocks.tokens;
  },
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  mocks.CicadaClient.mockImplementation(() => ({
    write: mocks.write,
    read: mocks.read,
    getUser: mocks.getUser,
  }));
  return { ...actual, CicadaClient: mocks.CicadaClient };
});

beforeEach(() => {
  vi.spyOn(console, "log").mockImplementation(() => {});
  mocks.tokens = fakeLoginTokens();
});
afterEach(() => {
  vi.clearAllMocks();
  vi.restoreAllMocks();
});

/** A fresh query client (no retries) and its provider. */
function queryWrapper() {
  const client = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
  return { client, wrapper };
}

/** The jwt the client of the `n`th request (0 based) was built with. */
function clientJwt(n: number) {
  return (mocks.CicadaClient.mock.calls[n][1] as { params: { jwt: string } })
    .params.jwt;
}

describe("loginTokens", () => {
  it("returns the auth client's tokens store", () => {
    expect(loginTokens()).toBe(mocks.tokens);
    expect(loginTokens().jwt()).toBe("test-jwt");
  });

  it("throws a clear error when the store is unset", () => {
    mocks.tokens = undefined;
    expect(() => loginTokens()).toThrow(
      "MoghAuth.LOGIN_TOKENS is unset: localStorage is unavailable.",
    );
  });
});

describe("errorTrace", () => {
  it("drops the causes a rate limited error already carries", () => {
    const error = "Invalid api key | You have 4 attempts remaining";
    expect(errorTrace(error, ["Invalid api key"])).toEqual([]);
    expect(
      requestErrorMessage(
        { result: { error, trace: ["Invalid api key"] } },
        "Failed.",
      ),
    ).toBe(error);
  });

  it("keeps the causes an error does not name", () => {
    expect(
      errorTrace("Failed to enumerate mapping", ["connection refused"]),
    ).toEqual(["connection refused"]);
    expect(errorTrace("Failed", undefined)).toEqual([]);
  });
});

describe("requestErrorMessage", () => {
  it("joins the error and its trace", () => {
    // A mapping failure names the mapping; the cause is in the trace.
    const e = {
      status: 500,
      result: {
        error: "Secret mapping 'vault' failed to enumerate",
        trace: ["error sending request", "connection refused"],
      },
    };
    expect(requestErrorMessage(e, "Failed.")).toBe(
      "Secret mapping 'vault' failed to enumerate | error sending request | connection refused",
    );
  });

  it("falls back without a server error", () => {
    expect(requestErrorMessage({ status: 502, result: {} }, "Failed.")).toBe(
      "Failed.",
    );
    expect(requestErrorMessage(new Error("boom"), "Failed.")).toBe("Failed.");
    expect(requestErrorMessage(undefined, "Failed.")).toBe("Failed.");
  });
});

describe("requestErrorBody", () => {
  it("keeps Core's error body", () => {
    expect(
      requestErrorBody({
        status: 400,
        result: { error: "Bad", trace: ["cause"] },
      }),
    ).toEqual({ error: "Bad", trace: ["cause"] });
  });

  it("drops what isn't the declared shape", () => {
    // A gateway's json error, passed on by the client as it is.
    expect(
      requestErrorBody({ status: 403, result: { error: { code: 403 } } }),
    ).toEqual({ error: undefined, trace: [] });
    expect(
      requestErrorBody({
        result: { error: "Bad", trace: ["cause", 7, "", null, "more"] },
      }),
    ).toEqual({ error: "Bad", trace: ["cause", "more"] });
    expect(
      requestErrorBody({ result: { error: "", trace: "not a list" } }),
    ).toEqual({ error: undefined, trace: [] });
    expect(requestErrorBody({ result: "<html>" })).toEqual({ trace: [] });
    expect(requestErrorBody(null)).toEqual({ trace: [] });
    expect(requestErrorBody("boom")).toEqual({ trace: [] });
  });

  it("gives the fallback message for a foreign error body", () => {
    expect(
      requestErrorMessage(
        { status: 502, result: { error: { code: 502 }, trace: {} } },
        "Failed.",
      ),
    ).toBe("Failed.");
  });
});

describe("useWriteAny", () => {
  function wrapper({ children }: { children: ReactNode }) {
    const client = new QueryClient({
      defaultOptions: {
        queries: { retry: false },
        mutations: { retry: false },
      },
    });
    return (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    );
  }

  it("sends the request type and params through the client's write", async () => {
    mocks.write.mockResolvedValue({ id: "fs-1", name: "restored" });
    const { result } = renderHook(() => useWriteAny(), { wrapper });

    let response: unknown;
    await act(async () => {
      response = await result.current.write("RestoreFilesystem", {
        id: "fs-1",
      });
    });

    expect(response).toEqual({ id: "fs-1", name: "restored" });
    expect(mocks.write).toHaveBeenCalledTimes(1);
    expect(mocks.write).toHaveBeenCalledWith("RestoreFilesystem", {
      id: "fs-1",
    });
    // The client is built from the app's base url and the stored jwt.
    expect(mocks.CicadaClient).toHaveBeenCalledWith(CICADA_BASE_URL, {
      type: "jwt",
      params: { jwt: "test-jwt" },
    });
    expect(notifications.show).not.toHaveBeenCalled();
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
  });

  it("keeps the write identity stable across renders", () => {
    const { result, rerender } = renderHook(() => useWriteAny(), { wrapper });
    const first = result.current.write;
    rerender();
    expect(result.current.write).toBe(first);
  });

  it("notifies the failing request type and rejects the caller", async () => {
    const error = {
      result: { error: "key provider inactive", trace: ["unwrap failed"] },
    };
    mocks.write.mockRejectedValue(error);
    const onError = vi.fn();
    const { result } = renderHook(() => useWriteAny({ onError }), { wrapper });

    await act(async () => {
      await expect(
        result.current.write("RestoreEncryptionKey", { id: "k" }),
      ).rejects.toBe(error);
    });

    expect(notifications.show).toHaveBeenCalledTimes(1);
    expect(notifications.show).toHaveBeenCalledWith({
      title: "Write request RestoreEncryptionKey failed",
      message:
        "Key provider inactive | Unwrap failed | See console for details",
      color: "red",
    });
    // The caller's onError extends the notification rather than
    // replacing it, and sees the request as its variables.
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0]).toBe(error);
    expect(onError.mock.calls[0][1]).toEqual({
      type: "RestoreEncryptionKey",
      params: { id: "k" },
    });
    expect(console.log).toHaveBeenCalledWith("Write error:", error);
  });

  it("notifies a foreign error body without throwing", async () => {
    // eg. a proxy's `{ "error": { "code": 403 } }`.
    const error = { status: 403, result: { error: { code: 403 }, trace: 1 } };
    mocks.write.mockRejectedValue(error);
    const onError = vi.fn();
    const { result } = renderHook(() => useWriteAny({ onError }), { wrapper });
    await act(async () => {
      await expect(
        result.current.write("DeleteSecret", { id: "s" }),
      ).rejects.toBe(error);
    });
    expect(notifications.show).toHaveBeenCalledWith({
      title: "Write request DeleteSecret failed",
      message: "Unknown error. See console. | See console for details",
      color: "red",
    });
    // Still reaches the caller's own handler.
    expect(onError).toHaveBeenCalledTimes(1);
  });

  it("falls back to a generic message without a server error", async () => {
    mocks.write.mockRejectedValue(new Error("network"));
    const { result } = renderHook(() => useWriteAny(), { wrapper });
    await act(async () => {
      await expect(
        result.current.write("DeleteSecret", { id: "s" }),
      ).rejects.toThrow("network");
    });
    expect(notifications.show).toHaveBeenCalledWith({
      title: "Write request DeleteSecret failed",
      message: "Unknown error. See console. | See console for details",
      color: "red",
    });
  });
});

describe("forbiddenMessage", () => {
  it("keeps the message of a 403", () => {
    expect(
      forbiddenMessage({
        status: 403,
        result: { error: "Only a super admin can", trace: ["cause"] },
      }),
    ).toBe("Only a super admin can | cause");
  });

  it("ignores any other failure", () => {
    expect(
      forbiddenMessage({ status: 400, result: { error: "Bad" } }),
    ).toBeUndefined();
    expect(forbiddenMessage(new Error("network"))).toBeUndefined();
    expect(forbiddenMessage(undefined)).toBeUndefined();
  });
});

describe("useSendableJwt", () => {
  it("follows the store, also a sign out in another tab", () => {
    const { result } = renderHook(() => useSendableJwt());
    expect(result.current).toBe("test-jwt");
    act(() => mocks.tokens!.set(""));
    expect(result.current).toBe("");
    act(() => mocks.tokens!.set("next-jwt"));
    expect(result.current).toBe("next-jwt");
  });

  it("drops the token once Core refused it, on any request", async () => {
    mocks.tokens = fakeLoginTokens("dropped-jwt");
    mocks.read.mockRejectedValueOnce({ status: 401, result: {} });
    const { wrapper } = queryWrapper();
    const { result } = renderHook(
      () => ({ jwt: useSendableJwt(), read: useRead("GetCoreInfo", {}) }),
      { wrapper },
    );
    expect(result.current.jwt).toBe("dropped-jwt");
    await waitFor(() => expect(result.current.jwt).toBe(""));
  });
});

describe("useAccounts", () => {
  it("follows sign ins and outs, with a stable list in between", () => {
    const { result, rerender } = renderHook(() => useAccounts());
    const first = result.current;
    expect(first).toEqual([{ user_id: "test-user", jwt: "test-jwt" }]);
    rerender();
    expect(result.current).toBe(first);
    act(() => mocks.tokens!.set("other-jwt", "other-user"));
    expect(result.current).toEqual([
      { user_id: "other-user", jwt: "other-jwt" },
    ]);
    act(() => mocks.tokens!.set(""));
    expect(result.current).toEqual([]);
  });
});

describe("useUser", () => {
  it("doesn't send a token Core refused again, but sends the next one", async () => {
    mocks.tokens = fakeLoginTokens("refused-jwt");
    mocks.getUser.mockRejectedValueOnce({
      status: 401,
      result: { error: "Invalid client credentials" },
    });
    const { client, wrapper } = queryWrapper();
    const { result } = renderHook(() => useUser(), { wrapper });

    await waitFor(() => expect(result.current.error).toBeTruthy());
    expect(mocks.getUser).toHaveBeenCalledTimes(1);
    expect(clientJwt(0)).toBe("refused-jwt");
    expect(sendableJwt("refused-jwt")).toBe(false);

    // Disabled: invalidating (like the 30s refetch) sends nothing.
    await act(() => client.invalidateQueries({ queryKey: ["GetUser"] }));
    expect(mocks.getUser).toHaveBeenCalledTimes(1);

    // A login gives a new token, which is sent.
    mocks.getUser.mockResolvedValueOnce({ id: "u", enabled: true });
    act(() => mocks.tokens!.set("fresh-jwt"));
    await waitFor(() => expect(result.current.data).toBeTruthy());
    expect(mocks.getUser).toHaveBeenCalledTimes(2);
    expect(clientJwt(1)).toBe("fresh-jwt");
  });

  it("sends the token again after a failure which isn't auth", async () => {
    mocks.tokens = fakeLoginTokens("unlucky-jwt");
    mocks.getUser.mockRejectedValueOnce({ status: 500, result: {} });
    const { wrapper } = queryWrapper();
    const { result } = renderHook(() => useUser(), { wrapper });
    await waitFor(() => expect(result.current.error).toBeTruthy());
    expect(sendableJwt("unlucky-jwt")).toBe(true);
  });
});

describe("useRead", () => {
  it("stops reading once signed out in another tab", async () => {
    mocks.read.mockResolvedValue({ title: "Cicada" });
    const { client, wrapper } = queryWrapper();
    const { result } = renderHook(() => useRead("GetCoreInfo", {}), {
      wrapper,
    });
    await waitFor(() => expect(result.current.data).toBeTruthy());
    expect(mocks.read).toHaveBeenCalledTimes(1);

    act(() => mocks.tokens!.set(""));
    await act(() => client.invalidateQueries({ queryKey: ["GetCoreInfo"] }));
    expect(mocks.read).toHaveBeenCalledTimes(1);
  });
});

describe("useEndSessionOnRefusal", () => {
  /** A page's requests: the user, read by several components, and
   * the page's own reads. */
  function usePage() {
    useEndSessionOnRefusal();
    const users = [useUser(), useUser(), useUser()];
    const reads = [
      useRead("GetCoreInfo", {}),
      useRead("GetVersion", {}),
      useRead("ListFilesystems", {}),
      useRead("ListEnvironments", {}),
      useRead("ListEncryptionKeys", {}),
      useRead("ListLogs", {}),
    ];
    return { user: users[0], reads };
  }

  /** The tab comes back to the front: every active query refetches. */
  async function refocus() {
    await act(async () => {
      focusManager.setFocused(false);
      focusManager.setFocused(true);
    });
  }

  afterEach(() => focusManager.setFocused(undefined));

  it("sends one request of the burst an expired session meets, then none", async () => {
    mocks.tokens = fakeLoginTokens("expiring-jwt");
    mocks.getUser.mockResolvedValue({ id: "u", enabled: true });
    mocks.read.mockResolvedValue([]);
    const { client, wrapper } = queryWrapper();
    const reset = vi.spyOn(client, "resetQueries");
    const { result } = renderHook(() => usePage(), { wrapper });
    await waitFor(() => {
      expect(result.current.user.data).toBeTruthy();
      for (const read of result.current.reads) expect(read.data).toBeTruthy();
    });

    // The token expires while the tab is in the background.
    const refused = { status: 401, result: { error: "Invalid token" } };
    mocks.getUser.mockReset().mockRejectedValue(refused);
    mocks.read.mockReset().mockRejectedValue(refused);
    const now = performance.now();
    vi.spyOn(performance, "now").mockReturnValue(now + TRUSTED_FOR_MS);

    await refocus();
    await waitFor(() => expect(result.current.user.data).toBeUndefined());
    expect(mocks.getUser.mock.calls.length + mocks.read.mock.calls.length).toBe(
      1,
    );
    expect(sendableJwt("expiring-jwt")).toBe(false);
    // One owner ends the session, however many use the user.
    expect(reset).toHaveBeenCalledTimes(1);

    await refocus();
    await act(() => client.invalidateQueries());
    expect(mocks.getUser.mock.calls.length + mocks.read.mock.calls.length).toBe(
      1,
    );
  });

  it("ends the session on a write's refusal too", async () => {
    mocks.tokens = fakeLoginTokens("write-refused-jwt");
    mocks.write.mockRejectedValueOnce({ status: 401, result: {} });
    const { wrapper } = queryWrapper();
    const { result } = renderHook(() => useWriteAny(), { wrapper });
    await act(() =>
      result.current.write("RestoreFilesystem", { id: "fs-1" }).catch(() => {}),
    );
    expect(sendableJwt("write-refused-jwt")).toBe(false);
  });
});

describe("useNodeAncestors", () => {
  it("walks up the parents, and again once a rename invalidates FindNode", async () => {
    let name = "apps";
    mocks.read.mockImplementation(async (_type, params) => {
      const { inode } = params as { inode: number };
      return inode === 3
        ? { inode: 3, name, parent: 2 }
        : { inode: 2, name: "config", parent: 1 };
    });
    const { client, wrapper } = queryWrapper();
    const node = { filesystem: "fs-1", inode: 4, parent: 3 } as never;
    const { result } = renderHook(() => useNodeAncestors(node), { wrapper });
    await waitFor(() =>
      expect(result.current.data).toEqual([
        { inode: 2, name: "config" },
        { inode: 3, name: "apps" },
      ]),
    );

    name = "services";
    // What the rename / move writes invalidate.
    await act(() => client.invalidateQueries({ queryKey: ["FindNode"] }));
    await waitFor(() =>
      expect(result.current.data?.[1]).toEqual({ inode: 3, name: "services" }),
    );
  });
});

describe("useResetOnUserChange", () => {
  function cache(client: QueryClient) {
    client.setQueryData(["GetSecretData", { id: "s" }], { data: "plain" });
    client
      .getMutationCache()
      .build(client, { mutationKey: ["UpdateSecretData"] });
  }

  it("drops the cached data and writes when the user signs out", () => {
    const { client, wrapper } = queryWrapper();
    cache(client);
    renderHook(() => useResetOnUserChange(), { wrapper });
    // Another tab signs the user out.
    act(() => mocks.tokens!.set(""));
    expect(client.getQueryData(["GetSecretData", { id: "s" }])).toBeUndefined();
    expect(client.getMutationCache().getAll()).toEqual([]);
  });

  it("drops them for another account, not for the same user's new token", () => {
    const { client, wrapper } = queryWrapper();
    cache(client);
    renderHook(() => useResetOnUserChange(), { wrapper });
    act(() => mocks.tokens!.set("renewed-jwt"));
    expect(client.getQueryData(["GetSecretData", { id: "s" }])).toEqual({
      data: "plain",
    });
    act(() => mocks.tokens!.set("other-jwt", "other-user"));
    expect(client.getQueryData(["GetSecretData", { id: "s" }])).toBeUndefined();
  });

  it("keeps the cache on the first sign in", () => {
    mocks.tokens = fakeLoginTokens("");
    const { client, wrapper } = queryWrapper();
    client.setQueryData(["GetLoginOptions"], { local: true });
    renderHook(() => useResetOnUserChange(), { wrapper });
    act(() => mocks.tokens!.set("first-jwt"));
    expect(client.getQueryData(["GetLoginOptions"])).toEqual({ local: true });
  });
});
