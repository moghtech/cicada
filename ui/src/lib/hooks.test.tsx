import {
  focusManager,
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import type { ReactNode } from "react";
import type { Types } from "cicada_client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fakeLoginTokens } from "@/test/login-tokens";
import {
  awaitsKeyInitialization,
  errorTrace,
  forbiddenMessage,
  requestErrorBody,
  requestErrorMessage,
  useEndSessionOnRefusal,
  useNodeAncestors,
  useRead,
  useSelectorSearch,
  useSendableJwt,
  useUser,
  useWrite,
  useWriteAny,
  waitingParts,
} from "./hooks";
import { newQueryClient } from "./query-client";
// The account hooks are mogh_ui's now: still checked against the
// app's store here, as the app relies on them.
import {
  setOnReauthenticationRequired,
  useAccounts,
  useResetOnUserChange,
} from "mogh_ui";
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
vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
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
    // Settled, the write is forgotten: its params and response don't
    // stay in the mutation (C8-2).
    await waitFor(() => expect(result.current.isIdle).toBe(true));
    expect(result.current.data).toBeUndefined();
    expect(result.current.variables).toBeUndefined();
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
    // mogh_ui's message (it doubled the console pointer before).
    expect(notifications.show).toHaveBeenCalledWith({
      title: "Write request DeleteSecret failed",
      message: "Unknown error | See console for details",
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
      message: "Unknown error | See console for details",
      color: "red",
    });
  });

  it("trims the error and its causes, as mogh_ui's requests notify", async () => {
    mocks.write.mockRejectedValue({
      result: { error: " no such key ", trace: ["", " key 'k' missing "] },
    });
    const { result } = renderHook(() => useWriteAny(), { wrapper });
    await act(async () => {
      await result.current.write("DeleteSecret", { id: "s" }).catch(() => {});
    });
    expect(notifications.show).toHaveBeenCalledWith({
      title: "Write request DeleteSecret failed",
      message: "No such key | Key 'k' missing | See console for details",
      color: "red",
    });
  });
});

describe("forbiddenMessage", () => {
  it("keeps the message of a 403", () => {
    expect(
      forbiddenMessage({
        status: 403,
        result: { error: "Only an admin can", trace: ["cause"] },
      }),
    ).toBe("Only an admin can | cause");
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
    mocks.read.mockRejectedValueOnce({ status: 401, result: {}, server: true });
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
      result: { error: "Invalid client credentials", trace: [] },
      server: true,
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

  it("refuses the token on Core's 401 only, not a proxy's", async () => {
    // An auth gateway in front of Core: its 401 says nothing about
    // the token (no `server` mark, see MoghAuth.isTokenRefusal).
    mocks.tokens = fakeLoginTokens("gateway-jwt");
    mocks.getUser.mockRejectedValueOnce({
      status: 401,
      result: { error: "Request failed with status 401", trace: [] },
    });
    const { wrapper } = queryWrapper();
    const { result } = renderHook(() => useUser(), { wrapper });
    await waitFor(() => expect(result.current.error).toBeTruthy());
    expect(sendableJwt("gateway-jwt")).toBe(true);
    expect(mocks.tokens.isRefused("gateway-jwt")).toBe(false);
  });

  it("stops on a refusal another user of the store saw", async () => {
    // mogh_ui's queries (the auth api, the supporter) latch on the
    // same store: their refusal stops the app's requests too.
    mocks.tokens = fakeLoginTokens("shared-jwt");
    mocks.getUser.mockResolvedValue({ id: "u", enabled: true });
    const { client, wrapper } = queryWrapper();
    const { result } = renderHook(
      () => ({ jwt: useSendableJwt(), user: useUser() }),
      { wrapper },
    );
    await waitFor(() => expect(result.current.user.data).toBeTruthy());
    act(() => mocks.tokens!.refuse("shared-jwt"));
    expect(result.current.jwt).toBe("");
    expect(sendableJwt("shared-jwt")).toBe(false);
    await act(() => client.invalidateQueries({ queryKey: ["GetUser"] }));
    expect(mocks.getUser).toHaveBeenCalledTimes(1);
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
    const refused = {
      status: 401,
      result: { error: "Invalid token", trace: [] },
      server: true,
    };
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
    mocks.write.mockRejectedValueOnce({
      status: 401,
      result: {},
      server: true,
    });
    const { wrapper } = queryWrapper();
    const { result } = renderHook(() => useWriteAny(), { wrapper });
    await act(() =>
      result.current.write("RestoreFilesystem", { id: "fs-1" }).catch(() => {}),
    );
    expect(sendableJwt("write-refused-jwt")).toBe(false);
  });
});

describe("useSelectorSearch", () => {
  it("sends Core's first 10 terms, each cut to 256 characters", () => {
    const words = Array.from({ length: 11 }, (_, i) => `w${i}`);
    const { result } = renderHook(() =>
      useSelectorSearch(["x".repeat(300), ...words].join(" ")),
    );
    // The first render's debounced value is the search itself.
    expect(result.current.terms).toEqual([
      "x".repeat(256),
      ...words.slice(0, 9),
    ]);
  });
});

describe("useNodeAncestors", () => {
  it("walks up the parents, and again once a rename invalidates FindNodeMetadata", async () => {
    let name = "apps";
    mocks.read.mockImplementation(async (type, params) => {
      // The folders' metadata: nothing decrypted, file:list enough.
      if (type !== "FindNodeMetadata") {
        throw new Error(`unexpected read ${type}`);
      }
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
    await act(() =>
      client.invalidateQueries({ queryKey: ["FindNodeMetadata"] }),
    );
    await waitFor(() =>
      expect(result.current.data?.[1]).toEqual({ inode: 3, name: "services" }),
    );
  });

  /** The files below a folder inherit its checkpoint retention: the
   * walk carries it, so no other read finds it. */
  it("carries each folder's own checkpoint retention", async () => {
    mocks.read.mockImplementation(async (type, params) => {
      if (type !== "FindNodeMetadata") {
        throw new Error(`unexpected read ${type}`);
      }
      const { inode } = params as { inode: number };
      return inode === 3
        ? { inode: 3, name: "apps", parent: 2, checkpoint_retention: 0 }
        : { inode: 2, name: "config", parent: 1, checkpoint_retention: 4 };
    });
    const { wrapper } = queryWrapper();
    const node = { filesystem: "fs-1", inode: 4, parent: 3 } as never;
    const { result } = renderHook(() => useNodeAncestors(node), { wrapper });
    await waitFor(() =>
      expect(result.current.data).toEqual([
        { inode: 2, name: "config", checkpoint_retention: 4 },
        { inode: 3, name: "apps", checkpoint_retention: 0 },
      ]),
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

describe("secret material in the query client (C8-2)", () => {
  /** The app's query client and its provider. */
  function appWrapper() {
    const client = newQueryClient();
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    );
    return { client, wrapper };
  }

  /** A promise and its resolve, for a write held in flight. */
  function deferred<T>() {
    let resolve!: (value: T) => void;
    const promise = new Promise<T>((r) => (resolve = r));
    return { promise, resolve };
  }

  it("lets go of a settled write's params and response", async () => {
    mocks.write.mockResolvedValue({ id: "s1", data: "hunter2" });
    const { client, wrapper } = appWrapper();
    const seen = vi.fn();
    const { result } = renderHook(
      () => useWrite("UpdateSecretData", { onSuccess: seen }),
      { wrapper },
    );
    await act(() => result.current.mutateAsync({ id: "s1", data: "hunter2" }));
    // The caller had the response first.
    expect(seen).toHaveBeenCalledWith(
      { id: "s1", data: "hunter2" },
      { id: "s1", data: "hunter2" },
      undefined,
      expect.anything(),
    );
    await waitFor(() =>
      expect(client.getMutationCache().getAll()).toHaveLength(0),
    );
    expect(result.current.data).toBeUndefined();
    expect(result.current.variables).toBeUndefined();
  });

  it("forgets a failed write too", async () => {
    mocks.write.mockRejectedValue({ status: 400, result: { error: "no" } });
    const { client, wrapper } = appWrapper();
    const { result } = renderHook(() => useWrite("CreateSecret"), {
      wrapper,
    });
    await act(() =>
      result.current
        .mutateAsync({ name: "A", environment: "e", data: "hunter2" })
        .catch(() => {}),
    );
    await waitFor(() =>
      expect(client.getMutationCache().getAll()).toHaveLength(0),
    );
    expect(result.current.variables).toBeUndefined();
  });

  // The hooks are mogh_ui's `useSecretMutation`: a settled write
  // leaves the cache at once under any query client, not only under
  // the app's `gcTime: 0` default.
  it("forgets a settled write under a query client of its own defaults", async () => {
    mocks.write.mockResolvedValue({ id: "s1", data: "hunter2" });
    const { client, wrapper } = queryWrapper();
    const { result } = renderHook(
      () => ({ one: useWrite("UpdateSecretData"), any: useWriteAny() }),
      { wrapper },
    );
    await act(() => result.current.one.mutateAsync({ id: "s1", data: "x" }));
    await act(() =>
      result.current.any.write("UpdateSecretData", { id: "s1", data: "y" }),
    );
    await waitFor(() =>
      expect(client.getMutationCache().getAll()).toHaveLength(0),
    );
  });

  it("keeps overlapping and following writes until they settle", async () => {
    const first = deferred<unknown>();
    const second = deferred<unknown>();
    mocks.write
      .mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(second.promise);
    const { client, wrapper } = appWrapper();
    const { result } = renderHook(() => useWriteAny(), { wrapper });
    const mutations = () => client.getMutationCache().getAll();
    let a!: Promise<unknown>;
    let b!: Promise<unknown>;
    act(() => {
      a = result.current.write("RestoreFilesystem", { id: "fs-1" });
      b = result.current.write("RestoreFilesystem", { id: "fs-2" });
    });
    await act(async () => {
      first.resolve({ id: "fs-1", name: "one" });
      await a;
    });
    // The first one is forgotten, the second still in flight and
    // observed (the page's pending state holds).
    await waitFor(() => expect(mutations()).toHaveLength(1));
    expect(mutations()[0].state.status).toBe("pending");
    await waitFor(() => expect(result.current.isPending).toBe(true));
    await act(async () => {
      second.resolve({ id: "fs-2", name: "two" });
      await b;
    });
    await waitFor(() => expect(mutations()).toHaveLength(0));
    await waitFor(() => expect(result.current.isIdle).toBe(true));

    // One after the other (the archive's batches): the next one is
    // observed from its start.
    const fourth = deferred<unknown>();
    mocks.write
      .mockResolvedValueOnce({ id: "fs-3", name: "three" })
      .mockReturnValueOnce(fourth.promise);
    let d!: Promise<unknown>;
    await act(async () => {
      await result.current.write("RestoreFilesystem", { id: "fs-3" });
      d = result.current.write("RestoreFilesystem", { id: "fs-4" });
    });
    await waitFor(() => expect(mutations()).toHaveLength(1));
    expect(mutations()[0].state.variables).toEqual({
      type: "RestoreFilesystem",
      params: { id: "fs-4" },
    });
    await waitFor(() => expect(result.current.isPending).toBe(true));
    await act(async () => {
      fourth.resolve({ id: "fs-4", name: "four" });
      await d;
    });
    await waitFor(() => expect(mutations()).toHaveLength(0));
  });

  it("drops a decrypted read once its viewer turns it off or goes", async () => {
    mocks.read.mockImplementation(async (type) =>
      type === "GetSecret" ? { id: "s1", data: "hunter2" } : { title: "C" },
    );
    const { client, wrapper } = appWrapper();
    const { result, rerender, unmount } = renderHook(
      ({ opened }) => ({
        secret: useRead("GetSecret", { id: "s1" }, { enabled: opened }),
        info: useRead("GetCoreInfo", {}, { enabled: opened }),
      }),
      { wrapper, initialProps: { opened: true } },
    );
    await waitFor(() => expect(result.current.secret.data).toBeTruthy());
    await waitFor(() => expect(result.current.info.data).toBeTruthy());

    rerender({ opened: false });
    await waitFor(() =>
      expect(client.getQueryData(["GetSecret", { id: "s1" }])).toBeUndefined(),
    );
    await waitFor(() => expect(result.current.secret.data).toBeUndefined());
    // Not decrypted: kept for the next look.
    expect(client.getQueryData(["GetCoreInfo", {}])).toEqual({ title: "C" });

    // Shown again, then the viewer unmounts: gone at once.
    rerender({ opened: true });
    await waitFor(() => expect(result.current.secret.data).toBeTruthy());
    unmount();
    await waitFor(() =>
      expect(
        client.getQueryCache().find({ queryKey: ["GetSecret", { id: "s1" }] }),
      ).toBeUndefined(),
    );
  });

  /** A page reading a secret, with the session ending on refusal. */
  function useSecretPage() {
    useEndSessionOnRefusal();
    return useRead("GetSecret", { id: "s1" });
  }

  it("drops the decrypted reads and writes when this tab's session is refused", async () => {
    mocks.tokens = fakeLoginTokens("session-jwt");
    mocks.read.mockResolvedValue({ id: "s1", data: "hunter2" });
    const { client, wrapper } = appWrapper();
    const { result } = renderHook(() => useSecretPage(), { wrapper });
    await waitFor(() => expect(result.current.data).toBeTruthy());
    // A write in flight holding a secret value.
    client.getMutationCache().build(client, {}).state.variables = {
      data: "hunter2",
    };

    act(() => mocks.tokens!.refuse("session-jwt"));
    await waitFor(() => expect(result.current.data).toBeUndefined());
    expect(client.getMutationCache().getAll()).toHaveLength(0);
  });

  it("keeps them when another token than this tab's is refused", async () => {
    mocks.tokens = fakeLoginTokens("session-jwt");
    mocks.read.mockResolvedValue({ id: "s1", data: "hunter2" });
    const { wrapper } = appWrapper();
    const { result } = renderHook(() => useSecretPage(), { wrapper });
    await waitFor(() => expect(result.current.data).toBeTruthy());

    act(() => mocks.tokens!.refuse("another-jwt"));
    await act(async () => {});
    expect(result.current.data).toEqual({ id: "s1", data: "hunter2" });
  });
});

describe("awaitsKeyInitialization", () => {
  const refusal = (status: number, error: string, trace: string[] = []) => ({
    status,
    result: { error, trace },
  });

  it("is Core's 409 for contents under a key awaiting initialization", () => {
    expect(
      awaitsKeyInitialization(
        refusal(
          409,
          "Encryption key 'k' awaits initialization: the contents of file 'a' cannot be read until it is initialized",
          ["Encryption key not initialized"],
        ),
      ),
    ).toBe(true);
    // A secret's value (GetSecret, FindSecret) as Core words it.
    expect(
      awaitsKeyInitialization(
        refusal(
          409,
          "Encryption key 'k' awaits initialization: the value of secret 'DB_URL' cannot be read until it is initialized",
          ["Encryption key not initialized"],
        ),
      ),
    ).toBe(true);
    // By its cause alone.
    expect(
      awaitsKeyInitialization(
        refusal(409, "Conflict", ["Encryption key not initialized"]),
      ),
    ).toBe(true);
  });

  it("is no other failure", () => {
    expect(
      awaitsKeyInitialization(
        refusal(409, "The node changed concurrently, retry"),
      ),
    ).toBe(false);
    expect(
      awaitsKeyInitialization(
        refusal(503, "Encryption key 'k' awaits initialization"),
      ),
    ).toBe(false);
    expect(awaitsKeyInitialization(undefined)).toBe(false);
    expect(awaitsKeyInitialization(new Error("network"))).toBe(false);
  });
});

describe("write hooks on a refusal for an old login", () => {
  /** Core's refusal of a write it gates behind a recent login (D16),
   * from a session logged in too long ago. */
  const REAUTH = {
    status: 403,
    result: {
      error:
        "Reauthentication required: log in again to continue, this needs a login within the last 15 minutes",
      trace: [],
    },
  };

  /** What happens once the user was told (by default, to the login
   * page and back). */
  const loginAgain = vi.fn();
  beforeEach(() => setOnReauthenticationRequired(loginAgain));

  it("useWrite takes the user to log in again, as no failure", async () => {
    mocks.write.mockRejectedValue(REAUTH);
    const onError = vi.fn();
    const { wrapper } = queryWrapper();
    const { result } = renderHook(
      () => useWrite("CreateOnboardingKey", { onError }),
      { wrapper },
    );
    await act(async () => {
      await expect(
        result.current.mutateAsync({ name: "fleet", enabled: true }),
      ).rejects.toBe(REAUTH);
    });
    // mogh_ui's prompt, not "Write request ... failed".
    expect(notifications.show).toHaveBeenCalledTimes(1);
    expect(notifications.show).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Log in again to continue",
        color: "yellow",
      }),
    );
    expect(loginAgain).toHaveBeenCalledTimes(1);
    // A failure's own handling (eg. a page's 403 lock) does not run.
    expect(onError).not.toHaveBeenCalled();
  });

  it("useWriteAny likewise", async () => {
    mocks.write.mockRejectedValue(REAUTH);
    const onError = vi.fn();
    const { wrapper } = queryWrapper();
    const { result } = renderHook(() => useWriteAny({ onError }), {
      wrapper,
    });
    await act(async () => {
      await expect(
        result.current.write("CreateRecoveryKey", { device: "d1" }),
      ).rejects.toBe(REAUTH);
    });
    expect(notifications.show).toHaveBeenCalledTimes(1);
    expect(notifications.show).toHaveBeenCalledWith(
      expect.objectContaining({ title: "Log in again to continue" }),
    );
    expect(loginAgain).toHaveBeenCalledTimes(1);
    expect(onError).not.toHaveBeenCalled();
  });

  it("notifies any other 403 as the write's failure", async () => {
    const forbidden = {
      status: 403,
      result: { error: "Only an admin can do that", trace: [] },
    };
    mocks.write.mockRejectedValue(forbidden);
    const onError = vi.fn();
    const { wrapper } = queryWrapper();
    const { result } = renderHook(
      () => useWrite("CreateOnboardingKey", { onError }),
      { wrapper },
    );
    await act(async () => {
      await expect(
        result.current.mutateAsync({ name: "fleet", enabled: true }),
      ).rejects.toBe(forbidden);
    });
    expect(notifications.show).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Write request CreateOnboardingKey failed",
      }),
    );
    expect(loginAgain).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledTimes(1);
  });
});

describe("waitingParts", () => {
  const listed = (id: string, initialized: boolean) =>
    ({ id, name: id, initialized }) as unknown as Types.EncryptionKeyEntity;

  it("names the listed parts that are not loaded", () => {
    const parts = [
      { id: "a", name: "a", listed: listed("a", true) },
      { id: "b", name: "b", listed: listed("b", false) },
    ];
    expect(waitingParts(parts).map((part) => part.id)).toEqual(["b"]);
  });

  it("leaves out a part the client does not list, its state unknown", () => {
    const parts = [
      { id: "a", name: "a", listed: listed("a", true) },
      { id: "u", name: "u", listed: undefined },
    ];
    expect(waitingParts(parts)).toEqual([]);
  });
});
