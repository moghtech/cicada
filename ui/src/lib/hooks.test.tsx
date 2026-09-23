import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  errorTrace,
  loginTokens,
  requestErrorMessage,
  useWriteAny,
} from "./hooks";

const mocks = vi.hoisted(() => ({
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  CicadaClient: vi.fn(),
  /** What the mocked auth client exposes as `LOGIN_TOKENS`. */
  tokens: { jwt: () => "test-jwt" } as { jwt: () => string } | undefined,
}));

// The app entry (mounts the app and imports its styles).
vi.mock("@/main", () => ({ CICADA_BASE_URL: "http://cicada.test" }));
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
  mocks.CicadaClient.mockImplementation(() => ({ write: mocks.write }));
  return { ...actual, CicadaClient: mocks.CicadaClient };
});

beforeEach(() => {
  vi.spyOn(console, "log").mockImplementation(() => {});
});
afterEach(() => {
  vi.clearAllMocks();
  vi.restoreAllMocks();
  mocks.tokens = { jwt: () => "test-jwt" };
});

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
    expect(mocks.CicadaClient).toHaveBeenCalledWith("http://cicada.test", {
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
