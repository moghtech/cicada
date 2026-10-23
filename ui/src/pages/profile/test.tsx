import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { MoghAuth } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { EndSessions } from "./index";

const mocks = vi.hoisted(() => ({
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({ write: mocks.write }),
  };
});

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

describe("EndSessions", () => {
  it("ends every session of the user, then this tab's", async () => {
    const reload = vi.fn();
    vi.stubGlobal("location", { ...window.location, reload });
    mocks.write.mockResolvedValue({});
    renderApp(<EndSessions userId="test-user" />);
    const button = screen.getByRole("button", { name: /Log Out Everywhere/ });
    // A confirm first: nothing is sent on the first click.
    fireEvent.click(button);
    expect(mocks.write).not.toHaveBeenCalled();
    fireEvent.click(button);
    await waitFor(() => expect(reload).toHaveBeenCalled());
    expect(mocks.write).toHaveBeenCalledWith("EndUserSessions", {});
    // This tab's token ended with the others: it is dropped.
    expect(MoghAuth.LOGIN_TOKENS.jwt()).toBe("");
  });
});
