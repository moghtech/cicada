import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import NodePage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async () => ({
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      read: mocks.read,
      getUser: async () => ({ id: "user", admin: false }),
    }),
  };
});

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

describe("NodePage", () => {
  it("says not found only once the node's read answered", async () => {
    let answer = (_: unknown) => {};
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetFilesystem":
          return { id: "fs1", name: "configs" };
        case "FindNode":
          return new Promise((resolve) => (answer = resolve));
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    renderApp(<NodePage />, {
      path: "/filesystems/:filesystem/:inode",
      at: "/filesystems/fs1/5",
    });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("FindNode", expect.anything()),
    );
    expect(screen.queryByText("404: No node found")).not.toBeInTheDocument();
    answer(null);
    expect(await screen.findByText("404: No node found")).toBeInTheDocument();
  });
});
