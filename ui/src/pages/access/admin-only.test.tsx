import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import AdminOnly from "./admin-only";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The signed in user's admin flag. */
  admin: false,
  /** `GetMyAccess`'s admin. */
  accessAdmin: false,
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
      getUser: async () => ({ id: "u", admin: mocks.admin }),
    }),
  };
});

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
  mocks.accessAdmin = false;
});

function serve(grants: unknown[] = []) {
  mocks.read.mockImplementation(async (type) => {
    if (type === "GetCoreInfo") return { title: "Cicada" };
    if (type === "GetMyAccess") return { admin: mocks.accessAdmin, grants };
    throw new Error(`unexpected read ${type}`);
  });
}

const gated = () => (
  <AdminOnly what="login providers">
    <p>the provider page</p>
  </AdminOnly>
);

describe("AdminOnly", () => {
  it("shows an admin what it gates", async () => {
    mocks.admin = true;
    serve();
    renderApp(gated());
    expect(await screen.findByText("the provider page")).toBeInTheDocument();
    expect(screen.queryByText(/^Only admins/)).not.toBeInTheDocument();
  });

  it("takes the admin of GetMyAccess for the admin flag", async () => {
    mocks.accessAdmin = true;
    serve();
    renderApp(gated());
    expect(await screen.findByText("the provider page")).toBeInTheDocument();
  });

  it("explains itself to anyone else, whatever the capabilities", async () => {
    // No capability grants an admin-only power.
    serve(
      ["user:update", "policy:update", "role:update"].map((capability) => ({
        capability,
        all: true,
        ids: [],
      })),
    );
    renderApp(gated());
    expect(
      await screen.findByText(
        "Only admins can manage login providers. They decide who logs in and which groups they join.",
      ),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(screen.queryByText("the provider page")).not.toBeInTheDocument();
  });
});
