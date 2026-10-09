import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import TrustedIssuer from "./trusted-issuer";
import LoginPage from "./access/login";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  user: { loaded: false },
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
    CicadaClient: () => ({
      read: mocks.read,
      getUser: async () => {
        mocks.user.loaded = true;
        return { id: "admin", admin: true, super_admin: false };
      },
    }),
  };
});
// The logs have their own reads and no part in the gate.
vi.mock("@/components/logs-table", () => ({ default: () => null }));

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.user.loaded = false;
});

function serve() {
  mocks.read.mockImplementation(async (type) => {
    if (type === "GetCoreInfo") return { title: "Cicada" };
    throw new Error(`unexpected read ${type}`);
  });
}

/** The reads made, by type. */
const reads = () => mocks.read.mock.calls.map(([type]) => type);

describe("trusted issuers for a plain admin", () => {
  it("explains the issuer page instead of requesting the super admin listings", async () => {
    serve();
    renderApp(<TrustedIssuer />, {
      path: "/trusted-issuers/:trustedIssuer",
      at: "/trusted-issuers/issuer_1",
    });
    expect(
      await screen.findByText(/^Only super admins can manage trusted issuers/),
    ).toBeInTheDocument();
    await waitFor(() => expect(mocks.user.loaded).toBe(true));
    expect(reads()).not.toContain("ListTrustedIssuers");
    expect(reads()).not.toContain("ListGroups");
  });

  it("names the issuers on the Login page's gate too", async () => {
    serve();
    renderApp(<LoginPage />);
    expect(
      await screen.findByText(
        /^Only super admins can manage login providers and trusted issuers/,
      ),
    ).toBeInTheDocument();
    expect(reads()).not.toContain("ListTrustedIssuers");
    expect(reads()).not.toContain("ListGroups");
  });
});
