import { installDomShims, renderApp } from "@/test/render";
import { act, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import SecretsTable from "./secrets";
import { Types } from "cicada_client";

const { SecretList, SecretRead, SecretCreate, SecretUpdate, SecretDelete } =
  Types.Capability;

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
      getUser: async () => ({ id: "user", admin: false }),
    }),
  };
});
// The create form and the env file modal have their own reads.
vi.mock("@/create/secret", () => ({
  default: () => <button>Create Secret</button>,
}));
vi.mock("@/components/env-file-modal", () => ({ default: () => null }));

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListSecrets":
        return [];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

describe("SecretsTable", () => {
  it("offers no create on an environment the user can only read", async () => {
    serve();
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[SecretList, SecretRead]}
      />,
    );
    await screen.findByPlaceholderText(/search/i);
    expect(
      screen.queryByRole("button", { name: "Create Secret" }),
    ).not.toBeInTheDocument();
  });

  it("offers it with secret:create", async () => {
    serve();
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[SecretList, SecretCreate]}
      />,
    );
    expect(
      await screen.findByRole("button", { name: "Create Secret" }),
    ).toBeInTheDocument();
  });

  /** An update without a create: no create, though the values change. */
  it("offers no create with secret:update alone", async () => {
    serve();
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[SecretList, SecretRead, SecretUpdate, SecretDelete]}
      />,
    );
    await screen.findByPlaceholderText(/search/i);
    expect(
      screen.queryByRole("button", { name: "Create Secret" }),
    ).not.toBeInTheDocument();
  });

  it("takes the capabilities from the page, not from every environment", async () => {
    serve();
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[SecretList, SecretCreate]}
      />,
    );
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ListSecrets", expect.anything()),
    );
    await act(async () => {});
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListEnvironments",
      expect.anything(),
    );
  });
});
