import { installDomShims, renderApp } from "@/test/render";
import { act, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import SettingsProviders from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
  /** What a non-admin holds (`GetMyAccess`). */
  grants: [] as { capability: string; all: boolean; ids: string[] }[],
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
      getUser: async () => ({ id: "user", admin: mocks.admin }),
    }),
  };
});
// The create form has its own reads: a button stands in for it.
vi.mock("@/create/provider", () => ({
  default: () => <button>Create Provider</button>,
}));

const PROVIDER = {
  id: "p1",
  name: "vault",
  kind: Types.ProviderKind.Vault,
  serves: [Types.ProviderResource.Secrets],
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as Types.ProviderRecord;

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListProviders":
        return [PROVIDER];
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** A non-admin holding each of `capabilities` (global, or on every
 * provider). */
function member(capabilities: string[]) {
  mocks.grants = capabilities.map((capability) => ({
    capability,
    all: true,
    ids: [],
  }));
}

async function renderPage() {
  renderApp(<SettingsProviders />);
  await screen.findByText("vault");
  await waitFor(() =>
    expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
  );
  await act(async () => {});
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
  mocks.grants = [];
});

describe("SettingsProviders create", () => {
  it("offers no create without provider:create", async () => {
    member(["provider:read", "provider:update", "provider:connect"]);
    serve();
    await renderPage();
    expect(
      screen.queryByRole("button", { name: "Create Provider" }),
    ).toBeNull();
  });

  it("offers it with provider:create", async () => {
    member(["provider:create"]);
    serve();
    await renderPage();
    expect(
      screen.getByRole("button", { name: "Create Provider" }),
    ).toBeInTheDocument();
  });

  it("offers it to an admin", async () => {
    mocks.admin = true;
    serve();
    renderApp(<SettingsProviders />);
    expect(
      await screen.findByRole("button", { name: "Create Provider" }),
    ).toBeInTheDocument();
  });
});

describe("SettingsProviders archive selection", () => {
  const checkbox = () =>
    within(screen.getByText("vault").closest("tr")!).getByRole(
      "checkbox",
    ) as HTMLInputElement;

  /** The batch archive takes provider:delete on each provider. */
  it("selects the providers the client may archive", async () => {
    mocks.grants = [{ capability: "provider:delete", all: false, ids: ["p1"] }];
    serve();
    await renderPage();
    await waitFor(() => expect(checkbox()).toBeEnabled());
  });

  it("selects none it may not archive", async () => {
    mocks.grants = [{ capability: "provider:delete", all: false, ids: ["p2"] }];
    serve();
    await renderPage();
    expect(checkbox()).toBeDisabled();
  });
});
