import { installDomShims, renderApp } from "@/test/render";
import { act, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { EncryptionKeysTable } from "./keys";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
  getUser: vi.fn(),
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
      getUser: mocks.getUser,
    }),
  };
});
// The initialize modal and the create form have their own reads:
// buttons stand in for them.
vi.mock("@/components/initialize-encryption-key", () => ({
  default: () => <button>Initialize</button>,
}));
vi.mock("@/create/encryption-key", () => ({
  default: () => <button>Create Key</button>,
}));

const MEMORY_KEY = {
  id: "k1",
  name: "memory-key",
  kind: Types.EncryptionKeyKind.Memory,
  initialized: false,
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as Types.EncryptionKeyEntity;

beforeAll(installDomShims);
beforeEach(() => {
  mocks.getUser.mockImplementation(async () => ({
    id: "user",
    admin: mocks.admin,
  }));
});

/** Waits for the signed in user to be in. */
async function userLoaded() {
  await waitFor(() => expect(mocks.getUser).toHaveBeenCalled());
  await act(async () => {});
}
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
});

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListEncryptionKeys":
        return [MEMORY_KEY];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

describe("EncryptionKeysTable", () => {
  it("shows an uninitialized key to a member, without the initialize action", async () => {
    serve();
    renderApp(<EncryptionKeysTable />);
    expect(await screen.findByText("Uninitialized")).toBeInTheDocument();
    await userLoaded();
    expect(
      screen.queryByRole("button", { name: "Initialize" }),
    ).not.toBeInTheDocument();
  });

  it("lets an admin initialize it", async () => {
    mocks.admin = true;
    serve();
    renderApp(<EncryptionKeysTable />);
    expect(
      await screen.findByRole("button", { name: "Initialize" }),
    ).toBeInTheDocument();
  });
});

describe("EncryptionKeysTable on a key provider", () => {
  const PROVIDER = {
    id: "kp1",
    name: "vault",
    kind: Types.KeyProviderKind.Vault,
  } as Types.KeyProviderRecord;

  it("takes no new keys on an archived provider", async () => {
    mocks.admin = true;
    serve();
    renderApp(
      <EncryptionKeysTable
        provider={{ ...PROVIDER, archived: "2026-09-23T11:00:00Z" }}
      />,
    );
    await screen.findByText("memory-key");
    await userLoaded();
    expect(
      screen.queryByRole("button", { name: "Create Key" }),
    ).not.toBeInTheDocument();
  });

  it("offers them on an active one", async () => {
    mocks.admin = true;
    serve();
    renderApp(<EncryptionKeysTable provider={PROVIDER} />);
    expect(
      await screen.findByRole("button", { name: "Create Key" }),
    ).toBeInTheDocument();
  });
});
