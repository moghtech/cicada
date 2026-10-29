import { installDomShims, renderApp } from "@/test/render";
import { act, screen, waitFor, within } from "@testing-library/react";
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
import { EncryptionKeysTable } from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
  /** What a non-admin holds (`GetMyAccess`). */
  grants: [] as { capability: string; all: boolean; ids: string[] }[],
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
  mocks.grants = [];
});

/** A non-admin holding each of `capabilities` on `ids` (or on every
 * key, `all`). */
function member(capabilities: string[], ids: string[] | "all" = "all") {
  mocks.grants = capabilities.map((capability) => ({
    capability,
    all: ids === "all",
    ids: ids === "all" ? [] : ids,
  }));
}

/** Waits for the client's access to be in. */
async function accessLoaded() {
  await userLoaded();
  await waitFor(() =>
    expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
  );
  await act(async () => {});
}

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListEncryptionKeys":
        return [MEMORY_KEY, { ...MEMORY_KEY, id: "k2", name: "other-key" }];
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

describe("EncryptionKeysTable", () => {
  it("shows an uninitialized key to a member, without the initialize action", async () => {
    serve();
    renderApp(<EncryptionKeysTable />);
    expect(
      (await screen.findAllByText("Uninitialized")).length,
    ).toBeGreaterThan(0);
    await accessLoaded();
    expect(
      screen.queryByRole("button", { name: "Initialize" }),
    ).not.toBeInTheDocument();
  });

  it("lets an admin initialize it", async () => {
    mocks.admin = true;
    serve();
    renderApp(<EncryptionKeysTable />);
    expect(
      await screen.findAllByRole("button", { name: "Initialize" }),
    ).toHaveLength(2);
  });

  /** Initializing takes `encryption_key:initialize` on the key. */
  it("offers the initialize on the keys encryption_key:initialize reaches", async () => {
    member(["encryption_key:initialize"], ["k1"]);
    serve();
    renderApp(<EncryptionKeysTable />);
    expect(
      await screen.findByRole("button", { name: "Initialize" }),
    ).toBeInTheDocument();
    await accessLoaded();
    expect(screen.getAllByRole("button", { name: "Initialize" })).toHaveLength(
      1,
    );
    const row = screen.getByText("other-key").closest("tr")!;
    expect(row.textContent).toContain("Uninitialized");
  });

  it("offers no create without encryption_key:create", async () => {
    member(["encryption_key:update", "encryption_key:delete"]);
    serve();
    renderApp(<EncryptionKeysTable />);
    await screen.findByText("memory-key");
    await accessLoaded();
    expect(screen.queryByRole("button", { name: "Create Key" })).toBeNull();
  });

  it("offers the create with encryption_key:create", async () => {
    member(["encryption_key:create"]);
    serve();
    renderApp(<EncryptionKeysTable />);
    expect(
      await screen.findByRole("button", { name: "Create Key" }),
    ).toBeInTheDocument();
  });
});

describe("EncryptionKeysTable archive selection", () => {
  /** The row's checkbox, which serves the batch archive. */
  const checkbox = (name: string) =>
    within(screen.getByText(name).closest("tr")!).getByRole(
      "checkbox",
    ) as HTMLInputElement;

  function serveKeys() {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "ListEncryptionKeys":
          return [
            { ...MEMORY_KEY, id: "k1", name: "plain-key" },
            { ...MEMORY_KEY, id: "k2", name: "kms-key", kms: true },
            { ...MEMORY_KEY, id: "k3", name: "app-key", app: true },
            { ...MEMORY_KEY, id: "k4", name: "other-key" },
          ];
        case "GetMyAccess":
          return { admin: false, grants: mocks.grants };
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
  }

  /** Archiving takes encryption_key:delete on the key, the app key
   * an admin, and a key holding the kms flag encryption_key:custody
   * on it (Core refuses a batch holding one, 403). */
  it("selects the keys the client may archive", async () => {
    member(["encryption_key:delete"], ["k1", "k2", "k3"]);
    serveKeys();
    renderApp(<EncryptionKeysTable />);
    await screen.findByText("plain-key");
    await accessLoaded();
    await waitFor(() => expect(checkbox("plain-key")).toBeEnabled());
    expect(checkbox("kms-key")).toBeDisabled();
    expect(checkbox("app-key")).toBeDisabled();
    expect(checkbox("other-key")).toBeDisabled();
  });

  it("lets an admin select every key", async () => {
    mocks.admin = true;
    serveKeys();
    renderApp(<EncryptionKeysTable />);
    await screen.findByText("plain-key");
    await userLoaded();
    for (const name of ["plain-key", "kms-key", "app-key", "other-key"]) {
      await waitFor(() => expect(checkbox(name)).toBeEnabled());
    }
  });
});

describe("EncryptionKeysTable on a provider", () => {
  const PROVIDER = {
    id: "kp1",
    name: "vault",
    kind: Types.ProviderKind.Vault,
  } as Types.ProviderRecord;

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

  /** A key on a provider references it: `provider:attach` too. */
  it("takes provider:attach on it as well", async () => {
    member(["encryption_key:create"]);
    serve();
    renderApp(<EncryptionKeysTable provider={PROVIDER} />);
    await screen.findByText("memory-key");
    await accessLoaded();
    expect(screen.queryByRole("button", { name: "Create Key" })).toBeNull();
  });
});
