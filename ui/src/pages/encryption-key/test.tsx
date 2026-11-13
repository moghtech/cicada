import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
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
import EncryptionKeyPage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** Whether the user is an admin (every capability and the
   * admin-only powers). */
  admin: { value: true },
  /** What a non-admin holds (`GetMyAccess`). */
  grants: [] as { capability: string; all: boolean; ids: string[] }[],
  /** Core's implied group access (`GetCoreInfo`). */
  implied: { users: false, devices: false },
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
      write: mocks.write,
      getUser: async () => ({
        id: "admin",
        admin: mocks.admin.value,
      }),
    }),
  };
});
// The sections around the header have their own reads and no part
// in these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));
// A selector is a button picking OTHER_KEY (the bulk move selectors
// name themselves by their placeholder).
vi.mock("@/components/resource-selector", () => ({
  default: ({
    onSelect,
    placeholder,
  }: {
    onSelect: (id: string) => void;
    placeholder?: string;
  }) => <button onClick={() => onSelect("k2")}>{placeholder}</button>,
}));
// An Initialize is a button naming the key it initializes.
vi.mock("@/components/initialize-encryption-key", () => ({
  default: ({ key_id }: { key_id: string }) => (
    <button>Initialize {key_id}</button>
  ),
}));
vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));

const KEY: Types.EncryptionKeyEntity = {
  id: "k1",
  name: "key-one",
  cipher: Types.EncryptionKeyCipher.XChaCha20Poly1305,
  kind: Types.EncryptionKeyKind.Database,
  initialized: true,
  default: false,
  app: false,
  unrotated_app_secrets: 0,
  self_loading: true,
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
};

/** The key the mocked selectors pick. */
const OTHER_KEY: Types.EncryptionKeyEntity = {
  ...KEY,
  id: "k2",
  name: "key-two",
};

/** The provider of the External keys. */
const PROVIDER = {
  id: "kp1",
  name: "provider-one",
  kind: Types.ProviderKind.Vault,
  endpoint: "https://vault.test",
} as Types.ProviderRecord;

/** An External key whose provider's credentials rest under a
 * Memory key: it waits for that key after a restart. */
const CHAINED_KEY: Types.EncryptionKeyEntity = {
  ...KEY,
  kind: Types.EncryptionKeyKind.External,
  provider: PROVIDER.id,
  self_loading: false,
};

/** An External key whose provider's bootstrap key is archived:
 * never loaded until that key is restored. */
const ARCHIVED_CHAIN_KEY: Types.EncryptionKeyEntity = {
  ...CHAINED_KEY,
  name: "key-archived-chain",
};

/** A Memory key: it waits for its key material after a restart. */
const MEMORY_KEY: Types.EncryptionKeyEntity = {
  ...KEY,
  kind: Types.EncryptionKeyKind.Memory,
  self_loading: false,
};

const ARCHIVED_AT = "2026-09-23T11:00:00Z";

/** Usage holding only archived items: a secret on the key and a
 * checkpoint of it. */
const archivedUsage = (in_use: boolean) =>
  ({
    filesystems: [],
    nodes: [],
    environments: [],
    secrets: [
      {
        id: "sec-1",
        name: "DB_URL",
        environment: "env-1",
        environment_name: "app",
        encryption_key: "k1",
        archived: ARCHIVED_AT,
      },
    ],
    checkpoints: [
      {
        id: "cp-1",
        name: "first",
        target: { type: "Secret", id: "sec-1" },
        encryption_key: "k1",
        created_at: "2026-09-23T10:00:00Z",
        updated_at: "2026-09-23T10:00:00Z",
      },
    ],
    providers: [],
    login_providers: [],
    users: [],
    in_use,
  }) as unknown as Types.GetEncryptionKeyUsageResponse;

/** Usage with nothing under the key. */
const emptyUsage = () =>
  ({
    ...archivedUsage(false),
    secrets: [],
    checkpoints: [],
  }) as Types.GetEncryptionKeyUsageResponse;

function serve(
  key: Types.EncryptionKeyEntity,
  usage: Types.GetEncryptionKeyUsageResponse,
  other: Types.EncryptionKeyEntity = OTHER_KEY,
  /** More keys listed (eg. a Split key's parts). */
  more: Types.EncryptionKeyEntity[] = [],
) {
  mocks.read.mockImplementation(async (type, params) => {
    const id = (params as { id?: string }).id;
    switch (type) {
      case "GetEncryptionKey": {
        const found = [key, other, ...more].find((k) => k.id === id);
        if (!found) throw new Error(`unexpected key ${id}`);
        return found;
      }
      case "GetEncryptionKeyUsage":
        return usage;
      case "GetProvider":
        return PROVIDER;
      case "ListEncryptionKeys":
        return [key, other, ...more];
      case "ListProviders":
        return [PROVIDER];
      case "GetMyAccess":
        return { admin: mocks.admin.value, grants: mocks.grants };
      case "GetCoreInfo":
        return {
          title: "Cicada",
          implied_group_access: mocks.implied.users || mocks.implied.devices,
          user_implied_group_access: mocks.implied.users,
          device_implied_group_access: mocks.implied.devices,
        };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** A non-admin holding `capabilities` on the keys `ids`. */
function member(capabilities: string[], ids = ["k1"]) {
  mocks.admin.value = false;
  mocks.grants = capabilities.map((capability) => ({
    capability,
    all: false,
    ids,
  }));
}

/** Every key capability a policy grants. */
const KEY_CAPABILITIES = [
  "encryption_key:list",
  "encryption_key:read",
  "encryption_key:update",
  "encryption_key:rename",
  "encryption_key:initialize",
  "encryption_key:uninitialize",
  "encryption_key:rotate",
  "encryption_key:attach",
  "encryption_key:custody",
  "encryption_key:wrap",
  "encryption_key:delete",
  "encryption_key:restore",
  "encryption_key:purge",
];

/** A non-admin holding every key capability on both keys: all a
 * policy grants, which leaves out the admin-only powers (the app
 * flag, an absolute key file path). */
function keyManager() {
  member(KEY_CAPABILITIES, ["k1", "k2"]);
}

/** The same without `encryption_key:custody`: the kms flag, and
 * unloading, archiving or purging a flagged key, stay out of reach. */
function keyManagerWithoutCustody() {
  member(
    KEY_CAPABILITIES.filter(
      (capability) => capability !== "encryption_key:custody",
    ),
    ["k1", "k2"],
  );
}

/** The header's delete button (an icon button), once the page and
 * the key's usage have loaded. */
async function deleteButton() {
  await screen.findAllByText("key-one", { exact: false });
  await waitFor(() =>
    expect(mocks.read).toHaveBeenCalledWith(
      "GetEncryptionKeyUsage",
      expect.objectContaining({ id: "k1" }),
    ),
  );
  let button: HTMLButtonElement | null = null;
  await waitFor(() => {
    button =
      document.querySelector("[class*='lucide-trash']")?.closest("button") ??
      null;
    expect(button).not.toBeNull();
  });
  return button as unknown as HTMLButtonElement;
}

/** The usage section's description, once it lists anything. */
function usageListed() {
  return screen.findByText(/^Everything encrypted under this key/);
}

function renderKey() {
  renderApp(<EncryptionKeyPage />, {
    path: "/encryption-keys/:encryptionKey",
    at: "/encryption-keys/k1",
  });
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin.value = true;
  mocks.grants = [];
  mocks.implied = { users: false, devices: false };
});

describe("EncryptionKeyPage delete", () => {
  it("lets an active key referenced only by archived items be archived", async () => {
    serve(KEY, archivedUsage(false));
    renderKey();
    const button = await deleteButton();
    // The usage section still counts the archived items.
    expect(await usageListed()).toBeInTheDocument();
    await waitFor(() => expect(button).toBeEnabled());
  });

  it("disables archiving an active key active items still use", async () => {
    serve(KEY, archivedUsage(true));
    renderKey();
    const button = await deleteButton();
    // Once the usage rendered, the button stays disabled.
    expect(await usageListed()).toBeInTheDocument();
    expect(button).toBeDisabled();
  });

  it("lets an archived key nothing references be purged", async () => {
    serve(
      { ...KEY, archived: ARCHIVED_AT },
      {
        ...archivedUsage(false),
        secrets: [],
        checkpoints: [],
      },
    );
    renderKey();
    const button = await deleteButton();
    await waitFor(() => expect(button).toBeEnabled());
  });

  it("disables purging an archived key archived items still reference", async () => {
    serve({ ...KEY, archived: ARCHIVED_AT }, archivedUsage(false));
    renderKey();
    const button = await deleteButton();
    await waitFor(() => expect(button).toBeDisabled());
  });
});

/** The App Key switch of the config section. */
async function appKeySwitch() {
  const label = await screen.findByText("App Key");
  let input: HTMLInputElement | null = null;
  let node: HTMLElement | null = label;
  while (node && !input) {
    input = node.querySelector("input[type='checkbox']");
    node = node.parentElement;
  }
  expect(input).not.toBeNull();
  return input as unknown as HTMLInputElement;
}

describe("EncryptionKeyPage app key", () => {
  const APP_KEY = { ...KEY, app: true, unrotated_app_secrets: 3 };

  it("finishes an unfinished app secret move for an admin", async () => {
    mocks.write.mockResolvedValue({ ...APP_KEY, unrotated_app_secrets: 0 });
    serve(APP_KEY, emptyUsage());
    renderKey();
    expect(
      await screen.findByText("App secret move unfinished"),
    ).toBeInTheDocument();
    expect(screen.getByText("App")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Finish Move" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEncryptionKey", {
        id: "k1",
        app: true,
      }),
    );
    const appKey = await appKeySwitch();
    await waitFor(() => expect(appKey).toBeEnabled());
  });

  it("leaves the app key to admins", async () => {
    keyManager();
    serve(APP_KEY, emptyUsage());
    renderKey();
    // The delete button shows once the member's access is in:
    // nothing uses the key, but archiving the app key takes an admin.
    const button = await deleteButton();
    await screen.findByText(/^Nothing uses this key yet/);
    expect(button).toBeDisabled();
    expect(screen.getByText("App secret move unfinished")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Finish Move" }),
    ).not.toBeInTheDocument();
    expect(await appKeySwitch()).toBeDisabled();
    // So does a bulk move off it (it carries the flag).
    expect(
      screen.getByText("This is the app key: moving it takes an admin."),
    ).toBeInTheDocument();
  });

  it("shows no unfinished move once every app secret is on the key", async () => {
    serve({ ...APP_KEY, unrotated_app_secrets: 0 }, emptyUsage());
    renderKey();
    await deleteButton();
    expect(
      screen.queryByText("App secret move unfinished"),
    ).not.toBeInTheDocument();
  });
});

describe("EncryptionKeyPage cipher", () => {
  it("finishes an unfinished re-encryption", async () => {
    mocks.write.mockResolvedValue({ ...KEY, unconverted_items: 0 });
    serve({ ...KEY, unconverted_items: 2 }, emptyUsage());
    renderKey();
    expect(
      await screen.findByText("Re-encryption unfinished"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /^2 items under this key are still encrypted with another cipher\./,
      ),
    ).toBeInTheDocument();
    fireEvent.click(
      await screen.findByRole("button", { name: "Finish Re-encryption" }),
    );
    // Sending the key's own cipher again re-encrypts the remainder.
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEncryptionKey", {
        id: "k1",
        cipher: Types.EncryptionKeyCipher.XChaCha20Poly1305,
      }),
    );
  });

  it("shows no unfinished re-encryption once everything is on the cipher", async () => {
    serve(KEY, emptyUsage());
    renderKey();
    await deleteButton();
    expect(
      screen.queryByText("Re-encryption unfinished"),
    ).not.toBeInTheDocument();
  });

  it("says what a change of the cipher re-encrypts", async () => {
    serve(KEY, {
      ...archivedUsage(false),
      stored_bytes: 2048,
    } as Types.GetEncryptionKeyUsageResponse);
    renderKey();
    // The secret and its checkpoint, archived both.
    expect(
      await screen.findByText(
        /This key holds 2 items \(2\.0 KB\), checkpoints and archived items included\.$/,
      ),
    ).toBeInTheDocument();
  });

  it("says when nothing is encrypted with the key", async () => {
    serve(KEY, emptyUsage());
    renderKey();
    expect(
      await screen.findByText(/Nothing is encrypted with this key yet\.$/),
    ).toBeInTheDocument();
  });
});

describe("EncryptionKeyPage kms flag", () => {
  /** The KMS switch of the config section. */
  async function kmsSwitch() {
    const label = await screen.findByText("KMS (WrapKey / UnwrapKey)");
    let input: HTMLInputElement | null = null;
    let node: HTMLElement | null = label;
    while (node && !input) {
      input = node.querySelector("input[type='checkbox']");
      node = node.parentElement;
    }
    expect(input).not.toBeNull();
    return input as unknown as HTMLInputElement;
  }

  it("leaves the kms flag to encryption_key:custody, badge for everyone", async () => {
    keyManagerWithoutCustody();
    serve({ ...KEY, kms: true }, emptyUsage());
    renderKey();
    // The member's access is in: the gate below is the custody one.
    await deleteButton();
    expect(await screen.findByText("KMS")).toBeInTheDocument();
    expect(await kmsSwitch()).toBeDisabled();
  });

  it("keeps the badge on an archived key (the flag survives)", async () => {
    serve({ ...KEY, kms: true, archived: ARCHIVED_AT }, emptyUsage());
    renderKey();
    expect(await screen.findByText("KMS")).toBeInTheDocument();
  });

  it("leaves archiving and purging a kms key to encryption_key:custody", async () => {
    keyManagerWithoutCustody();
    serve({ ...KEY, kms: true }, emptyUsage());
    renderKey();
    const button = await deleteButton();
    await screen.findByText(/^Nothing uses this key yet/);
    expect(button).toBeDisabled();
  });

  it("leaves purging an archived kms key to encryption_key:custody", async () => {
    keyManagerWithoutCustody();
    serve({ ...KEY, kms: true, archived: ARCHIVED_AT }, emptyUsage());
    renderKey();
    const button = await deleteButton();
    // The member's access is in, and nothing references the key.
    await screen.findByRole("button", { name: "Restore" });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(button).toBeDisabled();
  });

  it("lets an admin purge an archived kms key", async () => {
    serve({ ...KEY, kms: true, archived: ARCHIVED_AT }, emptyUsage());
    renderKey();
    const button = await deleteButton();
    await waitFor(() => expect(button).toBeEnabled());
  });

  it("lets an admin archive a kms key", async () => {
    serve({ ...KEY, kms: true }, emptyUsage());
    renderKey();
    const button = await deleteButton();
    await waitFor(() => expect(button).toBeEnabled());
  });

  it("lets encryption_key:custody set the kms flag", async () => {
    keyManager();
    mocks.write.mockResolvedValue({ ...KEY, kms: true });
    serve(KEY, emptyUsage());
    renderKey();
    const kms = await kmsSwitch();
    // No badge without the flag.
    expect(screen.queryByText("KMS")).not.toBeInTheDocument();
    await waitFor(() => expect(kms).toBeEnabled());
    fireEvent.click(kms);
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    // Only the toggled flag is sent.
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEncryptionKey", {
        id: "k1",
        kms: true,
      }),
    );
  });
});

describe("EncryptionKeyPage restore", () => {
  const ARCHIVED_KMS_KEY = { ...KEY, kms: true, archived: ARCHIVED_AT };

  // A title left by an earlier test would pass for this one's.
  beforeEach(() => {
    document.title = "";
  });

  /** Core's info is read: the title follows it. */
  const coreInfoRead = () =>
    waitFor(() => expect(document.title).toBe("key-one | Encryption | Cicada"));

  /** A restore takes encryption_key:restore alone, the kms flag
   * aside: a key's name grants nothing. */
  it("restores an archived kms key with encryption_key:restore", async () => {
    member(["encryption_key:list", "encryption_key:restore"]);
    mocks.implied = { users: true, devices: true };
    mocks.write.mockResolvedValue(KEY);
    serve(ARCHIVED_KMS_KEY, emptyUsage());
    renderKey();
    await coreInfoRead();
    const restore = await screen.findByRole("button", { name: "Restore" });
    await waitFor(() => expect(restore).toBeEnabled());
    fireEvent.click(restore);
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("RestoreEncryptionKey", {
        id: "k1",
      }),
    );
  });
});

describe("EncryptionKeyPage rename", () => {
  // A title left by an earlier test would pass for this one's.
  beforeEach(() => {
    document.title = "";
  });

  /** A rename takes encryption_key:rename alone, the kms flag
   * aside: a key's name grants nothing. */
  it("renames a kms key with encryption_key:rename", async () => {
    member(["encryption_key:list", "encryption_key:rename"]);
    mocks.implied = { users: true, devices: true };
    serve({ ...KEY, kms: true }, emptyUsage());
    renderKey();
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
  });
});

describe("EncryptionKeyPage restart warnings", () => {
  it("warns on an External key whose provider chain ends at a Memory key", async () => {
    serve(CHAINED_KEY, emptyUsage());
    renderKey();
    expect(
      await screen.findByText(
        /This key doesn't load by itself after a restart \(Memory or archived key in chain\)\. .*until it is loaded\./,
      ),
    ).toBeInTheDocument();
    // The details say so too.
    expect(screen.getByText("Loads by Itself")).toBeInTheDocument();
  });

  it("warns on an External key whose provider chain runs through an archived key", async () => {
    // The server's self_loading is false for an archived key on the
    // chain too (it is never loaded): the text names both reasons.
    serve(ARCHIVED_CHAIN_KEY, emptyUsage());
    renderKey();
    expect(
      await screen.findByText(
        /This key doesn't load by itself after a restart \(Memory or archived key in chain\)\./,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/runs through an archived one/),
    ).toBeInTheDocument();
  });

  it("warns on a Memory key", async () => {
    serve(MEMORY_KEY, emptyUsage());
    renderKey();
    expect(
      await screen.findByText(
        /This key doesn't load by itself after a restart.*until it is initialized\./,
      ),
    ).toBeInTheDocument();
    // The kind's description already says it.
    expect(screen.queryByText("Loads by Itself")).not.toBeInTheDocument();
  });

  it("does not warn on a key which loads by itself", async () => {
    serve({ ...KEY, kind: Types.EncryptionKeyKind.External }, emptyUsage());
    renderKey();
    await appKeySwitch();
    expect(
      screen.queryByText(/doesn't load by itself/),
    ).not.toBeInTheDocument();
    expect(screen.queryByText("Loads by Itself")).not.toBeInTheDocument();
  });

  it("warns on moving the app key onto a key which doesn't load by itself", async () => {
    serve({ ...KEY, app: true }, archivedUsage(true), {
      ...CHAINED_KEY,
      id: "k2",
    });
    renderKey();
    fireEvent.click(
      await screen.findByRole("button", { name: "Select target key" }),
    );
    expect(
      await screen.findByText(
        "Moving app secrets onto a key which doesn't load by itself",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /The target key doesn't load by itself after a restart \(Memory or archived key in chain\)\. .*until the target key is loaded\./,
      ),
    ).toBeInTheDocument();
  });

  it("only notes the flag when the app key moves onto a key which loads by itself", async () => {
    serve({ ...KEY, app: true }, archivedUsage(true));
    renderKey();
    fireEvent.click(
      await screen.findByRole("button", { name: "Select target key" }),
    );
    expect(
      await screen.findByText("The App flag moves too"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/doesn't load by itself/),
    ).not.toBeInTheDocument();
  });

  it("warns on moving anything onto this key when it doesn't load by itself", async () => {
    serve(MEMORY_KEY, emptyUsage());
    renderKey();
    fireEvent.click(
      await screen.findByRole("button", { name: "Select source key" }),
    );
    expect(
      await screen.findByText(
        /This key doesn't load by itself after a restart.*until this key is initialized\./,
      ),
    ).toBeInTheDocument();
  });
});

describe("EncryptionKeyPage uninitialize", () => {
  /** The Uninitialize button of the details. */
  const uninitializeButton = () =>
    screen.findByRole("button", { name: "Uninitialize" });

  it("leaves uninitializing the app key to admins", async () => {
    keyManager();
    serve({ ...MEMORY_KEY, app: true }, emptyUsage());
    renderKey();
    await deleteButton();
    expect(await uninitializeButton()).toBeDisabled();
    expect(
      screen.getByText(
        "This is the app key: uninitializing it takes an admin.",
      ),
    ).toBeInTheDocument();
  });

  it("lets an admin uninitialize the app key", async () => {
    serve({ ...MEMORY_KEY, app: true }, emptyUsage());
    renderKey();
    await deleteButton();
    await waitFor(async () => expect(await uninitializeButton()).toBeEnabled());
    expect(
      screen.queryByText(/uninitializing it takes an admin/),
    ).not.toBeInTheDocument();
  });

  it("leaves uninitializing a kms key to encryption_key:custody", async () => {
    keyManagerWithoutCustody();
    serve({ ...MEMORY_KEY, kms: true }, emptyUsage());
    renderKey();
    await deleteButton();
    expect(await uninitializeButton()).toBeDisabled();
    expect(
      screen.getByText(
        "Other Cores wrap their keys under this key (kms flag): uninitializing it takes encryption_key:custody.",
      ),
    ).toBeInTheDocument();
  });

  it("lets encryption_key:uninitialize uninitialize any other key", async () => {
    keyManager();
    serve(MEMORY_KEY, emptyUsage());
    renderKey();
    await deleteButton();
    expect(await uninitializeButton()).toBeEnabled();
  });
});

describe("EncryptionKeyPage Disk key file", () => {
  /** A Disk key: its file is a path on the Core host. */
  const DISK_KEY: Types.EncryptionKeyEntity = {
    ...KEY,
    kind: Types.EncryptionKeyKind.Disk,
    path: "/var/lib/cicada/disk.key",
  };

  it("lets encryption_key:update move the key file within the key directory", async () => {
    keyManager();
    serve(DISK_KEY, emptyUsage());
    renderKey();
    // The delete button shows once the member's access is in.
    await deleteButton();
    expect(
      await screen.findByDisplayValue("/var/lib/cicada/disk.key"),
    ).toBeEnabled();
    expect(
      screen.getByText(/Only an admin can set an absolute path/),
    ).toBeInTheDocument();
  });

  it("lets an admin move the key file anywhere", async () => {
    serve(DISK_KEY, emptyUsage());
    renderKey();
    await deleteButton();
    const path = await screen.findByDisplayValue("/var/lib/cicada/disk.key");
    await waitFor(() => expect(path).toBeEnabled());
    expect(
      screen.queryByText(/Only an admin can set an absolute path/),
    ).not.toBeInTheDocument();
  });
});

describe("EncryptionKeyPage key provider move", () => {
  const LOCKED = /Moving the key takes encryption_key:custody on it/;
  /** An External key on PROVIDER which loads by itself. */
  const EXTERNAL_KEY = { ...CHAINED_KEY, self_loading: true };

  it("leaves moving an External key to encryption_key:custody", async () => {
    member(["encryption_key:read", "encryption_key:update"]);
    serve(EXTERNAL_KEY, emptyUsage());
    renderKey();
    expect(await screen.findByText(LOCKED)).toBeInTheDocument();
  });

  it("lets a custody holder move it", async () => {
    member(["encryption_key:read", "encryption_key:custody"]);
    serve(EXTERNAL_KEY, emptyUsage());
    renderKey();
    expect(
      await screen.findByText(/Move the key to another/),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(screen.queryByText(LOCKED)).not.toBeInTheDocument();
  });

  /** Custody stands alone: the move shows without the full record. */
  it("lets a custody holder move it without encryption_key:read", async () => {
    member(["encryption_key:list", "encryption_key:custody"]);
    serve(EXTERNAL_KEY, emptyUsage());
    renderKey();
    expect(
      await screen.findByText(/Move the key to another/),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(screen.queryByText(LOCKED)).not.toBeInTheDocument();
    // The usage takes the read.
    expect(mocks.read).not.toHaveBeenCalledWith(
      "GetEncryptionKeyUsage",
      expect.anything(),
    );
  });

  it("lets an admin move a key: an admin holds custody", async () => {
    serve(EXTERNAL_KEY, emptyUsage());
    renderKey();
    await deleteButton();
    await screen.findByText(/Move the key to another/);
    await waitFor(async () => expect(await appKeySwitch()).toBeEnabled());
    expect(screen.queryByText(LOCKED)).not.toBeInTheDocument();
  });

  it("lets an admin move the app key", async () => {
    serve({ ...EXTERNAL_KEY, app: true }, emptyUsage());
    renderKey();
    await appKeySwitch();
    await waitFor(async () => expect(await appKeySwitch()).toBeEnabled());
    expect(screen.queryByText(LOCKED)).not.toBeInTheDocument();
  });
});

describe("EncryptionKeyPage settings without the read", () => {
  /** Write does not imply read: encryption_key:update alone changes
   * the settings, the redacted file path unseen. */
  it("offers the settings to encryption_key:update alone", async () => {
    member(["encryption_key:list", "encryption_key:update"]);
    serve({ ...KEY, kind: Types.EncryptionKeyKind.Disk }, emptyUsage());
    renderKey();
    expect(await screen.findByPlaceholderText("Hidden")).toBeInTheDocument();
    expect(
      screen.getByText(
        /The current one stays hidden: reading it takes encryption_key:read\./,
      ),
    ).toBeInTheDocument();
  });

  it("shows no settings to a client listing the key alone", async () => {
    member(["encryption_key:list"]);
    serve({ ...KEY, kind: Types.EncryptionKeyKind.Disk }, emptyUsage());
    renderKey();
    await screen.findAllByText("key-one", { exact: false });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(screen.queryByText("Config")).not.toBeInTheDocument();
  });
});

describe("EncryptionKeyPage capabilities", () => {
  /** Renders `id`'s page once the client's access is in. */
  async function renderAt(id: string) {
    renderApp(<EncryptionKeyPage />, {
      path: "/encryption-keys/:encryptionKey",
      at: `/encryption-keys/${id}`,
    });
    await screen.findAllByText(id === "k1" ? "key-one" : "key-two", {
      exact: false,
    });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
  }
  const trash = () => document.querySelector("[class*='lucide-trash']");
  /** The Default Key switch of the config section. */
  async function defaultSwitch() {
    const label = await screen.findByText("Default Key");
    let input: HTMLInputElement | null = null;
    let node: HTMLElement | null = label;
    while (node && !input) {
      input = node.querySelector("input[type='checkbox']");
      node = node.parentElement;
    }
    expect(input).not.toBeNull();
    return input as unknown as HTMLInputElement;
  }

  it("edits only the keys encryption_key:update reaches", async () => {
    member(["encryption_key:read", "encryption_key:update"]);
    serve(KEY, emptyUsage());
    await renderAt("k1");
    expect(await defaultSwitch()).toBeEnabled();
    // Renaming takes encryption_key:rename, deleting
    // encryption_key:delete.
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(trash()).toBeNull();
  });

  /** Another Core may address a key by its name (WrapKey /
   * UnwrapKey): renaming it is apart from the settings. */
  it("renames only the keys encryption_key:rename reaches", async () => {
    member(["encryption_key:read", "encryption_key:rename"]);
    serve(KEY, emptyUsage());
    mocks.write.mockResolvedValue({ ...KEY, name: "key-uno" });
    await renderAt("k1");
    // The settings are encryption_key:update's.
    expect(await defaultSwitch()).toBeDisabled();
    fireEvent.click(screen.getByTitle("Rename"));
    const input = screen.getByPlaceholderText("Enter name");
    fireEvent.change(input, { target: { value: "key-uno" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEncryptionKey", {
        id: "k1",
        name: "key-uno",
      }),
    );
  });

  it("is view only on a key it may not update", async () => {
    member([
      "encryption_key:read",
      "encryption_key:update",
      "encryption_key:rename",
    ]);
    serve(OTHER_KEY, emptyUsage(), KEY);
    mocks.grants = mocks.grants.map((grant) =>
      grant.capability === "encryption_key:read"
        ? { ...grant, ids: ["k1", "k2"] }
        : grant,
    );
    await renderAt("k2");
    expect(await defaultSwitch()).toBeDisabled();
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(trash()).toBeNull();
  });

  /** The full record and its usage come with encryption_key:read:
   * anyone else sees the name and the status. */
  it("shows the name and status alone without encryption_key:read", async () => {
    member(["encryption_key:list"]);
    serve(KEY, emptyUsage());
    await renderAt("k1");
    expect(screen.getByText("Ready")).toBeInTheDocument();
    expect(screen.queryByText("Config")).toBeNull();
    expect(mocks.read).not.toHaveBeenCalledWith(
      "GetEncryptionKeyUsage",
      expect.anything(),
    );
  });

  it("offers the delete with encryption_key:delete", async () => {
    member([
      "encryption_key:read",
      "encryption_key:delete",
      "encryption_key:uninitialize",
    ]);
    serve(MEMORY_KEY, emptyUsage());
    await renderAt("k1");
    await waitFor(() => expect(trash()).not.toBeNull());
    expect(
      await screen.findByRole("button", { name: "Uninitialize" }),
    ).toBeEnabled();
  });

  it("offers no uninitialize without encryption_key:uninitialize", async () => {
    member(["encryption_key:read", "encryption_key:update"]);
    serve(MEMORY_KEY, emptyUsage());
    await renderAt("k1");
    expect(await defaultSwitch()).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Uninitialize" })).toBeNull();
  });

  /** A bulk move takes `:rotate` on its source, `:attach` on its
   * target. */
  it("offers the bulk move away with encryption_key:rotate alone", async () => {
    member(["encryption_key:read", "encryption_key:rotate"]);
    serve(KEY, archivedUsage(true));
    await renderAt("k1");
    // The mocked selectors pick key-two.
    fireEvent.click(
      await screen.findByRole("button", { name: "Select target key" }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Select source key" }));
    const [out, onto] = screen.getAllByRole("button", { name: "Move" });
    expect(out).toBeEnabled();
    // Moving onto this key takes encryption_key:attach on it.
    expect(onto).toBeDisabled();
  });
});

describe("EncryptionKeyPage switching keys", () => {
  it("does not carry a picked move target to the next key", async () => {
    const third: Types.EncryptionKeyEntity = {
      ...KEY,
      id: "k3",
      name: "key-three",
    };
    mocks.read.mockImplementation(async (type, params) => {
      const id = (params as { id?: string }).id;
      switch (type) {
        case "GetEncryptionKey": {
          const found = [KEY, OTHER_KEY, third].find((k) => k.id === id);
          if (!found) throw new Error(`unexpected key ${id}`);
          return found;
        }
        case "GetEncryptionKeyUsage":
          return archivedUsage(true);
        case "ListEncryptionKeys":
          return [KEY, OTHER_KEY, third];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    const { navigate } = renderApp(<EncryptionKeyPage />, {
      path: "/encryption-keys/:encryptionKey",
      at: "/encryption-keys/k1",
    });
    await screen.findByRole("button", { name: "Select target key" });

    await navigate("/encryption-keys/k3");
    await screen.findAllByText("key-three", { exact: false });
    fireEvent.click(
      await screen.findByRole("button", { name: "Select target key" }),
    );
    await waitFor(() =>
      expect(screen.getAllByRole("button", { name: "Move" })[0]).toBeEnabled(),
    );

    // Back to the first key, whose reads are cached: the page swaps
    // records without a loading state in between.
    await navigate("/encryption-keys/k1");
    await screen.findAllByText("key-one", { exact: false });
    expect(screen.getAllByRole("button", { name: "Move" })[0]).toBeDisabled();
  });
});

describe("EncryptionKeyPage supporter key", () => {
  /** Usage holding only the supporter key (an app secret). */
  const supporterUsage = () =>
    ({
      ...emptyUsage(),
      supporter_key: true,
      in_use: true,
    }) as Types.GetEncryptionKeyUsageResponse;

  it("lists the supporter key among what the key encrypts", async () => {
    serve(KEY, supporterUsage());
    renderKey();
    expect(await screen.findByText("Supporter Key")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /supporter key/i }),
    ).toHaveAttribute("href", "/settings/supporter");
  });

  it("names it in the bulk move", async () => {
    serve(KEY, supporterUsage());
    mocks.write.mockResolvedValue({
      filesystems: 0,
      environments: 0,
      nodes: 0,
      secrets: 0,
      checkpoints: 0,
      providers: 0,
      login_providers: 0,
      users: 0,
      supporter_key: 1,
    });
    renderKey();
    fireEvent.click(
      await screen.findByRole("button", { name: "Select target key" }),
    );
    const move = screen.getAllByRole("button", { name: "Move" })[0];
    await waitFor(() => expect(move).toBeEnabled());
    fireEvent.click(move);
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: expect.stringMatching(/supporter key/),
        }),
      ),
    );
  });

  it("names it in an unfinished app secret move", async () => {
    serve({ ...KEY, app: true, unrotated_app_secrets: 1 }, emptyUsage());
    renderKey();
    expect(
      await screen.findByText(
        /supporter key\) is still under its previous key/,
      ),
    ).toBeInTheDocument();
  });
});

describe("EncryptionKeyPage trusted issuers", () => {
  /** Usage holding only a trusted issuer's reviewer credential (an
   * app secret, served to admins alone). */
  const issuerUsage = () =>
    ({
      ...emptyUsage(),
      trusted_issuers: [
        {
          id: "ti-1",
          issuer_id: "iss-1",
          issuer: { id: "iss-1", name: "k8s-prod" },
          secret_set: true,
          encryption_key: "k1",
          created_at: "2026-09-23T10:00:00Z",
          updated_at: "2026-09-23T10:00:00Z",
        },
      ],
      in_use: true,
    }) as unknown as Types.GetEncryptionKeyUsageResponse;

  it("lists the issuer among what the key encrypts", async () => {
    serve(KEY, issuerUsage());
    renderKey();
    expect(
      await screen.findByText("Trusted Issuer Reviewer Credentials"),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /k8s-prod/ })).toHaveAttribute(
      "href",
      "/trusted-issuers/iss-1",
    );
    // Counted toward the usage: the section lists, rather than
    // "Nothing uses this key yet." beside a blocked archive.
    expect(await usageListed()).toBeInTheDocument();
  });

  it("keeps archiving blocked while an issuer credential rests under the key", async () => {
    serve(KEY, issuerUsage());
    renderKey();
    const button = await deleteButton();
    expect(await usageListed()).toBeInTheDocument();
    expect(button).toBeDisabled();
  });

  it("enables the bulk move off a key only issuer credentials use, and counts them", async () => {
    serve(KEY, issuerUsage());
    mocks.write.mockResolvedValue({
      filesystems: 0,
      environments: 0,
      nodes: 0,
      secrets: 0,
      checkpoints: 0,
      providers: 0,
      login_providers: 0,
      trusted_issuers: 1,
      users: 0,
      supporter_key: 0,
    });
    renderKey();
    fireEvent.click(
      await screen.findByRole("button", { name: "Select target key" }),
    );
    const move = screen.getAllByRole("button", { name: "Move" })[0];
    await waitFor(() => expect(move).toBeEnabled());
    fireEvent.click(move);
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: expect.stringMatching(
            /1 trusted issuer reviewer credentials/,
          ),
        }),
      ),
    );
  });

  it("counts the credential into what a cipher change re-encrypts", async () => {
    serve(KEY, {
      ...issuerUsage(),
      stored_bytes: 512,
    } as Types.GetEncryptionKeyUsageResponse);
    renderKey();
    expect(
      await screen.findByText(/This key holds 1 item \(/),
    ).toBeInTheDocument();
  });

  it("names issuer credentials in an unfinished app secret move", async () => {
    serve({ ...KEY, app: true, unrotated_app_secrets: 2 }, emptyUsage());
    renderKey();
    expect(
      await screen.findByText(
        /trusted issuer reviewer credentials, the supporter key\) are still under their previous keys/,
      ),
    ).toBeInTheDocument();
  });
});

describe("EncryptionKeyPage Split keys", () => {
  /** A Memory key awaiting initialization. */
  const MEMORY_PART: Types.EncryptionKeyEntity = {
    ...MEMORY_KEY,
    id: "k3",
    name: "key-three",
    initialized: false,
  };
  /** A key nothing involves yet. */
  const SPARE_KEY: Types.EncryptionKeyEntity = {
    ...KEY,
    id: "k4",
    name: "key-four",
  };
  /** Split across OTHER_KEY (loaded) and MEMORY_PART (awaiting). */
  const SPLIT_KEY: Types.EncryptionKeyEntity = {
    ...KEY,
    kind: Types.EncryptionKeyKind.Split,
    parts: ["k2", "k3"],
    part_names: ["key-two", "key-three"],
    self_loading: false,
  };
  /** Another Split key, using SPLIT_KEY as a part: it loads through
   * it. */
  const OUTER_KEY: Types.EncryptionKeyEntity = {
    ...KEY,
    id: "k5",
    name: "key-five",
    kind: Types.EncryptionKeyKind.Split,
    parts: ["k1", "k4"],
    part_names: ["key-one", "key-four"],
  };

  /** The Parts table's row of the part `name`. */
  async function partRow(name: string) {
    let row: HTMLElement | null = null;
    await waitFor(() => {
      row =
        screen
          .getAllByRole("link", { name })
          .map((link) => link.closest("tr"))
          .find((row) => !!row) ?? null;
      expect(row).not.toBeNull();
    });
    return row as unknown as HTMLElement;
  }

  /** Opens the parts editor, once the client's access is in. */
  async function editParts() {
    const edit = await screen.findByRole("button", { name: "Edit parts" });
    await waitFor(() => expect(edit).toBeEnabled());
    fireEvent.click(edit);
    const dialog = within(await screen.findByRole("dialog", { name: "Parts" }));
    fireEvent.click(dialog.getByRole("combobox", { name: "Parts" }));
    return dialog;
  }

  it("lists the parts in order, offering the Initialize of a part awaiting it", async () => {
    serve(SPLIT_KEY, emptyUsage(), OTHER_KEY, [MEMORY_PART]);
    renderKey();
    const loaded = await partRow("key-two");
    const awaiting = await partRow("key-three");
    expect(
      within(loaded).getByRole("link", { name: "key-two" }),
    ).toHaveAttribute("href", "/encryption-keys/k2");
    expect(
      loaded.compareDocumentPosition(awaiting) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    await waitFor(() =>
      expect(
        within(awaiting).getByRole("button", { name: "Initialize k3" }),
      ).toBeInTheDocument(),
    );
    expect(
      screen.queryByRole("button", { name: "Initialize k2" }),
    ).not.toBeInTheDocument();
  });

  it("offers a part's Initialize only with encryption_key:initialize on it", async () => {
    member(
      [
        "encryption_key:list",
        "encryption_key:read",
        "encryption_key:initialize",
      ],
      ["k1", "k2"],
    );
    serve(SPLIT_KEY, emptyUsage(), OTHER_KEY, [MEMORY_PART]);
    renderKey();
    await partRow("key-three");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(
      screen.queryByRole("button", { name: "Initialize k3" }),
    ).not.toBeInTheDocument();
  });

  it("names a part the client does not list, without reading it", async () => {
    serve(SPLIT_KEY, emptyUsage());
    renderKey();
    expect(await partRow("key-three")).toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith("GetEncryptionKey", {
      id: "k3",
    });
  });

  it("re-splits the key onto other parts", async () => {
    mocks.write.mockResolvedValue(SPLIT_KEY);
    serve(SPLIT_KEY, emptyUsage(), OTHER_KEY, [MEMORY_PART, SPARE_KEY]);
    renderKey();
    const dialog = await editParts();
    fireEvent.click(await dialog.findByRole("option", { name: "key-three" }));
    fireEvent.click(dialog.getByRole("option", { name: "key-four" }));
    fireEvent.click(dialog.getByRole("button", { name: "Done" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const confirm = await screen.findByRole("dialog");
    fireEvent.click(within(confirm).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEncryptionKey", {
        id: "k1",
        parts: ["k2", "k4"],
      }),
    );
  });

  it("takes the same parts in another order as no change", async () => {
    serve(SPLIT_KEY, emptyUsage(), OTHER_KEY, [MEMORY_PART]);
    renderKey();
    const dialog = await editParts();
    // key-two off and back on: last now.
    fireEvent.click(await dialog.findByRole("option", { name: "key-two" }));
    expect(
      (await screen.findAllByRole("button", { name: "Save" })).length,
    ).toBeGreaterThan(0);
    fireEvent.click(dialog.getByRole("option", { name: "key-two" }));
    await waitFor(() =>
      expect(screen.queryByRole("button", { name: "Save" })).toBeNull(),
    );
  });

  it("refuses fewer than two parts before sending", async () => {
    serve(SPLIT_KEY, emptyUsage(), OTHER_KEY, [MEMORY_PART]);
    renderKey();
    const dialog = await editParts();
    fireEvent.click(await dialog.findByRole("option", { name: "key-three" }));
    fireEvent.click(dialog.getByRole("button", { name: "Done" }));
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const confirm = await screen.findByRole("dialog");
    fireEvent.click(within(confirm).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ color: "red" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("never offers the key itself, nor a key loading through it", async () => {
    serve(SPLIT_KEY, emptyUsage(), OTHER_KEY, [
      MEMORY_PART,
      SPARE_KEY,
      OUTER_KEY,
    ]);
    renderKey();
    const dialog = await editParts();
    await dialog.findByRole("option", { name: "key-four" });
    expect(
      dialog.getAllByRole("option").map((option) => option.textContent),
    ).toEqual(["key-two", "key-three", "key-four"]);
  });

  /** Re-splitting decides who can load the key: custody of it. */
  it("leaves the parts to encryption_key:custody", async () => {
    keyManagerWithoutCustody();
    serve(SPLIT_KEY, emptyUsage(), OTHER_KEY, [MEMORY_PART]);
    renderKey();
    await deleteButton();
    expect(
      await screen.findByRole("button", { name: "Edit parts" }),
    ).toBeDisabled();
  });

  it("names the keys unloaded with it on uninitialize", async () => {
    mocks.write.mockResolvedValue({ removed: true, dependents: ["k5", "k6"] });
    serve(MEMORY_KEY, emptyUsage());
    renderKey();
    const uninitialize = await screen.findByRole("button", {
      name: "Uninitialize",
    });
    await waitFor(() => expect(uninitialize).toBeEnabled());
    fireEvent.click(uninitialize);
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: expect.stringMatching(/\b2\b/) }),
      ),
    );
  });
});

describe("EncryptionKeyPage as a Split key's part", () => {
  /** Usage holding only a Split key's share. */
  const partUsage = () =>
    ({
      ...emptyUsage(),
      split_keys: [
        {
          ...KEY,
          id: "k5",
          name: "key-five",
          kind: Types.EncryptionKeyKind.Split,
        },
      ],
      in_use: true,
    }) as Types.GetEncryptionKeyUsageResponse;

  it("lists the Split keys using it, and keeps archiving it blocked", async () => {
    serve(KEY, partUsage());
    renderKey();
    const button = await deleteButton();
    expect(await usageListed()).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "key-five" })).toHaveAttribute(
      "href",
      "/encryption-keys/k5",
    );
    expect(button).toBeDisabled();
  });

  it("moves its shares in a bulk move", async () => {
    serve(KEY, partUsage());
    mocks.write.mockResolvedValue({
      filesystems: 0,
      environments: 0,
      nodes: 0,
      secrets: 0,
      checkpoints: 0,
      providers: 0,
      login_providers: 0,
      users: 0,
      supporter_key: 0,
      split_keys: 1,
    });
    renderKey();
    fireEvent.click(
      await screen.findByRole("button", { name: "Select target key" }),
    );
    const move = screen.getAllByRole("button", { name: "Move" })[0];
    await waitFor(() => expect(move).toBeEnabled());
    fireEvent.click(move);
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("RotateEncryptionKey", {
        from: "k1",
        to: "k2",
      }),
    );
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: expect.stringMatching(/1 split key shares/),
        }),
      ),
    );
  });
});
