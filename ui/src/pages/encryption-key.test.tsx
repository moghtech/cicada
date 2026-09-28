import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import EncryptionKeyPage from "./encryption-key";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  superAdmin: { value: false },
}));

// The app entry (mounts the app and imports its styles).
vi.mock("@/main", () => ({ CICADA_BASE_URL: "http://cicada.test" }));
vi.mock("mogh_auth_client", async () => ({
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
        admin: true,
        super_admin: mocks.superAdmin.value,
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
vi.mock("@/components/initialize-encryption-key", () => ({
  default: () => null,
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

/** The key provider of the External keys. */
const PROVIDER = {
  id: "kp1",
  name: "provider-one",
  kind: Types.KeyProviderKind.Vault,
  endpoint: "https://vault.test",
} as Types.KeyProviderRecord;

/** An External key whose provider's credentials rest under a
 * Memory key: it waits for that key after a restart. */
const CHAINED_KEY: Types.EncryptionKeyEntity = {
  ...KEY,
  kind: Types.EncryptionKeyKind.External,
  provider: PROVIDER.id,
  self_loading: false,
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
    secret_providers: [],
    filesystem_providers: [],
    key_providers: [],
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
  /** The listed keys and providers (the app key's chain). */
  lists: {
    keys?: Types.EncryptionKeyEntity[];
    providers?: Types.KeyProviderRecord[];
  } = {},
) {
  mocks.read.mockImplementation(async (type, params) => {
    const id = (params as { id?: string }).id;
    switch (type) {
      case "GetEncryptionKey": {
        const found = [key, other].find((k) => k.id === id);
        if (!found) throw new Error(`unexpected key ${id}`);
        return found;
      }
      case "GetEncryptionKeyUsage":
        return usage;
      case "GetKeyProvider":
        return PROVIDER;
      case "ListEncryptionKeys":
        return lists.keys ?? [key, other];
      case "ListKeyProviders":
        return lists.providers ?? [PROVIDER];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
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
  return screen.findByText(/^Everything holding ciphertext under this key/);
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
  mocks.superAdmin.value = false;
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

  it("finishes an unfinished app secret move for a super admin", async () => {
    mocks.superAdmin.value = true;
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

  it("leaves the app key to super admins", async () => {
    serve(APP_KEY, emptyUsage());
    renderKey();
    // The delete button shows once the (admin) user is in: nothing
    // uses the key, but archiving the app key takes a super admin.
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
      screen.getByText("This is the app key: moving it takes a super admin."),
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

  it("leaves the kms flag to super admins, badge for everyone", async () => {
    serve({ ...KEY, kms: true }, emptyUsage());
    renderKey();
    // The (admin) user is in: the gate below is the super admin one.
    await deleteButton();
    expect(await screen.findByText("KMS")).toBeInTheDocument();
    expect(await kmsSwitch()).toBeDisabled();
  });

  it("keeps the badge on an archived key (the flag survives)", async () => {
    serve({ ...KEY, kms: true, archived: ARCHIVED_AT }, emptyUsage());
    renderKey();
    expect(await screen.findByText("KMS")).toBeInTheDocument();
  });

  it("lets a super admin set the kms flag", async () => {
    mocks.superAdmin.value = true;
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

describe("EncryptionKeyPage restart warnings", () => {
  it("warns on an External key whose provider chain ends at a Memory key", async () => {
    serve(CHAINED_KEY, emptyUsage());
    renderKey();
    expect(
      await screen.findByText(
        /This key doesn't load by itself after a restart \(a Memory key, or an External key whose provider chain ends at one\)\. .*until it loads again \(initialize it, or the Memory key its provider chain ends at\)\./,
      ),
    ).toBeInTheDocument();
    // The details say so too.
    expect(screen.getByText("Loads by Itself")).toBeInTheDocument();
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
    mocks.superAdmin.value = true;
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
        /The target key doesn't load by itself after a restart.*until the target key loads again/,
      ),
    ).toBeInTheDocument();
  });

  it("only notes the flag when the app key moves onto a key which loads by itself", async () => {
    mocks.superAdmin.value = true;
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

  it("leaves uninitializing the app key to super admins", async () => {
    serve({ ...MEMORY_KEY, app: true }, emptyUsage());
    renderKey();
    await deleteButton();
    expect(await uninitializeButton()).toBeDisabled();
    expect(
      screen.getByText(
        "This is the app key: uninitializing it takes a super admin.",
      ),
    ).toBeInTheDocument();
  });

  it("lets a super admin uninitialize the app key", async () => {
    mocks.superAdmin.value = true;
    serve({ ...MEMORY_KEY, app: true }, emptyUsage());
    renderKey();
    await deleteButton();
    await waitFor(async () => expect(await uninitializeButton()).toBeEnabled());
    expect(
      screen.queryByText(/uninitializing it takes a super admin/),
    ).not.toBeInTheDocument();
  });

  it("lets an admin uninitialize any other key", async () => {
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

  it("leaves the key file path to super admins", async () => {
    serve(DISK_KEY, emptyUsage());
    renderKey();
    // The delete button shows once the (admin) user is in.
    await deleteButton();
    expect(
      await screen.findByDisplayValue("/var/lib/cicada/disk.key"),
    ).toBeDisabled();
    expect(
      screen.getByText(/Only a super admin can set a Disk key's file/),
    ).toBeInTheDocument();
  });

  it("lets a super admin move the key file", async () => {
    mocks.superAdmin.value = true;
    serve(DISK_KEY, emptyUsage());
    renderKey();
    await deleteButton();
    const path = await screen.findByDisplayValue("/var/lib/cicada/disk.key");
    await waitFor(() => expect(path).toBeEnabled());
    expect(
      screen.queryByText(/Only a super admin can set a Disk key's file/),
    ).not.toBeInTheDocument();
  });
});

describe("EncryptionKeyPage key provider move", () => {
  const LOCKED =
    /The app secrets \(TOTP, login provider client secrets\) load through this key: only a super admin can move it\./;
  /** An External key on PROVIDER which loads by itself. */
  const EXTERNAL_KEY = { ...CHAINED_KEY, self_loading: true };

  it("leaves moving the app key to super admins", async () => {
    serve({ ...EXTERNAL_KEY, app: true }, emptyUsage());
    renderKey();
    expect(await screen.findByText(LOCKED)).toBeInTheDocument();
  });

  it("leaves moving a key the app key loads through to super admins", async () => {
    // app -> provider kp0 -> bootstrap key k1 (this key).
    const appKey = {
      ...EXTERNAL_KEY,
      id: "app",
      name: "app-key",
      app: true,
      provider: "kp0",
    };
    serve(EXTERNAL_KEY, emptyUsage(), OTHER_KEY, {
      keys: [appKey, EXTERNAL_KEY],
      providers: [{ ...PROVIDER, id: "kp0", encryption_key: "k1" }, PROVIDER],
    });
    renderKey();
    expect(await screen.findByText(LOCKED)).toBeInTheDocument();
  });

  it("lets an admin move any other key", async () => {
    serve(EXTERNAL_KEY, emptyUsage());
    renderKey();
    await screen.findByText(/Move key initialization to another/);
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith(
        "ListKeyProviders",
        expect.anything(),
      ),
    );
    expect(screen.queryByText(LOCKED)).not.toBeInTheDocument();
  });

  it("lets a super admin move the app key", async () => {
    mocks.superAdmin.value = true;
    serve({ ...EXTERNAL_KEY, app: true }, emptyUsage());
    renderKey();
    await appKeySwitch();
    await waitFor(async () => expect(await appKeySwitch()).toBeEnabled());
    expect(screen.queryByText(LOCKED)).not.toBeInTheDocument();
  });
});
