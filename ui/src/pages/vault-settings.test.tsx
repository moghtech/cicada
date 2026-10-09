import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import KeyProviderPage from "./key-provider";
import SecretProviderPage from "./secret-provider";

/** A Vault provider's settings (namespace, KV mount, AppRole mount)
 * on the secret and key provider pages: shown, changed, cleared with
 * an empty string, and refused as Core refuses them. */

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  superAdmin: { value: false },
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
      write: mocks.write,
      getUser: async () => ({
        id: "admin",
        admin: true,
        super_admin: mocks.superAdmin.value,
      }),
    }),
  };
});
// The sections around the config have their own reads and no part
// in these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/resource-selector", () => ({ default: () => null }));
vi.mock("@/pages/environments/mappings", () => ({ default: () => null }));
vi.mock("@/pages/encryption/keys", () => ({
  EncryptionKeysTable: () => null,
}));

const TIMESTAMPS = {
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
};

/** A Vault secret provider in the `admin` namespace. */
const SECRET_VAULT = {
  id: "sp1",
  name: "vault",
  kind: Types.SecretProviderKind.Vault,
  endpoint: "https://vault.test",
  namespace: "admin",
  credential_set: true,
  encryption_key: "k1",
  cache_ttl_secs: 120,
  ...TIMESTAMPS,
} as Types.SecretProviderRecord;

/** A Vault key provider with a KV mount. */
const KEY_VAULT = {
  id: "kp1",
  name: "vault-keys",
  kind: Types.KeyProviderKind.Vault,
  endpoint: "https://vault.test",
  kv_mount: "teams/a",
  credential_set: true,
  encryption_key: "boot",
  ...TIMESTAMPS,
} as Types.KeyProviderRecord;

function serve(record: object, keys: Types.EncryptionKeyEntity[] = []) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetSecretProvider":
      case "GetKeyProvider":
        return record;
      case "ListEncryptionKeys":
        return keys;
      case "ListArchivedEncryptionKeys":
        return [];
      case "ListKeyProviders":
        return [record];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockResolvedValue(record);
}

const renderSecretProvider = () =>
  renderApp(<SecretProviderPage />, {
    path: "/secret-providers/:secretProvider",
    at: "/secret-providers/sp1",
  });

const renderKeyProvider = () =>
  renderApp(<KeyProviderPage />, {
    path: "/key-providers/:keyProvider",
    at: "/key-providers/kp1",
  });

/** A config input by its label, once the user is in. */
async function setting(label: string, enabled = true) {
  const input = await screen.findByRole("textbox", { name: label });
  if (enabled) await waitFor(() => expect(input).toBeEnabled());
  return input as HTMLInputElement;
}

/** Save the config: its Save button, then the confirm dialog's. */
async function save() {
  fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.superAdmin.value = false;
});

describe("SecretProviderPage Vault settings", () => {
  it("shows the stored settings, empty when unset", async () => {
    serve(SECRET_VAULT);
    renderSecretProvider();
    expect(await setting("Vault Namespace")).toHaveValue("admin");
    expect(await setting("KV Mount")).toHaveValue("");
    expect(await setting("AppRole Mount")).toHaveValue("");
  });

  it("sends a new mount, and an empty string to clear one", async () => {
    serve(SECRET_VAULT);
    renderSecretProvider();
    fireEvent.change(await setting("KV Mount"), {
      target: { value: "teams/a" },
    });
    fireEvent.change(await setting("Vault Namespace"), {
      target: { value: "" },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecretProvider", {
        id: "sp1",
        kv_mount: "teams/a",
        namespace: "",
      }),
    );
  });

  it("refuses what Core refuses, in its words", async () => {
    serve(SECRET_VAULT);
    renderSecretProvider();
    fireEvent.change(await setting("AppRole Mount"), {
      target: { value: "approle" },
    });
    const refusal =
      "Invalid Vault 'approle_mount': an auth method is mounted under 'auth/', eg. 'auth/approle'";
    expect(await screen.findByText(refusal)).toBeVisible();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: refusal,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("shows none on another kind", async () => {
    serve({
      ...SECRET_VAULT,
      kind: Types.SecretProviderKind.Barbican,
      namespace: undefined,
      auth_endpoint: "https://keystone.test",
      credential_id: "app-cred",
    });
    renderSecretProvider();
    await screen.findByDisplayValue("https://keystone.test");
    expect(
      screen.queryByRole("textbox", { name: "Vault Namespace" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("textbox", { name: "KV Mount" }),
    ).not.toBeInTheDocument();
  });
});

describe("KeyProviderPage Vault settings", () => {
  it("sends a new namespace and AppRole mount", async () => {
    serve(KEY_VAULT);
    renderKeyProvider();
    expect(await setting("KV Mount")).toHaveValue("teams/a");
    fireEvent.change(await setting("Vault Namespace"), {
      target: { value: "admin/team-a" },
    });
    fireEvent.change(await setting("AppRole Mount"), {
      target: { value: "auth/team-approle" },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateKeyProvider", {
        id: "kp1",
        namespace: "admin/team-a",
        approle_mount: "auth/team-approle",
      }),
    );
  });

  it("says that a new KV mount moves where the keys are read", async () => {
    serve(KEY_VAULT);
    renderKeyProvider();
    await setting("KV Mount");
    expect(
      screen.getAllByText(
        /Every key on the provider is read under the new value/,
      ).length,
    ).toBeGreaterThan(0);
  });

  it("is a super admin's while keys live on the provider", async () => {
    serve(KEY_VAULT, [
      {
        id: "k1",
        name: "k1",
        kind: Types.EncryptionKeyKind.External,
        provider: "kp1",
      } as Types.EncryptionKeyEntity,
    ]);
    renderKeyProvider();
    for (const label of ["Vault Namespace", "KV Mount", "AppRole Mount"]) {
      const input = await setting(label, false);
      await waitFor(() => expect(input).toBeDisabled());
    }
  });
});
