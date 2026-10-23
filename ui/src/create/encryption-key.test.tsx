import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateEncryptionKey from "./encryption-key";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The signed in user's admin flag: an absolute key file path is an
   * admin's alone. */
  admin: { value: true },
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
      getUser: async () => ({ id: "admin", admin: mocks.admin.value }),
    }),
  };
});

/** A persisted draft of a Disk key: a path on the Core host. */
function restoreDiskDraft() {
  window.localStorage.setItem(
    draftStorageKey("test-user", "create-encryption-key-draft-v4"),
    JSON.stringify({
      name: "disk-key",
      kind: Types.EncryptionKeyKind.Disk,
      cipher: Types.EncryptionKeyCipher.XChaCha20Poly1305,
      key: "",
      path: "/var/lib/cicada/disk.key",
      provider: "",
    }),
  );
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin.value = true;
  window.localStorage.clear();
});

async function openForm() {
  mocks.read.mockRejectedValue(new Error("unexpected read"));
  renderApp(<CreateEncryptionKey />);
  fireEvent.click(screen.getByRole("button", { name: "Create Key" }));
  await screen.findByLabelText(/^Name/);
}

/** The form's submit button. */
const submit = () =>
  screen.getByRole("button", { name: "Create Encryption Key" });

describe("CreateEncryptionKey on a Cicada provider", () => {
  const provider = {
    id: "kp1",
    name: "b-kms",
    kind: Types.ProviderKind.Cicada,
  } as unknown as Types.ProviderRecord;

  async function openLockedForm() {
    mocks.read.mockRejectedValue(new Error("unexpected read"));
    mocks.write.mockResolvedValue({ id: "k1", name: "wrapped", key: "m" });
    renderApp(<CreateEncryptionKey provider={provider} />);
    fireEvent.click(screen.getByRole("button", { name: "Create Key" }));
    await screen.findByLabelText(/^Name/);
  }

  it("requires key_id and sends exactly the Cicada fields", async () => {
    await openLockedForm();
    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: "wrapped" },
    });
    // The remote encryption key is required.
    expect(submit()).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/^Remote Encryption Key/), {
      target: { value: "kms-key" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    // Exactly the Cicada fields: no `path`, no other kind's
    // leftovers, `key` stripped while empty.
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateEncryptionKey", {
        name: "wrapped",
        kind: Types.EncryptionKeyKind.External,
        cipher: Types.EncryptionKeyCipher.XChaCha20Poly1305,
        provider: "kp1",
        key_id: "kms-key",
      }),
    );
  });

  it("sends a provided pre-existing key along", async () => {
    await openLockedForm();
    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: "wrapped-2" },
    });
    fireEvent.change(screen.getByLabelText(/^Remote Encryption Key/), {
      target: { value: "enckey_remote" },
    });
    fireEvent.change(screen.getByLabelText(/Pre-existing Key/), {
      target: { value: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateEncryptionKey",
        expect.objectContaining({
          key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          key_id: "enckey_remote",
          provider: "kp1",
        }),
      ),
    );
  });
});

describe("CreateEncryptionKey pre-existing key", () => {
  it("hides the typed key material", async () => {
    await openForm();
    expect(screen.getByLabelText(/^Pre-existing Key/)).toHaveAttribute(
      "type",
      "password",
    );
  });
});

describe("CreateEncryptionKey Disk keys", () => {
  it("keeps absolute paths to admins, and takes the rest", async () => {
    mocks.admin.value = false;
    mocks.write.mockResolvedValue({ id: "k1", name: "disk-key", key: "m" });
    restoreDiskDraft();
    await openForm();
    // The restored draft names an absolute path on the Core host.
    const path = await screen.findByLabelText(/Key File Path/);
    expect(path).toBeEnabled();
    expect(submit()).toBeDisabled();
    fireEvent.submit(submit().closest("form")!);
    expect(
      await screen.findByText(/^Only an admin can set an absolute path/),
    ).toBeVisible();
    expect(mocks.write).not.toHaveBeenCalled();
    // A file in the key directory is anyone's who creates keys.
    fireEvent.change(path, { target: { value: "team/disk.ec" } });
    await waitFor(() => expect(submit()).toBeEnabled());
    // And so is none: Core names the file after the key.
    fireEvent.change(path, { target: { value: "" } });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateEncryptionKey",
        expect.objectContaining({
          name: "disk-key",
          kind: Types.EncryptionKeyKind.Disk,
        }),
      ),
    );
    expect(mocks.write.mock.calls[0][1]).not.toHaveProperty("path");
  });

  it("lets an admin name an absolute path", async () => {
    restoreDiskDraft();
    await openForm();
    await waitFor(() =>
      expect(screen.getByLabelText(/Key File Path/)).toBeEnabled(),
    );
    expect(
      screen.queryByText(/^Only an admin can set an absolute path/),
    ).not.toBeInTheDocument();
    expect(submit()).toBeEnabled();
  });
});

describe("CreateEncryptionKey on a Vault provider", () => {
  const provider = (kv_mount?: string) =>
    ({
      id: "kp1",
      name: "vault-keys",
      kind: Types.ProviderKind.Vault,
      kv_mount,
    }) as unknown as Types.ProviderRecord;

  async function openLockedForm(record: Types.ProviderRecord) {
    mocks.read.mockRejectedValue(new Error("unexpected read"));
    mocks.write.mockResolvedValue({ id: "k1", name: "k1" });
    renderApp(<CreateEncryptionKey provider={record} />);
    fireEvent.click(screen.getByRole("button", { name: "Create Key" }));
    await screen.findByLabelText(/^Name/);
    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: "k1" },
    });
  }

  it("takes a location under the provider's KV mount", async () => {
    await openLockedForm(provider("teams/a"));
    fireEvent.change(screen.getByLabelText(/^KV Path/), {
      target: { value: "k1" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateEncryptionKey",
        expect.objectContaining({ provider: "kp1", path: "k1" }),
      ),
    );
  });

  it("needs the mount in the path without one", async () => {
    await openLockedForm(provider());
    fireEvent.change(screen.getByLabelText(/^KV Path/), {
      target: { value: "k1" },
    });
    fireEvent.submit(submit().closest("form")!);
    expect(await screen.findByText(/full location/)).toBeVisible();
    expect(mocks.write).not.toHaveBeenCalled();
  });
});
