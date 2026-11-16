import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateEncryptionKey from "./index";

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

/** Persists a draft of the create form. */
function restoreDraft(draft: object) {
  window.localStorage.setItem(
    draftStorageKey("test-user", "create-encryption-key-draft-v5"),
    JSON.stringify({
      cipher: Types.EncryptionKeyCipher.XChaCha20Poly1305,
      key: "",
      path: "",
      provider: "",
      parts: [],
      ...draft,
    }),
  );
}

/** A persisted draft of a Disk key: a path on the Core host. */
function restoreDiskDraft() {
  restoreDraft({
    name: "disk-key",
    kind: Types.EncryptionKeyKind.Disk,
    path: "/var/lib/cicada/disk.key",
  });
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

  it("refuses a name the key file cannot take while the path is empty", async () => {
    restoreDraft({ name: "team/prod", kind: Types.EncryptionKeyKind.Disk });
    await openForm();
    await waitFor(() => expect(submit()).toBeDisabled());
    fireEvent.submit(submit().closest("form")!);
    expect(
      await screen.findByText(/^A Disk key without a path names its key file/),
    ).toBeVisible();
    // With a path, the name is the key's alone.
    fireEvent.change(screen.getByLabelText(/Key File Path/), {
      target: { value: "team/prod.ec" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
  });

  it("refuses a relative path leaving the key directory", async () => {
    restoreDraft({
      name: "prod",
      kind: Types.EncryptionKeyKind.Disk,
      path: "../other.ec",
    });
    await openForm();
    fireEvent.submit(submit().closest("form")!);
    expect(
      await screen.findByText(/^A relative path names a key file inside/),
    ).toBeVisible();
    expect(submit()).toBeDisabled();
    expect(mocks.write).not.toHaveBeenCalled();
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

describe("CreateEncryptionKey Split keys", () => {
  /** The keys listed: the parts to pick from. */
  const KEYS = [
    { id: "k1", name: "key-one", kind: Types.EncryptionKeyKind.Memory },
    { id: "k2", name: "key-two", kind: Types.EncryptionKeyKind.Disk },
    { id: "k3", name: "key-three", kind: Types.EncryptionKeyKind.Disk },
  ];

  /** Serves the keys, and what a non-admin holds (`GetMyAccess`). */
  function serve(grants: { capability: string; ids: string[] }[] = []) {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "ListEncryptionKeys":
          return KEYS;
        case "GetMyAccess":
          return {
            admin: mocks.admin.value,
            grants: grants.map((grant) => ({ ...grant, all: false })),
          };
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
  }

  /** Opens the form on a Split key draft; the other kinds' fields
   * hold leftovers, which must not be sent. */
  async function openSplitForm() {
    restoreDraft({
      name: "split-key",
      kind: Types.EncryptionKeyKind.Split,
      path: "/var/lib/cicada/left-over.key",
      provider: "kp1",
    });
    renderApp(<CreateEncryptionKey />);
    fireEvent.click(screen.getByRole("button", { name: "Create Key" }));
    await screen.findByLabelText(/^Name/);
  }

  /** Opens the parts picker. */
  const openParts = () =>
    fireEvent.click(screen.getByRole("combobox", { name: /^Parts/ }));

  it("sends the picked parts, and nothing of the other kinds", async () => {
    serve();
    mocks.write.mockResolvedValue({
      id: "k9",
      name: "split-key",
      kind: Types.EncryptionKeyKind.Split,
      key: null,
    });
    await openSplitForm();
    openParts();
    fireEvent.click(await screen.findByRole("option", { name: "key-one" }));
    // One part is no split.
    expect(submit()).toBeDisabled();
    fireEvent.click(screen.getByRole("option", { name: "key-two" }));
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateEncryptionKey", {
        name: "split-key",
        kind: Types.EncryptionKeyKind.Split,
        cipher: Types.EncryptionKeyCipher.XChaCha20Poly1305,
        parts: ["k1", "k2"],
      }),
    );
    // No key material is shown: the form closes.
    await waitFor(() =>
      expect(screen.queryByLabelText(/^Name/)).not.toBeInTheDocument(),
    );
  });

  it("sends a provided pre-existing key along", async () => {
    serve();
    mocks.write.mockResolvedValue({ id: "k9", name: "split-key" });
    await openSplitForm();
    openParts();
    fireEvent.click(await screen.findByRole("option", { name: "key-one" }));
    fireEvent.click(screen.getByRole("option", { name: "key-two" }));
    fireEvent.change(screen.getByLabelText(/^Pre-existing Key/), {
      target: { value: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateEncryptionKey",
        expect.objectContaining({
          key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          parts: ["k1", "k2"],
        }),
      ),
    );
  });

  /** The attach filter runs over every key listed, not over the
   * selector's first page. */
  it("offers the attachable keys past the first page of the listing", async () => {
    mocks.admin.value = false;
    const many = Array.from({ length: 14 }, (_, i) => ({
      id: `k${i + 1}`,
      name: `key-${String(i + 1).padStart(2, "0")}`,
      kind: Types.EncryptionKeyKind.Disk,
    }));
    mocks.read.mockImplementation(async (type, params) => {
      switch (type) {
        case "ListEncryptionKeys": {
          // A page as Core answers it: `limit` 0 is every key.
          const { limit } = params as { limit?: number };
          return limit ? many.slice(0, limit) : many;
        }
        case "GetMyAccess":
          return {
            admin: false,
            grants: [
              {
                capability: "encryption_key:attach",
                all: false,
                ids: ["k12", "k13"],
              },
            ],
          };
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    await openSplitForm();
    openParts();
    await screen.findByRole("option", { name: "key-12" });
    expect(
      screen.getAllByRole("option").map((option) => option.textContent),
    ).toEqual(["key-12", "key-13"]);
  });

  /** A part is referenced: it takes `encryption_key:attach` on it. */
  it("offers the keys the client may attach", async () => {
    mocks.admin.value = false;
    serve([{ capability: "encryption_key:attach", ids: ["k1", "k3"] }]);
    await openSplitForm();
    openParts();
    await screen.findByRole("option", { name: "key-one" });
    expect(
      screen.getAllByRole("option").map((option) => option.textContent),
    ).toEqual(["key-one", "key-three"]);
  });

  it("sends no parts for another kind", async () => {
    serve();
    mocks.write.mockResolvedValue({ id: "k1", name: "disk-key", key: "m" });
    restoreDraft({
      name: "disk-key",
      kind: Types.EncryptionKeyKind.Disk,
      parts: ["k1", "k2"],
    });
    renderApp(<CreateEncryptionKey />);
    fireEvent.click(screen.getByRole("button", { name: "Create Key" }));
    await screen.findByLabelText(/^Name/);
    expect(
      screen.queryByRole("combobox", { name: /^Parts/ }),
    ).not.toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateEncryptionKey", {
        name: "disk-key",
        kind: Types.EncryptionKeyKind.Disk,
        cipher: Types.EncryptionKeyCipher.XChaCha20Poly1305,
      }),
    );
  });
});
