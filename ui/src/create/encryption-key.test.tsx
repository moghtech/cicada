import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateEncryptionKey from "./encryption-key";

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

/** A persisted draft of a Disk key: a path on the Core host. */
function restoreDiskDraft() {
  window.localStorage.setItem(
    "create-encryption-key-draft-v4",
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
  mocks.superAdmin.value = false;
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

describe("CreateEncryptionKey Disk keys", () => {
  it("keeps a restored Disk key draft from a plain admin", async () => {
    restoreDiskDraft();
    await openForm();
    expect(
      await screen.findByText(/^Only a super admin can set a Disk key's file/),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText(/Key File Path/)).not.toBeInTheDocument();
    expect(submit()).toBeDisabled();
  });

  it("lets a super admin create a Disk key", async () => {
    mocks.superAdmin.value = true;
    restoreDiskDraft();
    await openForm();
    await waitFor(() =>
      expect(screen.getByLabelText(/Key File Path/)).toBeEnabled(),
    );
    expect(
      screen.queryByText(/^Only a super admin can set a Disk key's file/),
    ).not.toBeInTheDocument();
    expect(submit()).toBeEnabled();
  });
});
