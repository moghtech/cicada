import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import EncryptionKeyPage from "./encryption-key";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

// The app entry (mounts the app and imports its styles).
vi.mock("@/main", () => ({ CICADA_BASE_URL: "http://cicada.test" }));
vi.mock("mogh_auth_client", () => ({
  LOGIN_TOKENS: { jwt: () => "test-jwt" },
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      read: mocks.read,
      getUser: async () => ({ id: "admin", admin: true }),
    }),
  };
});
// The sections around the header have their own reads and no part
// in these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/resource-selector", () => ({ default: () => null }));
vi.mock("@/components/initialize-encryption-key", () => ({
  default: () => null,
}));

const KEY = {
  id: "k1",
  name: "key-one",
  kind: Types.EncryptionKeyKind.Database,
  initialized: true,
  default: false,
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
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

function serve(
  key: typeof KEY & { archived?: string },
  usage: Types.GetEncryptionKeyUsageResponse,
) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetEncryptionKey":
        return key;
      case "GetEncryptionKeyUsage":
        return usage;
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
