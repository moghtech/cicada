import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CheckpointPage from "./checkpoint";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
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
      getUser: async () => ({ id: "admin", admin: true }),
    }),
  };
});
// Monaco needs a real browser; the sections around the header have
// their own reads and no part in these tests.
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  MonacoEditor: () => null,
  MonacoDiffEditor: () => null,
}));
vi.mock("@/components/checkpoint-table", () => ({ default: () => null }));
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/resource-selector", () => ({ default: () => null }));
vi.mock("@/components/confirm-checkpoint-save", () => ({
  default: () => null,
}));

const TARGET = { type: "Secret", id: "sec-1" };

const checkpoint = (id: string, name: string) => ({
  id,
  name,
  target: TARGET,
  description: "",
  encryption_key: "k1",
  data: `value at ${name}`,
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
});

/** The secret's chain, newest first (as ListCheckpoints sorts). */
const CHAIN = [checkpoint("cp-2", "second"), checkpoint("cp-1", "first")];

function serve() {
  mocks.read.mockImplementation(async (type, params) => {
    const p = params as Record<string, unknown>;
    switch (type) {
      case "GetCheckpoint":
        return CHAIN.find((c) => c.id === p.id);
      case "GetSecret":
        return {
          id: "sec-1",
          name: "DB_URL",
          environment: "env-1",
          environment_name: "app",
          encryption_key: "k1",
          data: "value at second",
        };
      case "ListCheckpoints": {
        const limit = (p.limit as number | undefined) ?? 0;
        return limit > 0 ? CHAIN.slice(0, limit) : CHAIN;
      }
      case "ListEncryptionKeys":
        return [{ id: "k1", name: "key-one", initialized: true }];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** The header's delete button (an icon button), once the page
 * shows the checkpoint `name`. */
async function deleteButton(name: string) {
  await screen.findAllByText(name, { exact: false });
  let button: HTMLButtonElement | null = null;
  await waitFor(() => {
    button =
      document.querySelector("[class*='lucide-trash']")?.closest("button") ??
      null;
    expect(button).not.toBeNull();
  });
  return button as unknown as HTMLButtonElement;
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

describe("CheckpointPage delete", () => {
  it("disables deleting the target's newest checkpoint, saying why", async () => {
    serve();
    renderApp(<CheckpointPage />, {
      path: "/checkpoints/:checkpoint",
      at: "/checkpoints/cp-2",
    });
    const button = await deleteButton("second");
    await waitFor(() => expect(button).toBeDisabled());
    fireEvent.mouseEnter(button.parentElement as HTMLElement);
    expect(
      await screen.findByText(
        "The newest checkpoint records the secret's current value and cannot be deleted.",
      ),
    ).toBeInTheDocument();
  });

  it("lets older checkpoints be deleted", async () => {
    serve();
    renderApp(<CheckpointPage />, {
      path: "/checkpoints/:checkpoint",
      at: "/checkpoints/cp-1",
    });
    const button = await deleteButton("first");
    // Once the newest lookup answered, the button stays enabled.
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith(
        "ListCheckpoints",
        expect.objectContaining({ limit: 1 }),
      ),
    );
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    expect(
      await screen.findByRole("button", { name: "Delete Checkpoint" }),
    ).toBeInTheDocument();
  });
});
