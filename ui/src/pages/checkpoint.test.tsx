import { installDomShims, renderApp } from "@/test/render";
import {
  act,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { focusManager } from "@tanstack/react-query";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CheckpointPage from "./checkpoint";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  writeRequest: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: true,
  /** The `write` of the secret's environment. */
  write: true,
  /** The secret's `archived` timestamp, when archived. */
  archived: undefined as string | undefined,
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
      write: mocks.writeRequest,
      getUser: async () => ({ id: "user", admin: mocks.admin }),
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
// A selector is a button named by its type (or placeholder).
vi.mock("@/components/resource-selector", () => ({
  default: ({
    type,
    placeholder,
    disabled,
  }: {
    type: string;
    placeholder?: string;
    disabled?: boolean;
  }) => <button disabled={disabled}>{placeholder ?? type}</button>,
}));
vi.mock("@/components/confirm-checkpoint-save", () => ({
  default: () => <button>Restore</button>,
}));
// A file's breadcrumbs name its filesystem, once read.
vi.mock("@/components/node-breadcrumbs", () => ({
  default: ({ filesystem }: { filesystem?: { name: string } }) => (
    <span>{filesystem?.name}</span>
  ),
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
          archived: mocks.archived,
        };
      case "ListCheckpoints": {
        const limit = (p.limit as number | undefined) ?? 0;
        return limit > 0 ? CHAIN.slice(0, limit) : CHAIN;
      }
      case "ListEncryptionKeys":
        return [{ id: "k1", name: "key-one", initialized: true }];
      case "GetEnvironment":
        return { id: "env-1", name: "app", path: "app", write: mocks.write };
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
  mocks.admin = true;
  mocks.write = true;
  mocks.archived = undefined;
  CHAIN[1].description = "";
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
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Delete Checkpoint",
      }),
    ).toBeInTheDocument();
  });
});

describe("CheckpointPage access", () => {
  const renderPage = () =>
    renderApp(<CheckpointPage />, {
      path: "/checkpoints/:checkpoint",
      at: "/checkpoints/cp-1",
    });

  it("leaves rename, delete and the key to admins", async () => {
    mocks.admin = false;
    serve();
    renderPage();
    const key = await screen.findByRole("button", { name: "EncryptionKey" });
    await waitFor(() => expect(key).toBeDisabled());
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
    // The environment is writable: restoring is a write to it.
    expect(screen.getByRole("button", { name: "Restore" })).toBeInTheDocument();
  });

  it("offers them to an admin", async () => {
    serve();
    renderPage();
    const key = await screen.findByRole("button", { name: "EncryptionKey" });
    await waitFor(() => expect(key).toBeEnabled());
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
    await deleteButton("first");
  });

  it("offers no restore without write access to the environment", async () => {
    mocks.admin = false;
    mocks.write = false;
    serve();
    renderPage();
    await screen.findByRole("button", { name: "EncryptionKey" });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith(
        "GetEnvironment",
        expect.objectContaining({ environment: "env-1" }),
      ),
    );
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "Restore" }),
      ).not.toBeInTheDocument(),
    );
  });
});

describe("CheckpointPage description", () => {
  const renderPage = () =>
    renderApp(<CheckpointPage />, {
      path: "/checkpoints/:checkpoint",
      at: "/checkpoints/cp-1",
    });

  it("lets an admin describe the checkpoint", async () => {
    serve();
    mocks.writeRequest.mockImplementation(async (type, params) => {
      if (type !== "UpdateCheckpoint") {
        throw new Error(`unexpected write ${type}`);
      }
      Object.assign(CHAIN[1], params);
      return CHAIN[1];
    });
    renderPage();
    const input = await screen.findByRole("textbox", { name: "Description" });
    fireEvent.change(input, {
      target: { value: "known good before cutover" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(mocks.writeRequest).toHaveBeenCalledWith("UpdateCheckpoint", {
        id: "cp-1",
        description: "known good before cutover",
      }),
    );
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Save" })).toBeDisabled(),
    );
    expect(input).toHaveValue("known good before cutover");
  });

  it("shows anyone else the description, without the input", async () => {
    mocks.admin = false;
    CHAIN[1].description = "known good before cutover";
    serve();
    renderPage();
    expect(
      await screen.findByText("known good before cutover"),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "EncryptionKey" }),
      ).toBeDisabled(),
    );
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
  });
});

describe("CheckpointPage archived target", () => {
  it("offers no rollback until the target is restored", async () => {
    mocks.archived = "2026-10-07T10:00:00Z";
    serve();
    renderApp(<CheckpointPage />, {
      path: "/checkpoints/:checkpoint",
      at: "/checkpoints/cp-1",
    });
    expect(
      await screen.findByText(
        "The secret is archived: restore it first to roll it back.",
      ),
    ).toBeInTheDocument();
    // Writable environment and all: the archived secret takes no
    // writes.
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith(
        "GetEnvironment",
        expect.objectContaining({ environment: "env-1" }),
      ),
    );
    expect(
      screen.queryByRole("button", { name: "Restore" }),
    ).not.toBeInTheDocument();
  });
});

describe("CheckpointPage refetch", () => {
  afterEach(() => focusManager.setFocused(undefined));

  it("stays on screen while its reads refetch in the background", async () => {
    serve();
    renderApp(<CheckpointPage />, {
      path: "/checkpoints/:checkpoint",
      at: "/checkpoints/cp-1",
    });
    await screen.findByRole("button", { name: "EncryptionKey" });

    // The next reads hang: a refocus refetches in the background.
    const reads = mocks.read.getMockImplementation()!;
    let release = () => {};
    const hanging = new Promise<void>((resolve) => (release = resolve));
    mocks.read.mockImplementation(async (type, params) => {
      await hanging;
      return reads(type, params);
    });
    mocks.read.mockClear();
    act(() => {
      focusManager.setFocused(false);
      focusManager.setFocused(true);
    });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith(
        "GetCheckpoint",
        expect.anything(),
      ),
    );
    expect(
      screen.getByRole("button", { name: "EncryptionKey" }),
    ).toBeInTheDocument();
    await act(async () => release());
  });
});

describe("CheckpointPage file target", () => {
  const FILE_CHECKPOINT = {
    ...checkpoint("cp-f", "before"),
    target: { type: "Node", id: "node-1" },
  };

  /** A file checkpoint, on a filesystem with `filesystem`'s fields. */
  function serveFile(filesystem: object) {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCheckpoint":
          return FILE_CHECKPOINT;
        case "GetNode":
          return {
            id: "node-1",
            name: "app.env",
            filesystem: "fs1",
            inode: 6,
            parent: 1,
            kind: "File",
            encryption_key: "k1",
            data: "value now",
          };
        case "GetFilesystem":
          return { id: "fs1", name: "configs", ...filesystem };
        case "ListCheckpoints":
          return [FILE_CHECKPOINT];
        case "ListEncryptionKeys":
          return [{ id: "k1", name: "key-one", initialized: true }];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
  }

  const renderPage = () =>
    renderApp(<CheckpointPage />, {
      path: "/checkpoints/:checkpoint",
      at: "/checkpoints/cp-f",
    });

  it("offers the rollback with write access to the filesystem", async () => {
    serveFile({ write: true });
    renderPage();
    expect(
      await screen.findByRole("button", { name: "Restore" }),
    ).toBeInTheDocument();
  });

  it("offers no rollback without it, nor on a sourced filesystem", async () => {
    for (const filesystem of [
      { write: false },
      { write: true, provider: "fp1" },
    ]) {
      serveFile(filesystem);
      const { unmount } = renderPage();
      // The filesystem has been read.
      await screen.findByText("configs");
      expect(screen.queryByRole("button", { name: "Restore" })).toBeNull();
      unmount();
    }
  });
});
