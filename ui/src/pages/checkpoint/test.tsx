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
import CheckpointPage from "./index";
import { Types } from "cicada_client";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  writeRequest: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: true,
  /** Whether a member writes the secrets of the secret's
   * environment (a writer's capabilities there, or a reader's). */
  write: true,
  /** More capabilities a member holds there. */
  extra: [] as string[],
  /** The secret's `archived` timestamp, when archived. */
  archived: undefined as string | undefined,
  /** The props the restore's save confirm was last given. */
  restoreProps: undefined as Record<string, unknown> | undefined,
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
// Monaco needs a real browser: a plain element holding the value.
// The sections around the header have their own reads and no part
// in these tests.
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  MonacoEditor: ({ value }: { value: string }) => (
    <pre data-testid="editor">{value}</pre>
  ),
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
  default: (props: { disabled?: boolean }) => {
    mocks.restoreProps = props;
    return <button disabled={props.disabled}>Restore</button>;
  },
}));
// A file's breadcrumbs name its filesystem, once read.
vi.mock("@/components/node-breadcrumbs", () => ({
  default: ({ filesystem }: { filesystem?: { name: string } }) => (
    <span>{filesystem?.name}</span>
  ),
}));

const TARGET = { type: "Secret", id: "sec-1" };

const {
  SecretList,
  SecretRead,
  SecretCreate,
  SecretUpdate,
  SecretDelete,
  SecretRestore,
} = Types.Capability;

/** The capabilities the client holds on the secret's environment:
 * an admin every one, a member a writer's or a reader's, plus
 * `extra`. */
const environmentCapabilities = () =>
  mocks.admin
    ? Object.values(Types.Capability)
    : [
        ...(mocks.write
          ? [
              SecretList,
              SecretRead,
              SecretCreate,
              SecretUpdate,
              SecretDelete,
              SecretRestore,
            ]
          : [SecretList, SecretRead]),
        ...mocks.extra,
      ];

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

/** A record without its contents, as the info reads answer. */
const info = <T extends { data?: string }>({ data: _, ...rest }: T) => rest;

function serve() {
  const secret = () => ({
    id: "sec-1",
    name: "DB_URL",
    environment: "env-1",
    environment_name: "app",
    encryption_key: "k1",
    data: "value at second",
    archived: mocks.archived,
  });
  mocks.read.mockImplementation(async (type, params) => {
    const p = params as Record<string, unknown>;
    switch (type) {
      case "GetCheckpointInfo": {
        const found = CHAIN.find((c) => c.id === p.id);
        return found && info(found);
      }
      case "GetCheckpoint":
        return CHAIN.find((c) => c.id === p.id);
      case "GetSecretInfo":
        return info(secret());
      case "GetSecret":
        return secret();
      case "ListCheckpoints": {
        const limit = (p.limit as number | undefined) ?? 0;
        return limit > 0 ? CHAIN.slice(0, limit) : CHAIN;
      }
      case "ListEncryptionKeys":
        return [{ id: "k1", name: "key-one", initialized: true }];
      case "GetEnvironment":
        return {
          id: "env-1",
          name: "app",
          path: "app",
          capabilities: environmentCapabilities(),
        };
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
  mocks.extra = [];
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

  it("leaves rename, delete and the key to the checkpoint capabilities", async () => {
    mocks.admin = false;
    serve();
    renderPage();
    const key = await screen.findByRole("button", { name: "EncryptionKey" });
    await waitFor(() => expect(key).toBeDisabled());
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
    // `secret:update` on the environment: restoring is a write to it
    // (of the contents, read once the environment says so).
    expect(
      await screen.findByRole("button", { name: "Restore" }),
    ).toBeInTheDocument();
  });

  it("offers rename and the key with checkpoint:update, the delete with checkpoint:delete", async () => {
    mocks.admin = false;
    mocks.extra = [Types.Capability.CheckpointUpdate];
    serve();
    renderPage();
    const key = await screen.findByRole("button", { name: "EncryptionKey" });
    await waitFor(() => expect(key).toBeEnabled());
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
  });

  it("offers them to an admin", async () => {
    serve();
    renderPage();
    const key = await screen.findByRole("button", { name: "EncryptionKey" });
    await waitFor(() => expect(key).toBeEnabled());
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
    await deleteButton("first");
  });

  it("offers no restore without secret:update on the environment", async () => {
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

  it("lets an admin (checkpoint:update) describe the checkpoint", async () => {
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

  const FILE = {
    id: "node-1",
    name: "app.env",
    filesystem: "fs1",
    inode: 6,
    parent: 1,
    kind: "File",
    encryption_key: "k1",
    data: "value now",
  };

  /** A file checkpoint, on a filesystem with `filesystem`'s fields. */
  function serveFile(filesystem: object) {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCheckpointInfo":
          return info(FILE_CHECKPOINT);
        case "GetCheckpoint":
          return FILE_CHECKPOINT;
        case "GetNodeInfo":
          return { ...info(FILE), size: 9 };
        case "GetNode":
          return FILE;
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

  it("offers the rollback with file:read and file:update on the filesystem", async () => {
    serveFile({
      capabilities: [Types.Capability.FileRead, Types.Capability.FileUpdate],
    });
    renderPage();
    expect(
      await screen.findByRole("button", { name: "Restore" }),
    ).toBeInTheDocument();
  });

  /** A rollback writes the checkpoint's contents back: reading them
   * takes file:read. */
  it("offers no rollback without them, nor on a sourced filesystem", async () => {
    for (const filesystem of [
      { capabilities: [Types.Capability.FileList, Types.Capability.FileRead] },
      {
        capabilities: [Types.Capability.FileList, Types.Capability.FileUpdate],
      },
      {
        capabilities: [Types.Capability.FileRead, Types.Capability.FileUpdate],
        provider: "fp1",
      },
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

describe("CheckpointPage without the read", () => {
  const { SecretList, SecretUpdate, CheckpointUpdate } = Types.Capability;

  /** A member holding `capabilities` on the secret's environment
   * (and `encryption_key:list` with `listKeys`), its key
   * `initialized` or not. */
  function serveMember(
    capabilities: Types.Capability[],
    initialized = true,
    listKeys = true,
  ) {
    mocks.admin = false;
    serve();
    const reads = mocks.read.getMockImplementation()!;
    mocks.read.mockImplementation(async (type, params) =>
      type === "GetEnvironment"
        ? { id: "env-1", name: "app", path: "app", capabilities }
        : type === "GetMyAccess"
          ? {
              admin: false,
              grants: listKeys
                ? [{ capability: "encryption_key:list", all: true, ids: [] }]
                : [],
            }
          : type === "ListEncryptionKeys"
            ? [{ id: "k1", name: "key-one", kind: "Disk", initialized }]
            : reads(type, params),
    );
    renderApp(<CheckpointPage />, {
      path: "/checkpoints/:checkpoint",
      at: "/checkpoints/cp-1",
    });
  }

  it("shows a client that only lists the checkpoint without its contents", async () => {
    serveMember([SecretList]);
    expect(
      await screen.findByText(
        "The contents stay hidden: reading them takes secret:read.",
      ),
    ).toBeInTheDocument();
    // The checkpoint and its secret, from their metadata.
    expect(screen.getAllByText("first").length).toBeGreaterThan(0);
    expect(screen.getAllByText("DB_URL").length).toBeGreaterThan(0);
    // Neither comparing (another checkpoint's contents) nor a
    // rollback (it writes these contents back).
    expect(
      screen.queryByRole("button", { name: "Compare" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Restore" }),
    ).not.toBeInTheDocument();
    expect(mocks.read).toHaveBeenCalledWith("GetCheckpointInfo", {
      id: "cp-1",
    });
    for (const read of ["GetCheckpoint", "GetSecret"]) {
      expect(mocks.read).not.toHaveBeenCalledWith(read, expect.anything());
    }
  });

  it("leaves the rollback to a reader, writing alone", async () => {
    serveMember([SecretList, SecretUpdate]);
    await screen.findByText(/The contents stay hidden/);
    expect(
      screen.queryByRole("button", { name: "Restore" }),
    ).not.toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith(
      "GetCheckpoint",
      expect.anything(),
    );
  });

  /** Naming, describing and re-keying the checkpoint read none of
   * its contents. */
  it("still offers the checkpoint's own edits with checkpoint:update", async () => {
    serveMember([SecretList, CheckpointUpdate]);
    const key = await screen.findByRole("button", { name: "EncryptionKey" });
    await waitFor(() => expect(key).toBeEnabled());
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
    expect(
      screen.getByRole("textbox", { name: "Description" }),
    ).toBeInTheDocument();
  });

  it("tells a client that does not read it that its key is not loaded", async () => {
    serveMember([SecretList], false);
    expect(
      await screen.findByText(/Failed to read data: missing encryption key/),
    ).toBeInTheDocument();
  });

  /** ListEncryptionKeys takes `encryption_key:list`: the key's state
   * stays unknown without it, and nothing is refused on the way. */
  it("reads no key listing without encryption_key:list", async () => {
    serveMember([SecretList], false, false);
    expect(
      await screen.findByText(/The contents stay hidden/),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListEncryptionKeys",
      expect.anything(),
    );
  });
});

describe("CheckpointPage contents", () => {
  /** Core's answer to a read whose key fails to load (an unreachable
   * KMS): an error, not the contents. */
  const UNREACHABLE = {
    status: 503,
    result: { error: "Failed to reach the KMS", trace: [] },
  };

  /** The page of `cp-1`, `override` answering reads before `serve`. */
  function renderWith(
    override: (type: string, params: unknown) => unknown = () => undefined,
  ) {
    serve();
    const reads = mocks.read.getMockImplementation()!;
    mocks.read.mockImplementation(
      async (type, params) =>
        (await override(type, params)) ?? reads(type, params),
    );
    renderApp(<CheckpointPage />, {
      path: "/checkpoints/:checkpoint",
      at: "/checkpoints/cp-1",
    });
  }

  it("shows a failed read as the error, never empty contents", async () => {
    renderWith((type) => {
      if (type === "GetCheckpoint") throw UNREACHABLE;
    });
    expect(
      await screen.findByText("Failed to reach the KMS"),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    // Nothing to roll back to.
    expect(screen.queryByRole("button", { name: "Restore" })).toBeNull();
    expect(screen.queryByText(/missing encryption key/)).toBeNull();
  });

  it("names the key the checkpoint carries while it awaits initialization", async () => {
    mocks.admin = false;
    renderWith((type) => {
      switch (type) {
        case "GetMyAccess":
          return { admin: false, grants: [] };
        case "GetCheckpoint":
          // The key isn't loaded: Core answers without the data.
          return {
            ...CHAIN[1],
            data: undefined,
            encryption_key_name: "key-one",
          };
      }
    });
    expect(
      await screen.findByText(/Failed to read data: missing encryption key/),
    ).toHaveTextContent(/key key-one$/);
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Restore" })).toBeNull();
    // Without encryption_key:list: no listing.
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListEncryptionKeys",
      expect.anything(),
    );
  });

  /** A create's first checkpoint has no name unless the request gave
   * one: it shows as any unnamed checkpoint. */
  it("shows an unnamed checkpoint as Checkpoint, its title too", async () => {
    renderWith((type, params) => {
      const unnamed = { ...CHAIN[1], name: "" };
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetCheckpointInfo":
          return (params as { id: string }).id === "cp-1"
            ? info(unnamed)
            : undefined;
        case "GetCheckpoint":
          return (params as { id: string }).id === "cp-1" ? unnamed : undefined;
      }
    });
    expect((await screen.findAllByText("Checkpoint")).length).toBeGreaterThan(
      0,
    );
    await waitFor(() =>
      expect(document.title).toBe("Checkpoint | DB_URL | Cicada"),
    );
  });

  /** Core keeps a named checkpoint beyond the retention: the
   * restore's own checkpoint is named only by the user. */
  it("gives the restore's checkpoint no name of its own", async () => {
    renderWith();
    await screen.findByRole("button", { name: "Restore" });
    expect(mocks.restoreProps).toMatchObject({
      initDescription: 'Restored contents at checkpoint "first"',
    });
    expect(mocks.restoreProps).not.toHaveProperty("initName");
  });

  it("restores an empty checkpoint", async () => {
    renderWith((type) => {
      if (type === "GetCheckpoint") return { ...CHAIN[1], data: "" };
    });
    expect(
      await screen.findByRole("button", { name: "Restore" }),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Restore" })).toBeEnabled(),
    );
    expect(screen.getByTestId("editor")).toBeEmptyDOMElement();
  });

  /** Core answers the target secret's read 409 while its key awaits
   * initialization (the secret moved onto another key than the
   * checkpoint's): the key's notice, no restore over an unknown
   * value. */
  it("shows the target secret's missing key, restoring nothing over it", async () => {
    renderWith((type) => {
      if (type === "GetSecretInfo") {
        return {
          id: "sec-1",
          name: "DB_URL",
          environment: "env-1",
          environment_name: "app",
          encryption_key: "k2",
          encryption_key_name: "mem-key",
        };
      }
      if (type === "GetSecret") {
        throw {
          status: 409,
          result: {
            error:
              "Encryption key 'mem-key' awaits initialization: the value of secret 'DB_URL' cannot be read until it is initialized",
            trace: ["Encryption key not initialized"],
          },
        };
      }
      if (type === "ListEncryptionKeys") {
        return [
          { id: "k1", name: "key-one", initialized: true },
          { id: "k2", name: "mem-key", initialized: false },
        ];
      }
    });
    expect(
      await screen.findByText(/Failed to read data: missing encryption key/),
    ).toHaveTextContent(/key mem-key$/);
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Restore" })).toBeDisabled();
  });

  /** The restore diffs the checkpoint against the target's current
   * value: never against one that failed to read. */
  it("restores nothing over a target that failed to read", async () => {
    renderWith((type) => {
      if (type === "GetSecret") throw UNREACHABLE;
    });
    expect(
      await screen.findByText("Failed to reach the KMS"),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Restore" })).toBeDisabled();
  });
});
