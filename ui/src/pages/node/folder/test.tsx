import { installDomShims, renderApp } from "@/test/render";
import { rowOf } from "@/test/rows";
import {
  act,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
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
import FolderPage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
  getUser: vi.fn(),
  /** What GetFilesystem answers (the node links read it). */
  filesystem: undefined as unknown,
  /** What ListNodes answers. */
  children: [] as unknown[],
  /** What GetCoreInfo answers. */
  coreInfo: { title: "Cicada" } as object,
  /** The grants GetMyAccess answers a member with. */
  grants: [] as unknown[],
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
      getUser: mocks.getUser,
    }),
  };
});
// A selector is a button named by its type, a sync a plain button;
// the sections around the config have their own reads.
vi.mock("@/components/resource-selector", () => ({
  default: ({ type, disabled }: { type: string; disabled?: boolean }) => (
    <button disabled={disabled}>{type}</button>
  ),
}));
vi.mock("@/components/sync-filesystem", () => ({
  default: () => <button>Sync</button>,
}));
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/create/node", () => ({
  default: ({ kind }: { kind: string }) => <button>Create {kind}</button>,
}));

/** A filesystem sourced from a provider, without a key yet, on
 * which the client holds every capability (as an admin does). */
const FILESYSTEM = {
  id: "fs1",
  name: "configs",
  capabilities: Object.values(Types.Capability),
  provider: "fp1",
  repo: "acme/configs",
  checkpointing: Types.CheckpointingMode.Inherit,
  interpolation: Types.InterpolationMode.Inherit,
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as unknown as Types.FilesystemRecord;

beforeAll(installDomShims);
beforeEach(() => {
  mocks.getUser.mockImplementation(async () => ({
    id: "user",
    admin: mocks.admin,
  }));
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return mocks.coreInfo;
      case "GetMyAccess":
        return { admin: mocks.admin, grants: mocks.grants };
      case "GetProvider":
        return { id: "fp1", name: "github", kind: "Git" };
      case "GetFilesystem":
        return mocks.filesystem;
      case "ListNodes":
        return mocks.children;
      // The move menu's locations: the children's folder.
      case "FindNodeMetadata":
        return FOLDER;
      default:
        if (type.startsWith("List")) return [];
        throw new Error(`unexpected read ${type}`);
    }
  });
});
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
  mocks.filesystem = undefined;
  mocks.children = [];
  mocks.coreInfo = { title: "Cicada" };
  mocks.grants = [];
  localStorage.clear();
});

/** Lets the page's reads answer. */
async function settled() {
  await act(async () => {});
}

/** The file capabilities alone: a writer's that purges. */
const FILE_CAPABILITIES = Object.values(Types.Capability).filter((capability) =>
  capability.startsWith("file:"),
);

describe("FolderPage filesystem config", () => {
  it("leaves the source, the key, a sync and a rename to the filesystem capabilities", async () => {
    renderApp(
      <FolderPage
        filesystem={{ ...FILESYSTEM, capabilities: FILE_CAPABILITIES }}
        node={undefined}
      />,
    );
    await settled();
    expect(
      await screen.findByRole("button", { name: "EncryptionKey" }),
    ).toBeDisabled();
    expect(screen.getByRole("button", { name: "Provider" })).toBeDisabled();
    expect(screen.getByDisplayValue("acme/configs")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Sync" })).toBeNull();
    // Devices mount the filesystem by name: no rename.
    expect(screen.queryByTitle("Rename")).toBeNull();
  });

  it("offers the key with filesystem:update, not the rename", async () => {
    renderApp(
      <FolderPage
        filesystem={{
          ...FILESYSTEM,
          capabilities: [
            ...FILE_CAPABILITIES,
            Types.Capability.FilesystemUpdate,
          ],
        }}
        node={undefined}
      />,
    );
    await settled();
    expect(
      await screen.findByRole("button", { name: "EncryptionKey" }),
    ).toBeEnabled();
    // The name is filesystem:rename's.
    expect(screen.queryByTitle("Rename")).toBeNull();
    // The source is filesystem:source's.
    expect(screen.getByRole("button", { name: "Provider" })).toBeDisabled();
    expect(screen.getByDisplayValue("acme/configs")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Sync" })).toBeNull();
  });

  it("renames with filesystem:rename alone, sending the name alone", async () => {
    mocks.write.mockImplementation(async (_type, params) => ({
      ...FILESYSTEM,
      ...(params as object),
    }));
    renderApp(
      <FolderPage
        filesystem={{
          ...FILESYSTEM,
          capabilities: [
            ...FILE_CAPABILITIES,
            Types.Capability.FilesystemRename,
          ],
        }}
        node={undefined}
      />,
    );
    await settled();
    // The key and the defaults are filesystem:update's.
    expect(
      await screen.findByRole("button", { name: "EncryptionKey" }),
    ).toBeDisabled();
    fireEvent.click(screen.getByTitle("Rename"));
    const input = screen.getByPlaceholderText("Enter name");
    fireEvent.change(input, { target: { value: "settings" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateFilesystem", {
        id: "fs1",
        name: "settings",
      }),
    );
  });

  it("offers the source and the sync with filesystem:source", async () => {
    renderApp(
      <FolderPage
        filesystem={{
          ...FILESYSTEM,
          capabilities: [
            ...FILE_CAPABILITIES,
            Types.Capability.FilesystemSource,
          ],
        }}
        node={undefined}
      />,
    );
    await settled();
    expect(
      await screen.findByRole("button", { name: "Provider" }),
    ).toBeEnabled();
    expect(screen.getByDisplayValue("acme/configs")).toBeEnabled();
    expect(screen.getByRole("button", { name: "Sync" })).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "EncryptionKey" }),
    ).toBeDisabled();
    expect(screen.queryByTitle("Rename")).toBeNull();
  });

  it("offers them all to an admin (every capability)", async () => {
    renderApp(<FolderPage filesystem={FILESYSTEM} node={undefined} />);
    await settled();
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "EncryptionKey" }),
      ).toBeEnabled(),
    );
    expect(screen.getByDisplayValue("acme/configs")).toBeEnabled();
    expect(screen.getByRole("button", { name: "Sync" })).toBeInTheDocument();
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
  });
});

/** A hand-managed filesystem, and a folder on it. */
const LOCAL = {
  ...FILESYSTEM,
  provider: undefined,
  repo: undefined,
} as unknown as Types.FilesystemRecord;

/** The folder's metadata (FindNodeMetadata), as the page gets it. */
const FOLDER = {
  id: "node-conf",
  filesystem: "fs1",
  inode: 5,
  parent: 1,
  name: "conf",
  kind: Types.NodeKind.Folder,
  perm: 0o755,
  checkpointing: Types.CheckpointingMode.Inherit,
  interpolation: Types.InterpolationMode.Inherit,
  size: 0,
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as Types.NodeListItem;

/** GetProvider takes `provider:list` (Core answers 403 without it):
 * a member without it never learns the source provider's kind. */
describe("FolderPage source of a hidden kind", () => {
  /** Sourced from a remote Cicada Core the member cannot list; the
   * record names the provider (no read needed for its link). */
  const SOURCED = {
    ...FILESYSTEM,
    provider_name: "remote-core",
    capabilities: [...FILE_CAPABILITIES, Types.Capability.FilesystemSource],
  } as unknown as Types.FilesystemRecord;

  beforeEach(() => {
    const reads = mocks.read.getMockImplementation()!;
    mocks.read.mockImplementation(async (type, params) => {
      if (type === "GetProvider") {
        throw { status: 403, result: { error: "Forbidden" } };
      }
      return reads(type, params);
    });
  });

  it("locks the source rows instead of showing Git's", async () => {
    renderApp(<FolderPage filesystem={SOURCED} node={undefined} />);
    expect(
      await screen.findByText("Locked while the provider's kind is hidden."),
    ).toBeInTheDocument();
    expect(screen.getByDisplayValue("acme/configs")).toBeDisabled();
    expect(screen.queryByText("Branch / Tag")).toBeNull();
    expect(screen.queryByText("Repository")).toBeNull();
    expect(mocks.read).not.toHaveBeenCalledWith(
      "GetProvider",
      expect.anything(),
    );
  });

  it("reads no provider on a folder below the root", async () => {
    mocks.children = [];
    renderApp(<FolderPage filesystem={SOURCED} node={FOLDER} />);
    await screen.findAllByText("conf");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    await settled();
    expect(mocks.read).not.toHaveBeenCalledWith(
      "GetProvider",
      expect.anything(),
    );
  });
});

describe("FolderPage folder config", () => {
  it("saves the folder permission as an octal number", async () => {
    mocks.write.mockImplementation(async (_type, params) => ({
      ...FOLDER,
      ...(params as object),
    }));
    renderApp(<FolderPage filesystem={LOCAL} node={FOLDER} />);
    const input = await screen.findByRole("textbox", { name: "Permission" });
    expect(input).toHaveValue("0o755");
    fireEvent.change(input, { target: { value: "0o7a0" } });
    expect(
      await screen.findByText("Enter an octal permission like 0o644."),
    ).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "0o700" } });

    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateNode", {
        id: "node-conf",
        perm: 0o700,
      }),
    );
  });

  it("refuses a mode above 0o7777 as Core does", async () => {
    const show = vi.spyOn(notifications, "show");
    renderApp(<FolderPage filesystem={LOCAL} node={FOLDER} />);
    const input = await screen.findByRole("textbox", { name: "Permission" });
    fireEvent.change(input, { target: { value: "0o10000" } });
    expect(
      await screen.findByText(
        "Invalid perm 0o10000: a file mode is at most 0o7777",
      ),
    ).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(show).toHaveBeenCalledWith({
        message: "Fix the folder permission before saving.",
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();
    show.mockRestore();
  });

  it("shows the permission read only on a sourced filesystem", async () => {
    renderApp(<FolderPage filesystem={FILESYSTEM} node={FOLDER} />);
    await settled();
    expect(
      await screen.findByText("The folder permission, set by the source."),
    ).toBeInTheDocument();
    expect(screen.getByText("0o755")).toBeInTheDocument();
    expect(
      screen.queryByRole("textbox", { name: "Permission" }),
    ).not.toBeInTheDocument();
  });
});

describe("FolderPage checkpoint retention", () => {
  const retention = () =>
    screen.findByRole("textbox", { name: "Checkpoint Retention" });
  /** Saves the Config through its confirm dialog. */
  async function saveConfig() {
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
  }

  it("saves the folder's own count, and an emptied field as the clear", async () => {
    mocks.write.mockImplementation(async (_type, params) => ({
      ...FOLDER,
      ...(params as object),
    }));
    renderApp(
      <FolderPage
        filesystem={{ ...LOCAL, checkpoint_retention: 7 }}
        node={{ ...FOLDER, checkpoint_retention: 4 }}
      />,
    );
    const input = await retention();
    expect(input).toHaveValue("4");
    expect(input).toBeEnabled();
    // In the root: the filesystem's is what it would inherit.
    expect(input).toHaveAttribute(
      "placeholder",
      "Inherit: 7 from the filesystem",
    );

    fireEvent.change(input, { target: { value: "12" } });
    await saveConfig();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateNode", {
        id: "node-conf",
        checkpoint_retention: 12,
      }),
    );

    fireEvent.change(await retention(), { target: { value: "" } });
    await saveConfig();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenLastCalledWith("UpdateNode", {
        id: "node-conf",
        clear_checkpoint_retention: true,
      }),
    );
  });

  it("names the nearest folder above setting a count", async () => {
    const reads = mocks.read.getMockImplementation()!;
    mocks.read.mockImplementation(async (type, params) =>
      type === "FindNodeMetadata"
        ? { ...FOLDER, checkpoint_retention: 3 }
        : reads(type, params),
    );
    renderApp(
      <FolderPage
        filesystem={{ ...LOCAL, checkpoint_retention: 7 }}
        node={{ ...FOLDER, id: "node-sub", inode: 7, parent: 5, name: "sub" }}
      />,
    );
    await waitFor(async () =>
      expect(await retention()).toHaveAttribute(
        "placeholder",
        "Inherit: 3 from the folder conf",
      ),
    );
    expect(await retention()).toHaveValue("");
  });

  it("takes file:update on the folder", async () => {
    renderApp(
      <FolderPage
        filesystem={{
          ...LOCAL,
          capabilities: [Types.Capability.FileList, Types.Capability.FileRead],
        }}
        node={FOLDER}
      />,
    );
    expect(await retention()).toBeDisabled();
  });

  /** A sourced filesystem's files keep no checkpoints. */
  it("is not offered on a sourced filesystem", async () => {
    renderApp(<FolderPage filesystem={FILESYSTEM} node={FOLDER} />);
    await screen.findByText("The folder permission, set by the source.");
    expect(
      screen.queryByRole("textbox", { name: "Checkpoint Retention" }),
    ).toBeNull();
  });

  it("saves the filesystem's count with filesystem:update, inheriting Cicada's default", async () => {
    mocks.coreInfo = { title: "Cicada", default_checkpoint_retention: 10 };
    mocks.write.mockImplementation(async (_type, params) => ({
      ...LOCAL,
      ...(params as object),
    }));
    renderApp(
      <FolderPage
        filesystem={{ ...LOCAL, checkpoint_retention: 7 }}
        node={undefined}
      />,
    );
    const input = await retention();
    await waitFor(() => expect(input).toBeEnabled());
    expect(input).toHaveValue("7");
    await waitFor(() =>
      expect(input).toHaveAttribute(
        "placeholder",
        "Inherit: 10 (Cicada's default)",
      ),
    );

    fireEvent.change(input, { target: { value: "" } });
    await saveConfig();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateFilesystem", {
        id: "fs1",
        clear_checkpoint_retention: true,
      }),
    );
    expect(mocks.write.mock.calls[0][1]).not.toHaveProperty(
      "checkpoint_retention",
    );
  });

  /** Without `checkpoint:delete` there, only 0 (keep all): another
   * count, or the clear, lets the next writes remove checkpoints, which
   * Core takes it for (decision C-B-4). */
  const KEEP_ALL_ONLY =
    "Only 0 (keep all) can be set here: another count, or inheriting, takes checkpoint:delete.";

  it("offers only 0 (keep all) as the folder's count without checkpoint:delete", async () => {
    mocks.write.mockImplementation(async (_type, params) => ({
      ...FOLDER,
      ...(params as object),
    }));
    renderApp(
      <FolderPage
        filesystem={{ ...LOCAL, capabilities: FILE_CAPABILITIES }}
        node={{ ...FOLDER, checkpoint_retention: 4 }}
      />,
    );
    expect(await screen.findByText(KEEP_ALL_ONLY)).toBeInTheDocument();
    expect(
      screen.queryByRole("textbox", { name: "Checkpoint Retention" }),
    ).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Keep all" }));
    await saveConfig();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateNode", {
        id: "node-conf",
        checkpoint_retention: 0,
      }),
    );
  });

  it("offers only 0 (keep all) as the filesystem's count without checkpoint:delete", async () => {
    mocks.write.mockImplementation(async (_type, params) => ({
      ...LOCAL,
      ...(params as object),
    }));
    renderApp(
      <FolderPage
        filesystem={{
          ...LOCAL,
          checkpoint_retention: 7,
          capabilities: [
            ...FILE_CAPABILITIES,
            Types.Capability.FilesystemUpdate,
          ],
        }}
        node={undefined}
      />,
    );
    expect(await screen.findByText(KEEP_ALL_ONLY)).toBeInTheDocument();
    expect(
      screen.queryByRole("textbox", { name: "Checkpoint Retention" }),
    ).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Keep all" }));
    await saveConfig();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateFilesystem", {
        id: "fs1",
        checkpoint_retention: 0,
      }),
    );
  });

  it("leaves the filesystem's count to filesystem:update", async () => {
    renderApp(
      <FolderPage
        filesystem={{ ...LOCAL, capabilities: FILE_CAPABILITIES }}
        node={undefined}
      />,
    );
    expect(await retention()).toBeDisabled();
  });

  it("does not offer the filesystem's count while it is sourced", async () => {
    renderApp(<FolderPage filesystem={FILESYSTEM} node={undefined} />);
    await screen.findByText("Disabled while sourced");
    expect(
      screen.queryByRole("textbox", { name: "Checkpoint Retention" }),
    ).toBeNull();
  });
});

/** The folder's children: a folder (a drop target) and a file. */
const CHILDREN = [
  {
    id: "node-sub",
    filesystem: "fs1",
    inode: 7,
    parent: 5,
    name: "sub",
    kind: Types.NodeKind.Folder,
    size: 0,
    created_at: "2026-09-23T10:00:00Z",
    updated_at: "2026-09-23T10:00:00Z",
  },
  {
    id: "node-app",
    filesystem: "fs1",
    inode: 8,
    parent: 5,
    name: "app.env",
    kind: Types.NodeKind.File,
    size: 10,
    created_at: "2026-09-23T10:00:00Z",
    updated_at: "2026-09-23T10:00:00Z",
  },
];

describe("FolderPage capabilities", () => {
  /** Renders the folder on `filesystem`, once its children list. */
  async function renderFolder(filesystem: Types.FilesystemRecord) {
    mocks.filesystem = filesystem;
    mocks.children = CHILDREN;
    renderApp(<FolderPage filesystem={filesystem} node={FOLDER} />);
    await settled();
    return await rowOf("sub");
  }

  /** Whether the node link (the name cell) can be dragged. */
  const linkDraggable = (row: HTMLElement) =>
    !!within(row).getByText("sub").closest("[draggable='true']");

  it("offers the node tree writes with every file capability", async () => {
    const row = await renderFolder(LOCAL);
    expect(screen.getByRole("button", { name: "Create File" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Create Folder" })).toBeVisible();
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
    expect(
      screen.getByRole("textbox", { name: "Permission" }),
    ).toBeInTheDocument();
    expect(row).toHaveAttribute("draggable", "true");
    await waitFor(() => expect(linkDraggable(row)).toBe(true));
    fireEvent.contextMenu(row);
    expect(await screen.findByText("Move")).toBeInTheDocument();
  });

  it("is view only to a reader", async () => {
    const row = await renderFolder({
      ...LOCAL,
      capabilities: [Types.Capability.FileList, Types.Capability.FileRead],
    });
    expect(screen.queryByRole("button", { name: "Create File" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Create Folder" })).toBeNull();
    expect(screen.queryByTitle("Rename")).toBeNull();
    // Neither the folder's delete nor the batch delete.
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
    expect(screen.queryByRole("textbox", { name: "Permission" })).toBeNull();
    expect(screen.getByText("0o755")).toBeInTheDocument();
    // No moves by drag and drop, and no context menu.
    expect(row).not.toHaveAttribute("draggable");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetFilesystem", { id: "fs1" }),
    );
    expect(linkDraggable(row)).toBe(false);
    fireEvent.contextMenu(row);
    expect(screen.queryByText("Move")).toBeNull();
  });

  /** Each node tree write takes its own capability: `file:create`
   * creates and copies, nothing else. */
  it("offers each node tree write its capability allows", async () => {
    const row = await renderFolder({
      ...LOCAL,
      capabilities: [
        Types.Capability.FileList,
        Types.Capability.FileRead,
        Types.Capability.FileCreate,
      ],
    });
    expect(screen.getByRole("button", { name: "Create File" })).toBeVisible();
    // No rename, move or delete, nor the permission (`file:update`).
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
    expect(screen.queryByRole("textbox", { name: "Permission" })).toBeNull();
    expect(row).not.toHaveAttribute("draggable");
    // The menu offers the copy alone.
    fireEvent.contextMenu(row);
    expect(await screen.findByRole("menuitem", { name: "Copy" })).toBeEnabled();
    await waitFor(() =>
      expect(screen.getByRole("menuitem", { name: "Move" })).toBeDisabled(),
    );
    expect(screen.getByRole("menuitem", { name: "Rename" })).toBeDisabled();
    expect(screen.getByRole("menuitem", { name: "Delete" })).toBeDisabled();
  });

  it("offers neither the renames nor the moves with file:update", async () => {
    const row = await renderFolder({
      ...LOCAL,
      capabilities: [
        Types.Capability.FileList,
        Types.Capability.FileRead,
        Types.Capability.FileUpdate,
      ],
    });
    expect(screen.getByRole("textbox", { name: "Permission" })).toBeEnabled();
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(row).not.toHaveAttribute("draggable");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetFilesystem", { id: "fs1" }),
    );
    expect(linkDraggable(row)).toBe(false);
    // No node tree write: no menu.
    fireEvent.contextMenu(row);
    expect(screen.queryByText("Move")).toBeNull();
    expect(screen.queryByText("Rename")).toBeNull();
  });

  /** A move lands the node at a new path: it takes `file:read` on it
   * and `file:create` where it lands, besides `file:move`. */
  it("offers moves by drag and drop with file:move, file:read and file:create, not the renames", async () => {
    mocks.write.mockResolvedValue({});
    const row = await renderFolder({
      ...LOCAL,
      capabilities: [
        Types.Capability.FileList,
        Types.Capability.FileRead,
        Types.Capability.FileMove,
        Types.Capability.FileCreate,
      ],
    });
    expect(row).toHaveAttribute("draggable", "true");
    await waitFor(() => expect(linkDraggable(row)).toBe(true));
    // A name is file:rename's.
    expect(screen.queryByTitle("Rename")).toBeNull();

    // app.env dropped onto sub moves within the filesystem: no
    // destination filesystem.
    fireEvent.drop(row, { dataTransfer: { getData: () => "node-app" } });
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("MoveNode", {
        id: "node-app",
        parent: 7,
      }),
    );
  });

  it("offers no move with file:move alone, saying what a move takes", async () => {
    const row = await renderFolder({
      ...LOCAL,
      capabilities: [Types.Capability.FileList, Types.Capability.FileMove],
    });
    expect(row).not.toHaveAttribute("draggable");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetFilesystem", { id: "fs1" }),
    );
    expect(linkDraggable(row)).toBe(false);
    // The menu opens (a node tree write is held), its move disabled.
    fireEvent.contextMenu(row);
    await waitFor(() =>
      expect(screen.getByRole("menuitem", { name: "Move" })).toBeDisabled(),
    );
    expect(
      screen.getByText(/^A rename or a move takes file:read on the node/),
    ).toBeInTheDocument();
  });

  it("offers the move menu with file:move, file:read and file:create, not its rename", async () => {
    mocks.write.mockResolvedValue({});
    await renderFolder({
      ...LOCAL,
      capabilities: [
        Types.Capability.FileList,
        Types.Capability.FileRead,
        Types.Capability.FileMove,
        Types.Capability.FileCreate,
      ],
    });
    fireEvent.contextMenu(await rowOf("app.env"));
    await waitFor(() =>
      expect(screen.getByRole("menuitem", { name: "Move" })).toBeEnabled(),
    );
    expect(screen.getByRole("menuitem", { name: "Rename" })).toBeDisabled();

    // Up from conf to the filesystem's root, within the filesystem.
    fireEvent.click(screen.getByRole("menuitem", { name: "Move" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "configs" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("MoveNode", {
        id: "node-app",
        parent: 1,
      }),
    );
  });

  /** A rename lands the node at a new path too: `file:read` on it
   * and `file:create` covering the new path, besides `file:rename`. */
  it("offers the renames with file:rename, file:read and file:create, not the moves", async () => {
    mocks.write.mockResolvedValue({});
    const row = await renderFolder({
      ...LOCAL,
      capabilities: [
        Types.Capability.FileList,
        Types.Capability.FileRead,
        Types.Capability.FileRename,
        Types.Capability.FileCreate,
      ],
    });
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
    expect(row).not.toHaveAttribute("draggable");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetFilesystem", { id: "fs1" }),
    );
    expect(linkDraggable(row)).toBe(false);

    fireEvent.contextMenu(row);
    await waitFor(() =>
      expect(screen.getByRole("menuitem", { name: "Rename" })).toBeEnabled(),
    );
    expect(screen.getByRole("menuitem", { name: "Move" })).toBeDisabled();
    fireEvent.click(screen.getByRole("menuitem", { name: "Rename" }));
    const input = await screen.findByPlaceholderText("Enter name");
    fireEvent.change(input, { target: { value: "nested" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateNode", {
        id: "node-sub",
        name: "nested",
      }),
    );
  });

  it("offers no rename with file:rename alone, saying what a rename takes", async () => {
    const row = await renderFolder({
      ...LOCAL,
      capabilities: [Types.Capability.FileList, Types.Capability.FileRename],
    });
    // The folder's own rename, held by file:rename alone.
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(
      screen.getByText(/^A rename or a move takes file:read on the node/),
    ).toBeInTheDocument();
    fireEvent.contextMenu(row);
    await waitFor(() =>
      expect(screen.getByRole("menuitem", { name: "Rename" })).toBeDisabled(),
    );
  });

  /** The root page deletes the filesystem itself: that takes
   * `filesystem:delete`, not a file capability. */
  it.each([
    ["file capabilities alone", false],
    ["filesystem:delete", true],
  ])("offers the filesystem's delete with %s", async (_, offered) => {
    const files = Object.values(Types.Capability).filter((capability) =>
      capability.startsWith("file:"),
    );
    mocks.filesystem = {
      ...LOCAL,
      capabilities: offered
        ? [...files, Types.Capability.FilesystemDelete]
        : files,
    };
    renderApp(
      <FolderPage
        filesystem={mocks.filesystem as Types.FilesystemRecord}
        node={undefined}
      />,
    );
    await settled();
    expect(
      await screen.findByRole("button", { name: "Create File" }),
    ).toBeVisible();
    expect(!!screen.queryByRole("button", { name: "Delete Filesystem" })).toBe(
      offered,
    );
  });

  it("keeps drag and drop off on a sourced filesystem", async () => {
    const row = await renderFolder(FILESYSTEM);
    expect(row).not.toHaveAttribute("draggable");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetFilesystem", { id: "fs1" }),
    );
    expect(linkDraggable(row)).toBe(false);
    fireEvent.contextMenu(row);
    expect(screen.queryByText("Move")).toBeNull();
  });
});

/**
 * A path entry's holder: the filesystem record marks nothing (its
 * whole-filesystem grants), the client's grants hold the file
 * capabilities on a path inside it, and the page decides each node by
 * its path.
 */
describe("FolderPage path entries", () => {
  const FILE_WRITES = [
    "file:read",
    "file:create",
    "file:rename",
    "file:move",
    "file:delete",
  ];
  /** The file capabilities held on `paths` alone. */
  const onPaths = (...paths: string[]) =>
    FILE_WRITES.map((capability) => ({
      capability,
      all: false,
      ids: [],
      subtrees: [],
      paths,
      all_kinds: [],
    }));
  /** The filesystem as Core marks it for a path entry's holder. */
  const UNMARKED = {
    ...LOCAL,
    capabilities: ["filesystem:list"],
  } as unknown as Types.FilesystemRecord;

  /** Renders the folder conf, its children listed, the client
   * holding `grants`. */
  async function renderConf(grants: unknown[]) {
    mocks.grants = grants;
    mocks.write.mockResolvedValue({});
    mocks.filesystem = UNMARKED;
    mocks.children = CHILDREN;
    renderApp(<FolderPage filesystem={UNMARKED} node={FOLDER} />);
    await settled();
    return await rowOf("sub");
  }

  const menuitem = (name: string) => screen.getByRole("menuitem", { name });

  it("offers the writes below a folder entry, not on the folder itself", async () => {
    const row = await renderConf(onPaths("fs1/conf/*"));
    // Creates in conf: everything below it is covered.
    expect(
      await screen.findByRole("button", { name: "Create File" }),
    ).toBeVisible();
    // Not conf itself: no rename or delete of the folder.
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete Folder" })).toBeNull();
    // Its children take every write, moves by drag and drop included.
    await waitFor(() => expect(row).toHaveAttribute("draggable", "true"));
    fireEvent.contextMenu(row);
    await waitFor(() => expect(menuitem("Copy")).toBeEnabled());
    expect(menuitem("Rename")).toBeEnabled();
    expect(menuitem("Move")).toBeEnabled();
    expect(menuitem("Delete")).toBeEnabled();
    // A move's destination takes file:create covering it: the root
    // is outside the entry.
    fireEvent.click(menuitem("Move"));
    const root = await screen.findByRole("menuitem", { name: /^configs/ });
    expect(root).toBeDisabled();
    expect(root).toHaveTextContent("no file:create");
  });

  it("lists the way down to an entry without offering writes above it", async () => {
    const row = await renderConf(onPaths("fs1/conf/sub/*"));
    expect(screen.queryByRole("button", { name: "Create File" })).toBeNull();
    expect(screen.queryByTitle("Rename")).toBeNull();
    // sub itself is not covered: it cannot be dragged, copied or
    // renamed, while a drop into it (file:create below it) is taken.
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetFilesystem", { id: "fs1" }),
    );
    expect(row).not.toHaveAttribute("draggable");
    fireEvent.contextMenu(row);
    await waitFor(() => expect(menuitem("Copy")).toBeDisabled());
    expect(menuitem("Rename")).toBeDisabled();
    expect(menuitem("Delete")).toBeDisabled();
    fireEvent.drop(row, { dataTransfer: { getData: () => "node-app" } });
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("MoveNode", {
        id: "node-app",
        parent: 7,
      }),
    );
  });

  it("offers a file its own entry covers, not its siblings", async () => {
    await renderConf([
      ...onPaths("fs1/conf/app.env"),
      // The create covering where a copy or a rename lands.
      {
        capability: "file:create",
        all: false,
        ids: [],
        subtrees: [],
        paths: ["fs1/conf/*"],
        all_kinds: [],
      },
    ]);
    fireEvent.contextMenu(await rowOf("app.env"));
    await waitFor(() => expect(menuitem("Rename")).toBeEnabled());
    expect(menuitem("Copy")).toBeEnabled();
    expect(menuitem("Delete")).toBeEnabled();
    fireEvent.keyDown(document.body, { key: "Escape" });
    fireEvent.contextMenu(await rowOf("sub"));
    await waitFor(() => expect(menuitem("Rename")).toBeDisabled());
    expect(menuitem("Delete")).toBeDisabled();
  });
});

describe("FolderPage filesystem rename naming rule", () => {
  const { FilesystemRename, FileList, FileRead, FilesystemList } =
    Types.Capability;
  /** A member renaming the filesystem, holding `more` on it too. */
  function renderRenamer(more: Types.Capability[]) {
    // A title left by an earlier test would pass for this one's.
    document.title = "";
    const capabilities = [FilesystemRename, ...more];
    mocks.grants = capabilities.map((capability) => ({
      capability,
      all: false,
      ids: ["fs1"],
      all_kinds: [],
    }));
    renderApp(
      <FolderPage filesystem={{ ...LOCAL, capabilities }} node={undefined} />,
    );
  }
  const IMPLIED = {
    title: "Cicada",
    user_implied_group_access: true,
    device_implied_group_access: true,
  };
  /** Core's info is read: the title follows it, as the implied group
   * access flags do. */
  const coreInfoRead = () =>
    waitFor(() => expect(document.title).toBe("configs | Cicada"));
  const RULE =
    "A group named like the filesystem reads it without a policy: renaming it takes file:list, file:read and filesystem:list on it.";

  /** The group named like the filesystem gets the reader role's file
   * capabilities there: a new name takes each of them, not the value
   * read alone. */
  it("takes what a group of the name gets while implied access is on", async () => {
    mocks.coreInfo = IMPLIED;
    renderRenamer([FileRead]);
    await coreInfoRead();
    expect(await screen.findByText(RULE)).toBeInTheDocument();
    expect(screen.queryByTitle("Rename")).toBeNull();
  });

  it("renames with the reader role's file capabilities on it", async () => {
    mocks.coreInfo = IMPLIED;
    renderRenamer([FileList, FileRead, FilesystemList]);
    await coreInfoRead();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
    expect(screen.queryByText(/renaming it takes/)).toBeNull();
  });

  it("renames without them while implied access is off", async () => {
    renderRenamer([]);
    await coreInfoRead();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
    expect(screen.queryByText(/renaming it takes/)).toBeNull();
  });
});
