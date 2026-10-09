import { installDomShims, renderApp } from "@/test/render";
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
import FolderPage from "./folder";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
  getUser: vi.fn(),
  /** What GetFilesystem answers (the node links read it). */
  filesystem: undefined as unknown,
  /** What ListNodes answers. */
  children: [] as unknown[],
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

/** A filesystem sourced from a provider, without a key yet, which
 * the client may write. */
const FILESYSTEM = {
  id: "fs1",
  name: "configs",
  write: true,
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
        return { title: "Cicada" };
      case "GetFilesystemProvider":
        return { id: "fp1", name: "github", kind: "Git" };
      case "GetFilesystem":
        return mocks.filesystem;
      case "ListNodes":
        return mocks.children;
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
  localStorage.clear();
});

/** Waits for the signed in user to be in. */
async function userLoaded() {
  await waitFor(() => expect(mocks.getUser).toHaveBeenCalled());
  await act(async () => {});
}

describe("FolderPage filesystem config", () => {
  it("leaves the source, the key, a sync and a rename to admins", async () => {
    renderApp(<FolderPage filesystem={FILESYSTEM} node={undefined} />);
    await userLoaded();
    expect(
      await screen.findByRole("button", { name: "EncryptionKey" }),
    ).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "FilesystemProvider" }),
    ).toBeDisabled();
    expect(screen.getByDisplayValue("acme/configs")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Sync" })).toBeNull();
    // Devices mount the filesystem by name: no rename.
    expect(screen.queryByTitle("Rename")).toBeNull();
  });

  it("offers them to an admin", async () => {
    mocks.admin = true;
    renderApp(<FolderPage filesystem={FILESYSTEM} node={undefined} />);
    await userLoaded();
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
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as unknown as Types.NodeEntity;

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
    await userLoaded();
    expect(
      await screen.findByText(
        "The folder permission, set by the filesystem's source.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("0o755")).toBeInTheDocument();
    expect(
      screen.queryByRole("textbox", { name: "Permission" }),
    ).not.toBeInTheDocument();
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

describe("FolderPage write access", () => {
  /** Renders the folder on `filesystem`, once its children list. */
  async function renderFolder(filesystem: Types.FilesystemRecord) {
    mocks.filesystem = filesystem;
    mocks.children = CHILDREN;
    renderApp(<FolderPage filesystem={filesystem} node={FOLDER} />);
    await userLoaded();
    return (await screen.findByText("sub")).closest("tr")!;
  }

  /** Whether the node link (the name cell) can be dragged. */
  const linkDraggable = (row: HTMLElement) =>
    !!within(row).getByText("sub").closest("[draggable='true']");

  it("offers the node tree writes on a writable filesystem", async () => {
    const row = await renderFolder({ ...LOCAL, write: true });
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

  it("is view only without write access", async () => {
    const row = await renderFolder({ ...LOCAL, write: false });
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
