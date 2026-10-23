import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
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
import FilePage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
  getUser: vi.fn(),
  /** The grants GetMyAccess answers a member with. */
  grants: [] as unknown[],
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
      getUser: mocks.getUser,
    }),
  };
});
// Monaco needs a real browser: a plain element holding the value.
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  MonacoEditor: ({
    value,
    readOnly,
  }: {
    value: string;
    readOnly?: boolean;
  }) => (
    <pre data-testid="editor" data-readonly={String(!!readOnly)}>
      {value}
    </pre>
  ),
}));
// The sections and selectors around the page have their own reads
// and no part in these tests.
vi.mock("@/components/checkpoint-table", () => ({ default: () => null }));
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/node-breadcrumbs", () => ({ default: () => null }));
vi.mock("@/components/environment-name-multi-selector", () => ({
  default: () => null,
}));
vi.mock("@/components/resource-link", () => ({
  default: ({ id }: { id: string }) => <span>{id}</span>,
}));
vi.mock("@/components/sync-filesystem", () => ({
  default: () => <button>Sync</button>,
}));

/** Every file capability: an admin's, or a writer's that purges. */
const ALL_FILE = Object.values(Types.Capability).filter((capability) =>
  capability.startsWith("file:"),
);

/** A hand-managed filesystem the client may write, and a file on
 * it. */
const FILESYSTEM = {
  id: "fs1",
  name: "configs",
  capabilities: ALL_FILE,
  encryption_key: "k1",
  checkpointing: Types.CheckpointingMode.Enabled,
  interpolation: Types.InterpolationMode.Brackets,
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as unknown as Types.FilesystemRecord;

/** The file's metadata (FindNodeMetadata), as the page gets it. */
const FILE = {
  id: "node-app",
  filesystem: "fs1",
  inode: 6,
  parent: 1,
  name: "app.env",
  kind: Types.NodeKind.File,
  perm: 0o644,
  checkpointing: Types.CheckpointingMode.Inherit,
  interpolation: Types.InterpolationMode.Inherit,
  encryption_key: "k1",
  size: 14,
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as Types.NodeListItem;

/** Its contents, as FindNode reads them. */
const CONTENTS = "LOG_LEVEL=info";

/** Whether the file's key is loaded, as the key listing says. */
let keyInitialized = true;

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return { admin: mocks.admin, grants: mocks.grants };
      case "ListEncryptionKeys":
        return [
          {
            id: "k1",
            name: "key-one",
            kind: "Memory",
            initialized: keyInitialized,
          },
        ];
      case "GetProvider":
        return { id: "fp1", name: "github", kind: "Git" };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (type) => {
    if (type !== "RotateNodeEnvelopeKey") {
      throw new Error(`unexpected write ${type}`);
    }
    return FILE;
  });
}

/** The page for `node` on `filesystem`, with the contents its reader
 * read (none for a client without `file:read`, as the node page
 * leaves them unread). */
const renderPage = (
  node: Types.NodeListItem = FILE,
  filesystem: Types.FilesystemRecord = FILESYSTEM,
  contents: string | null | undefined = (
    filesystem.capabilities ?? []
  ).includes(Types.Capability.FileRead)
    ? CONTENTS
    : undefined,
) =>
  renderApp(
    <FilePage
      filesystem={filesystem}
      node={node}
      contents={contents}
      nodeError={undefined}
      interpolated={false}
      toggleInterpolated={() => {}}
      environments={[]}
      setEnvironments={() => {}}
    />,
  );

beforeAll(installDomShims);
beforeEach(() => {
  mocks.getUser.mockImplementation(async () => ({
    id: "user",
    admin: mocks.admin,
  }));
});
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
  mocks.grants = [];
  keyInitialized = true;
});

/**
 * A path entry's holder: the filesystem record marks nothing, the
 * client's grants hold the file capabilities on the file's path.
 */
describe("FilePage path entries", () => {
  /** The filesystem as Core marks it for a path entry's holder. */
  const UNMARKED = {
    ...FILESYSTEM,
    capabilities: ["filesystem:list"],
  } as unknown as Types.FilesystemRecord;
  const onPath = (capability: string, path = "fs1/app.env") => ({
    capability,
    all: false,
    ids: [],
    subtrees: [],
    paths: [path],
    all_kinds: [],
  });

  it("reads, edits and deletes a file its entry covers", async () => {
    mocks.grants = [
      onPath("file:read"),
      onPath("file:update"),
      onPath("file:delete"),
      onPath("file:rename"),
    ];
    serve();
    renderPage(FILE, UNMARKED, CONTENTS);
    expect(await screen.findByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "false",
    );
    expect(screen.getByRole("button", { name: "Reset" })).toBeInTheDocument();
    expect(document.querySelector("[class*='lucide-trash']")).not.toBeNull();
    // Interpolating reads the contents: offered to the reader.
    expect(screen.getByRole("tab", { name: "After" })).toBeInTheDocument();
    // The rename takes file:create covering the new path too.
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(
      screen.getByText(/^A rename or a move takes file:read on the node/),
    ).toBeInTheDocument();
  });

  it("offers nothing on a file outside its entries", async () => {
    mocks.grants = [
      onPath("file:read", "fs1/conf/*"),
      onPath("file:update", "fs1/other.env"),
    ];
    serve();
    renderPage(FILE, UNMARKED, undefined);
    expect(
      await screen.findByText(
        "The contents stay hidden: reading them takes file:read.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reset" })).toBeNull();
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
  });
});

describe("FilePage envelope", () => {
  it("rotates the file's envelope", async () => {
    serve();
    renderPage();
    fireEvent.click(
      await screen.findByRole("button", { name: "Rotate Envelope" }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("RotateNodeEnvelopeKey", {
        id: "node-app",
      }),
    );
  });

  it("offers no rotation while the contents cannot be read", async () => {
    serve();
    // The key awaits initialization: Core refused the contents.
    renderPage(FILE, FILESYSTEM, null);
    await screen.findByText(/Failed to read data/);
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).not.toBeInTheDocument();
  });
});

describe("FilePage permission", () => {
  it("refuses a mode above 0o7777 as Core does", async () => {
    serve();
    renderPage();
    const input = await screen.findByDisplayValue("0o644");
    await waitFor(() => expect(input).toBeEnabled());
    fireEvent.change(input, { target: { value: "17777" } });
    expect(
      await screen.findByText(
        "Invalid perm 0o17777: a file mode is at most 0o7777",
      ),
    ).toBeInTheDocument();
  });
});

describe("FilePage capabilities", () => {
  it("offers the edits with every file capability", async () => {
    serve();
    renderPage();
    expect(await screen.findByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "false",
    );
    expect(screen.getByRole("button", { name: "Reset" })).toBeInTheDocument();
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
    expect(document.querySelector("[class*='lucide-trash']")).not.toBeNull();
    expect(screen.getByDisplayValue("0o644")).toBeEnabled();
  });

  it("is view only to a reader", async () => {
    serve();
    renderPage(FILE, {
      ...FILESYSTEM,
      capabilities: [Types.Capability.FileList, Types.Capability.FileRead],
    });
    expect(await screen.findByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "true",
    );
    expect(screen.queryByRole("button", { name: "Reset" })).toBeNull();
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
    expect(screen.getByDisplayValue("0o644")).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).toBeNull();
  });

  /** Each write takes its own capability: `file:update` the
   * contents, not the name (`file:rename`) nor the delete. */
  it("offers each edit its capability allows", async () => {
    serve();
    renderPage(FILE, {
      ...FILESYSTEM,
      capabilities: [
        Types.Capability.FileList,
        Types.Capability.FileRead,
        Types.Capability.FileUpdate,
      ],
    });
    expect(await screen.findByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "false",
    );
    expect(screen.getByDisplayValue("0o644")).toBeEnabled();
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
  });

  /** A rename lands the file at a new path: it takes `file:read` on
   * it and `file:create` covering the new path, besides
   * `file:rename`. */
  it("offers the rename with file:rename, file:read and file:create, and the delete with file:delete", async () => {
    serve();
    mocks.write.mockImplementation(async (_type, params) => ({
      ...FILE,
      ...(params as object),
    }));
    renderPage(FILE, {
      ...FILESYSTEM,
      capabilities: [
        Types.Capability.FileList,
        Types.Capability.FileRead,
        Types.Capability.FileRename,
        Types.Capability.FileCreate,
        Types.Capability.FileDelete,
      ],
    });
    expect(await screen.findByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "true",
    );
    expect(document.querySelector("[class*='lucide-trash']")).not.toBeNull();
    expect(screen.getByDisplayValue("0o644")).toBeDisabled();

    // The name alone: the settings are file:update's.
    fireEvent.click(screen.getByTitle("Rename"));
    const input = screen.getByPlaceholderText("Enter name");
    fireEvent.change(input, { target: { value: "app.toml" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateNode", {
        id: "node-app",
        name: "app.toml",
      }),
    );
  });

  it("offers no rename with file:rename alone, saying what a rename takes", async () => {
    serve();
    renderPage(FILE, {
      ...FILESYSTEM,
      capabilities: [
        Types.Capability.FileList,
        Types.Capability.FileRead,
        Types.Capability.FileRename,
      ],
    });
    expect(await screen.findByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "true",
    );
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(
      screen.getByText(/^A rename or a move takes file:read on the node/),
    ).toBeInTheDocument();
  });

  /** A move changes the folder, not the name: `file:move` alone
   * offers no rename. */
  it("offers no rename with file:move", async () => {
    serve();
    renderPage(FILE, {
      ...FILESYSTEM,
      capabilities: [
        Types.Capability.FileList,
        Types.Capability.FileRead,
        Types.Capability.FileMove,
      ],
    });
    expect(await screen.findByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "true",
    );
    expect(screen.queryByTitle("Rename")).toBeNull();
  });
});

describe("FilePage without file:read", () => {
  const { FileList, FileUpdate } = Types.Capability;

  it("shows a client that only lists the metadata, the contents hidden", async () => {
    serve();
    renderPage(FILE, { ...FILESYSTEM, capabilities: [FileList] });
    expect(
      await screen.findByText(
        "The contents stay hidden: reading them takes file:read.",
      ),
    ).toBeInTheDocument();
    // The file's own page: its name and settings, from the metadata.
    expect(screen.getAllByText("app.env").length).toBeGreaterThan(0);
    expect(screen.getByDisplayValue("0o644")).toBeDisabled();
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    // Interpolating reads the contents.
    expect(screen.queryByRole("tab", { name: "Before" })).toBeNull();
    expect(screen.queryByRole("tab", { name: "After" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).not.toBeInTheDocument();
  });

  /** Write does not imply read: the editor starts empty, new
   * contents replace the hidden ones. */
  it("lets an updater replace the contents unseen", async () => {
    serve();
    renderPage(FILE, { ...FILESYSTEM, capabilities: [FileList, FileUpdate] });
    const editor = await screen.findByTestId("editor");
    expect(editor).toBeEmptyDOMElement();
    expect(editor).toHaveAttribute("data-readonly", "false");
    expect(screen.getByRole("button", { name: "Reset" })).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "After" })).toBeNull();
    // The key listing says the key is loaded: the envelope rotates.
    expect(
      await screen.findByRole("button", { name: "Rotate Envelope" }),
    ).toBeInTheDocument();
  });

  it("tells a client that only lists that the file's key is not loaded", async () => {
    keyInitialized = false;
    serve();
    renderPage(FILE, { ...FILESYSTEM, capabilities: [FileList, FileUpdate] });
    expect(
      await screen.findByText(/Failed to read data: missing encryption key/),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).not.toBeInTheDocument();
  });

  it("offers a reader the interpolated view", async () => {
    serve();
    renderPage();
    expect(await screen.findByRole("tab", { name: "After" })).toBeVisible();
    expect(screen.getByTestId("editor")).toHaveTextContent(CONTENTS);
  });
});

describe("FilePage sourced filesystem", () => {
  const SOURCED = {
    ...FILESYSTEM,
    provider: "fp1",
    repo: "acme/configs",
  } as unknown as Types.FilesystemRecord;

  it("leaves the manual sync to filesystem:source", async () => {
    serve();
    // Every file capability, but not the source's.
    renderPage(FILE, SOURCED);
    await screen.findByTestId("editor");
    expect(screen.queryByRole("button", { name: "Sync" })).toBeNull();
  });

  it("offers it with filesystem:source", async () => {
    serve();
    renderPage(FILE, {
      ...SOURCED,
      capabilities: [...ALL_FILE, Types.Capability.FilesystemSource],
    });
    expect(
      await screen.findByRole("button", { name: "Sync" }),
    ).toBeInTheDocument();
    // The source holds the contents and name: no edits here.
    expect(screen.getByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "true",
    );
    expect(screen.queryByTitle("Rename")).toBeNull();
  });
});
