import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import NodePage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: { value: false },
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
      getUser: async () => ({ id: "user", admin: mocks.admin.value }),
    }),
  };
});

// Monaco needs a real browser: a plain element holding the value.
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  MonacoEditor: ({ value }: { value: string }) => (
    <pre data-testid="editor">{value}</pre>
  ),
}));
// The file page's sections have their own reads.
vi.mock("@/components/checkpoint-table", () => ({ default: () => null }));
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/node-breadcrumbs", () => ({ default: () => null }));
vi.mock("@/components/environment-name-multi-selector", () => ({
  default: () => null,
}));
// A folder's page has its own reads: here it names the folder.
vi.mock("@/pages/node/folder", () => ({
  default: ({ node }: { node?: { name: string } }) => (
    <p>folder {node?.name ?? "root"}</p>
  ),
}));

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin.value = false;
});

describe("NodePage", () => {
  it("says not found only once the node's read answered", async () => {
    let answer = (_: unknown) => {};
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetFilesystem":
          return { id: "fs1", name: "configs" };
        case "FindNodeMetadata":
          return new Promise((resolve) => (answer = resolve));
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    renderApp(<NodePage />, {
      path: "/filesystems/:filesystem/:inode",
      at: "/filesystems/fs1/5",
    });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith(
        "FindNodeMetadata",
        expect.anything(),
      ),
    );
    expect(screen.queryByText("404: No node found")).not.toBeInTheDocument();
    answer(null);
    expect(await screen.findByText("404: No node found")).toBeInTheDocument();
  });
});

describe("NodePage contents", () => {
  const FILE = {
    id: "node-app",
    filesystem: "fs1",
    inode: 5,
    parent: 1,
    name: "app.env",
    kind: "File",
    checkpointing: "Inherit",
    interpolation: "Inherit",
    encryption_key: "k1",
    size: 19,
    created_at: "2026-09-23T10:00:00Z",
    updated_at: "2026-09-23T10:00:00Z",
  };
  const FOLDER = { ...FILE, id: "node-conf", name: "conf", kind: "Folder" };

  /** `node` on a filesystem the client holds `capabilities` on, its
   * contents read by `findNode`. */
  function serve(
    node: object,
    capabilities: string[],
    findNode: () => Promise<unknown> = async () => ({
      ...FILE,
      data: "API_KEY=[[api_key]]",
    }),
  ) {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetFilesystem":
          return { id: "fs1", name: "configs", capabilities };
        case "FindNodeMetadata":
          return node;
        case "FindNode":
          return findNode();
        case "ListEncryptionKeys":
          return [{ id: "k1", name: "key-one", initialized: true }];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    renderApp(<NodePage />, {
      path: "/filesystems/:filesystem/:inode",
      at: "/filesystems/fs1/5",
    });
  }

  it("shows a client that only lists the file without reading it", async () => {
    serve(FILE, ["file:list", "filesystem:list"]);
    expect(
      await screen.findByText(
        "The contents stay hidden: reading them takes file:read.",
      ),
    ).toBeInTheDocument();
    expect(screen.getAllByText("app.env").length).toBeGreaterThan(0);
    expect(mocks.read).not.toHaveBeenCalledWith("FindNode", expect.anything());
  });

  it("reads a reader's file, showing it once read", async () => {
    let answer = (_: unknown) => {};
    serve(
      FILE,
      ["file:list", "file:read", "file:update"],
      () => new Promise((resolve) => (answer = resolve)),
    );
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("FindNode", {
        filesystem: "fs1",
        inode: 5,
        interpolated: false,
      }),
    );
    // No empty editor in place of the contents meanwhile: a writer's
    // draft would start from it.
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    answer({ ...FILE, data: "API_KEY=[[api_key]]" });
    expect(await screen.findByTestId("editor")).toHaveTextContent(
      "API_KEY=[[api_key]]",
    );
  });

  it("reads no contents for a folder", async () => {
    serve(FOLDER, ["file:list", "file:read"]);
    expect(await screen.findByText("folder conf")).toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith("FindNode", expect.anything());
  });

  /** A path entry's holder: the filesystem record marks nothing, the
   * grants hold `file:read` on the file's path. */
  it("reads a file a path entry covers, by its path", async () => {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetMyAccess":
          return {
            admin: false,
            grants: [
              {
                capability: "file:read",
                all: false,
                ids: [],
                subtrees: [],
                paths: ["fs1/app.env"],
                all_kinds: [],
              },
            ],
          };
        case "GetFilesystem":
          return {
            id: "fs1",
            name: "configs",
            capabilities: ["filesystem:list"],
          };
        case "FindNodeMetadata":
          return FILE;
        case "FindNode":
          return { ...FILE, data: "API_KEY=[[api_key]]" };
        case "ListEncryptionKeys":
          return [{ id: "k1", name: "key-one", initialized: true }];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    renderApp(<NodePage />, {
      path: "/filesystems/:filesystem/:inode",
      at: "/filesystems/fs1/5",
    });
    expect(await screen.findByTestId("editor")).toHaveTextContent(
      "API_KEY=[[api_key]]",
    );
    expect(mocks.read).toHaveBeenCalledWith("FindNode", {
      filesystem: "fs1",
      inode: 5,
      interpolated: false,
    });
  });
});

describe("NodePage file whose encryption key awaits initialization", () => {
  /** Core's refusal of the file's contents (D28): a 409 naming the
   * key and the file, rather than the file without its data. */
  const AWAITS_KEY = {
    status: 409,
    result: {
      error:
        "Encryption key 'mem-key' awaits initialization: the contents of file 'app.env' cannot be read until it is initialized",
      trace: ["Encryption key not initialized"],
    },
  };

  /** The file's metadata, which Core still answers (no contents). */
  const METADATA = {
    id: "node-app",
    filesystem: "fs1",
    inode: 5,
    parent: 1,
    name: "app.env",
    kind: "File",
    checkpointing: "Inherit",
    interpolation: "Inherit",
    encryption_key: "k1",
    size: 12,
    created_at: "2026-09-23T10:00:00Z",
    updated_at: "2026-09-23T10:00:00Z",
  };

  /** The file's reads, FindNode answering by `findNode`, its
   * metadata `metadata`; the client's grants hold
   * `encryption_key:list` with `listKeys`. */
  function serve(
    findNode: () => Promise<unknown>,
    {
      listKeys = true,
      metadata = METADATA,
    }: { listKeys?: boolean; metadata?: object } = {},
  ) {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetMyAccess":
          return {
            admin: false,
            grants: listKeys
              ? [{ capability: "encryption_key:list", all: true, ids: [] }]
              : [],
          };
        case "GetFilesystem":
          // A reader: the contents are read.
          return {
            id: "fs1",
            name: "configs",
            encryption_key: "k1",
            capabilities: ["file:list", "file:read"],
          };
        case "FindNode":
          return findNode();
        case "FindNodeMetadata":
          return metadata;
        case "GetEncryptionKey":
          return { id: "k1", name: "mem-key", kind: "Memory" };
        case "ListEncryptionKeys":
          return [
            { id: "k1", name: "mem-key", kind: "Memory", initialized: false },
          ];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    renderApp(<NodePage />, {
      path: "/filesystems/:filesystem/:inode",
      at: "/filesystems/fs1/5",
    });
  }

  it("shows the key's state, as for a file read without its data", async () => {
    serve(async () => {
      throw AWAITS_KEY;
    });
    // Naming the key (once the listing names it).
    await waitFor(() =>
      expect(
        screen.getByText(/Failed to read data: missing encryption key/),
      ).toHaveTextContent(/key mem-key$/),
    );
    // A member is told what initializing it takes.
    expect(
      await screen.findByText(/takes encryption_key:initialize on it/),
    ).toBeInTheDocument();
    // The file's own page: its name, from the metadata read with the
    // same lookup (which decrypts nothing).
    expect(screen.getAllByText("app.env").length).toBeGreaterThan(0);
    expect(mocks.read).toHaveBeenCalledWith("FindNodeMetadata", {
      filesystem: "fs1",
      inode: 5,
    });
    // Not the refusal as an error.
    expect(screen.queryByText(/Encryption key not initialized/)).toBeNull();
  });

  /** ListEncryptionKeys takes `encryption_key:list`: without it the
   * notice names the key the file carries. */
  it("names the file's key without encryption_key:list", async () => {
    serve(
      async () => {
        throw AWAITS_KEY;
      },
      {
        listKeys: false,
        metadata: { ...METADATA, encryption_key_name: "mem-key" },
      },
    );
    expect(
      await screen.findByText(/Failed to read data: missing encryption key/),
    ).toHaveTextContent(/key mem-key$/);
    expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {});
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListEncryptionKeys",
      expect.anything(),
    );
  });

  it("reads the file again once an admin initialized the key", async () => {
    mocks.admin.value = true;
    let initialized = false;
    mocks.write.mockImplementation(async (type) => {
      if (type !== "InitializeEncryptionKey") {
        throw new Error(`unexpected write ${type}`);
      }
      initialized = true;
      return {};
    });
    serve(async () => {
      if (!initialized) throw AWAITS_KEY;
      return { ...METADATA, size: undefined, data: "API_KEY=[[api_key]]" };
    });
    fireEvent.click(
      await screen.findByRole("button", { name: "Initialize Encryption Key" }),
    );
    fireEvent.change(await screen.findByLabelText(/^Key/), {
      target: { value: "key-material" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Initialize" }));
    expect(await screen.findByTestId("editor")).toHaveTextContent(
      "API_KEY=[[api_key]]",
    );
    expect(
      screen.queryByText(/missing encryption key/),
    ).not.toBeInTheDocument();
  });

  it("shows any other refusal as it is", async () => {
    serve(async () => {
      throw {
        status: 503,
        result: { error: "Failed to reach the KMS", trace: [] },
      };
    });
    expect(
      await screen.findByText(/Failed to reach the KMS/),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/missing encryption key/),
    ).not.toBeInTheDocument();
    // The file's page, from its metadata.
    expect(screen.getAllByText("app.env").length).toBeGreaterThan(0);
  });
});
