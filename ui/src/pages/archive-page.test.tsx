import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import ArchivePage from "./archive";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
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
      getUser: async () => ({ id: "user", admin: mocks.admin }),
    }),
  };
});
vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));

/** One archived secret, as `ListArchive` lists it. */
const ARCHIVE = [
  {
    type: "Secret",
    item: {
      id: "secret-1",
      name: "OLD_TOKEN",
      environment: "env-1",
      environment_name: "app",
      archived: "2026-10-07T10:00:00Z",
      created_at: "2026-10-01T10:00:00Z",
      updated_at: "2026-10-01T10:00:00Z",
    },
  },
];

/** Core's reads. `capabilities` are the client's on the secret's
 * environment (`env-1`), as `GetMyAccess` lists them. */
function serve(
  capabilities: string[] = ["archive:list", "secret:list", "secret:restore"],
) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return {
          admin: false,
          grants: capabilities.map((capability) => ({
            capability,
            all: capability === "archive:list",
            ids: capability === "archive:list" ? [] : ["env-1"],
          })),
        };
      case "ListArchive":
        return ARCHIVE;
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

const trash = () => document.querySelector("[class*='lucide-trash']");

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
});

describe("ArchivePage permanent delete", () => {
  it("leaves it to secret:purge: a restorer restores only", async () => {
    serve();
    renderApp(<ArchivePage />);
    const row = await screen.findByText("OLD_TOKEN");
    await waitFor(() =>
      expect(screen.getAllByRole("button", { name: "Restore" })).toHaveLength(
        2,
      ),
    );
    expect(
      screen.queryByRole("button", { name: /^Permanently Delete/ }),
    ).not.toBeInTheDocument();
    expect(trash()).toBeNull();
    // The row's context menu offers the restore alone.
    fireEvent.contextMenu(row);
    expect(
      await screen.findByRole("menuitem", { name: "Restore" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("menuitem", { name: "Permanently Delete" }),
    ).not.toBeInTheDocument();
  });

  /** The environment's record carries the client's capabilities over
   * its secrets: `secret:purge` deletes for good. */
  it("offers it with secret:purge on the environment", async () => {
    serve(["archive:list", "secret:list", "secret:restore", "secret:purge"]);
    renderApp(<ArchivePage />);
    const row = await screen.findByText("OLD_TOKEN");
    expect(
      await screen.findByRole("button", { name: "Permanently Delete Items" }),
    ).toBeInTheDocument();
    await waitFor(() => expect(trash()).not.toBeNull());
    fireEvent.contextMenu(row);
    expect(
      await screen.findByRole("menuitem", { name: "Permanently Delete" }),
    ).toBeInTheDocument();
  });

  it("offers no restore without secret:restore on the environment", async () => {
    serve(["archive:list", "secret:list", "secret:delete"]);
    renderApp(<ArchivePage />);
    await screen.findByText("OLD_TOKEN");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    // The batch restore alone (disabled: nothing it may restore).
    await waitFor(() =>
      expect(screen.getAllByRole("button", { name: "Restore" })).toHaveLength(
        1,
      ),
    );
    expect(trash()).toBeNull();
  });

  it("offers it to an admin", async () => {
    mocks.admin = true;
    serve();
    renderApp(<ArchivePage />);
    const row = await screen.findByText("OLD_TOKEN");
    // The batch delete (the rows' icon buttons are named per type).
    expect(
      await screen.findByRole("button", { name: "Permanently Delete Items" }),
    ).toBeInTheDocument();
    await waitFor(() => expect(trash()).not.toBeNull());
    fireEvent.contextMenu(row);
    expect(
      await screen.findByRole("menuitem", { name: "Permanently Delete" }),
    ).toBeInTheDocument();
  });
});

const ARCHIVED_AT = "2026-10-07T10:00:00Z";

/** What a restore names, as `ListArchive` lists it: an environment,
 * a filesystem and a key holding the kms flag (a group of each name
 * reads it, or uses the key), and a key without the flag. */
const NAMED = [
  {
    type: "Environment",
    item: {
      environment: {
        id: "env_old",
        name: "old-env",
        path: "old-env",
        archived: ARCHIVED_AT,
      },
      secrets: 2,
    },
  },
  {
    type: "Filesystem",
    item: {
      filesystem: { id: "fs_old", name: "old-files", archived: ARCHIVED_AT },
      folders: 0,
      files: 1,
    },
  },
  {
    type: "EncryptionKey",
    item: {
      id: "key_kms",
      name: "kms-key",
      kind: "Database",
      kms: true,
      archived: ARCHIVED_AT,
    },
  },
  {
    type: "EncryptionKey",
    item: {
      id: "key_plain",
      name: "plain-key",
      kind: "Database",
      archived: ARCHIVED_AT,
    },
  },
];

/** Core's reads over [NAMED]: implied group access as `implied`
 * says, the client holding every restore on everything, and `reads`
 * on everything too. */
function serveNamed(
  implied: { users: boolean; devices: boolean },
  reads: string[] = [],
) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return {
          title: "Cicada",
          implied_group_access: implied.users || implied.devices,
          user_implied_group_access: implied.users,
          device_implied_group_access: implied.devices,
        };
      case "GetMyAccess":
        return {
          admin: false,
          grants: [
            "archive:list",
            "environment:restore",
            "filesystem:restore",
            "encryption_key:restore",
            ...reads,
          ].map((capability) => ({ capability, all: true, ids: [] })),
        };
      case "ListArchive":
        return NAMED;
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (_type, params) =>
    (params as { ids: string[] }).ids.map((id) => ({ id, name: id })),
  );
}

/** The row of the archived item `name`. */
const rowOf = async (name: string) =>
  (await screen.findByText(name)).closest("tr")!;

/** The restore button of the row of `name`, once the client's access
 * shows it. */
const rowRestore = async (name: string) =>
  within(await rowOf(name)).findByRole("button", { name: "Restore" });

/** The batch restore, above the table. */
const batchRestore = () =>
  screen
    .getAllByRole("button", { name: "Restore" })
    .find((button) => !button.closest("tr"))!;

/** Core's info is read: the title follows it, as the implied group
 * access flags do. */
const coreInfoRead = () =>
  waitFor(() => expect(document.title).toBe("Archive | Cicada"));

describe("ArchivePage naming rule", () => {
  const ON = { users: true, devices: true };

  // A title left by an earlier test would pass for this one's.
  beforeEach(() => {
    document.title = "";
  });

  /** A group of the name reads what comes back: the restore takes
   * that read while implied group access is on. */
  it("locks the restores whose name gives a read the client lacks", async () => {
    serveNamed(ON);
    renderApp(<ArchivePage />);
    await coreInfoRead();
    for (const name of ["old-env", "old-files", "kms-key"]) {
      await waitFor(async () => expect(await rowRestore(name)).toBeDisabled());
    }
    // The key without the kms flag gives no group anything.
    expect(await rowRestore("plain-key")).toBeEnabled();
    // Nor does the context menu offer the locked restore.
    fireEvent.contextMenu(await rowOf("kms-key"));
    expect(
      screen.queryByRole("menuitem", { name: "Restore" }),
    ).not.toBeInTheDocument();
  });

  it("restores with the read the name gives", async () => {
    serveNamed(ON, ["secret:read", "file:read", "encryption_key:wrap"]);
    renderApp(<ArchivePage />);
    await coreInfoRead();
    for (const name of ["old-env", "old-files", "kms-key", "plain-key"]) {
      await waitFor(async () => expect(await rowRestore(name)).toBeEnabled());
    }
  });

  it("restores without the reads while implied group access is off", async () => {
    serveNamed({ users: false, devices: false });
    renderApp(<ArchivePage />);
    await coreInfoRead();
    for (const name of ["old-env", "old-files", "kms-key", "plain-key"]) {
      await waitFor(async () => expect(await rowRestore(name)).toBeEnabled());
    }
  });

  /** The WrapKey / UnwrapKey API refuses devices: a kms key's name
   * gives nothing while implied access is on for devices alone. */
  it("takes a kms key's wrap while implied access is on for users alone", async () => {
    serveNamed({ users: false, devices: true });
    renderApp(<ArchivePage />);
    await coreInfoRead();
    await waitFor(async () =>
      expect(await rowRestore("old-env")).toBeDisabled(),
    );
    expect(await rowRestore("old-files")).toBeDisabled();
    expect(await rowRestore("kms-key")).toBeEnabled();
  });

  /** Core skips what the rule refuses: the batch keeps the rest. */
  it("keeps the batch restore, leaving out the rows the rule locks", async () => {
    serveNamed(ON, ["secret:read"]);
    renderApp(<ArchivePage />);
    await coreInfoRead();
    await waitFor(async () =>
      expect(await rowRestore("kms-key")).toBeDisabled(),
    );
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all rows" }));
    await waitFor(() => expect(batchRestore()).toBeEnabled());
    fireEvent.click(batchRestore());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchRestoreEncryptionKeys", {
        ids: ["key_plain"],
      }),
    );
    expect(mocks.write).toHaveBeenCalledWith("BatchRestoreEnvironments", {
      ids: ["env_old"],
    });
    expect(mocks.write).not.toHaveBeenCalledWith(
      "BatchRestoreFilesystems",
      expect.anything(),
    );
  });
});

/** An archived node of the filesystem configs, as `ListArchive` lists
 * it: the root of its archived subtree, with the path it comes back
 * to. */
function archivedNode({
  id,
  inode,
  parent,
  name,
  kind,
  path,
  files = 0,
}: {
  id: string;
  inode: number;
  parent: number;
  name: string;
  kind: "Folder" | "File";
  path: string;
  files?: number;
}) {
  return {
    type: "Node",
    item: {
      node: {
        id,
        filesystem: "fs_configs",
        inode,
        parent,
        name,
        kind,
        archived: ARCHIVED_AT,
      },
      filesystem_name: "configs",
      path,
      parent_name: parent === 1 ? undefined : "certs",
      folders: 0,
      files,
    },
  };
}

/** The archived nodes of configs: inside the folder certs (inode 2)
 * the file ca.pem and the folder sub, at the root the file app.env
 * and the folder other. */
const NODES = [
  archivedNode({
    id: "node_ca",
    inode: 4,
    parent: 2,
    name: "ca.pem",
    kind: "File",
    path: "certs/ca.pem",
  }),
  archivedNode({
    id: "node_sub",
    inode: 5,
    parent: 2,
    name: "sub",
    kind: "Folder",
    path: "certs/sub",
    files: 1,
  }),
  archivedNode({
    id: "node_app",
    inode: 3,
    parent: 1,
    name: "app.env",
    kind: "File",
    path: "app.env",
  }),
  archivedNode({
    id: "node_other",
    inode: 6,
    parent: 1,
    name: "other",
    kind: "Folder",
    path: "other",
    files: 1,
  }),
];

describe("ArchivePage nodes by path", () => {
  /** Core's reads over [NODES] for a client holding `file:restore`
   * and `file:purge` where `on` says: the filesystems by id, and the
   * path entries. */
  function serveNodes(on: { ids?: string[]; paths?: string[] }) {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetMyAccess":
          return {
            admin: false,
            grants: [
              { capability: "archive:list", all: true, ids: [] },
              ...["file:restore", "file:purge"].map((capability) => ({
                capability,
                all: false,
                ids: on.ids ?? [],
                paths: on.paths ?? [],
              })),
            ],
          };
        case "ListArchive":
          return NODES;
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    mocks.write.mockImplementation(async (_type, params) =>
      (params as { ids: string[] }).ids.map((id) => ({ id })),
    );
  }
  const restoreOf = async (name: string) =>
    within(await rowOf(name)).queryByRole("button", { name: "Restore" });
  const trashOf = async (name: string) =>
    (await rowOf(name)).querySelector("[class*='lucide-trash']");

  /** A folder entry covers what is below its folder: those nodes
   * restore and purge, the others are out of reach. */
  it("offers a node's restore and purge on the path it comes back to", async () => {
    serveNodes({ paths: ["fs_configs/certs/*"] });
    renderApp(<ArchivePage />);
    await waitFor(async () => expect(await restoreOf("ca.pem")).toBeEnabled());
    expect(await restoreOf("sub")).toBeEnabled();
    expect(await trashOf("ca.pem")).not.toBeNull();
    expect(await trashOf("sub")).not.toBeNull();
    for (const name of ["app.env", "other"]) {
      expect(await restoreOf(name)).toBeNull();
      expect(await trashOf(name)).toBeNull();
    }
    // Nor does the context menu offer anything there.
    fireEvent.contextMenu(await rowOf("app.env"));
    expect(screen.queryByRole("menuitem")).not.toBeInTheDocument();
    // Where each comes back to, linked: the folder, or the root.
    expect(
      within(await rowOf("ca.pem")).getByRole("link", {
        name: "configs/certs",
      }),
    ).toHaveAttribute("href", "/filesystems/fs_configs/2");
    expect(
      within(await rowOf("app.env")).getByRole("link", { name: "configs" }),
    ).toHaveAttribute("href", "/filesystems/fs_configs");
    // The batch restores what the client reaches alone, folders
    // first.
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all rows" }));
    await waitFor(() => expect(batchRestore()).toBeEnabled());
    fireEvent.click(batchRestore());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchRestoreNodes", {
        ids: ["node_ca"],
      }),
    );
    expect(mocks.write).toHaveBeenCalledWith("BatchRestoreNodes", {
      ids: ["node_sub"],
    });
    expect(mocks.write).toHaveBeenCalledTimes(2);
  });

  /** A folder comes back with everything below it: a plain entry on
   * the folder is not enough, a folder entry at it is. */
  it("takes a folder's restore on everything below it too", async () => {
    serveNodes({ paths: ["fs_configs/other", "fs_configs/app.env"] });
    const { unmount } = renderApp(<ArchivePage />);
    await waitFor(async () => expect(await restoreOf("app.env")).toBeEnabled());
    expect(await restoreOf("other")).toBeNull();
    expect(await trashOf("other")).toBeNull();
    unmount();

    serveNodes({ paths: ["fs_configs/other", "fs_configs/other/*"] });
    renderApp(<ArchivePage />);
    await waitFor(async () => expect(await restoreOf("other")).toBeEnabled());
    expect(await trashOf("other")).not.toBeNull();
    expect(await restoreOf("app.env")).toBeNull();
  });

  it("restores and purges every node of a filesystem held whole", async () => {
    serveNodes({ ids: ["fs_configs"] });
    renderApp(<ArchivePage />);
    for (const name of ["ca.pem", "sub", "app.env", "other"]) {
      await waitFor(async () => expect(await restoreOf(name)).toBeEnabled());
      expect(await trashOf(name)).not.toBeNull();
    }
  });
});

describe("ArchivePage kms key purge", () => {
  /** Core's reads over [NAMED] for a client holding every purge on
   * everything. */
  function servePurges() {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetMyAccess":
          return {
            admin: false,
            grants: [
              "archive:list",
              "environment:purge",
              "filesystem:purge",
              "encryption_key:purge",
            ].map((capability) => ({ capability, all: true, ids: [] })),
          };
        case "ListArchive":
          return NAMED;
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    mocks.write.mockImplementation(async (_type, params) =>
      (params as { ids: string[] }).ids.map((id) => ({ id, name: id })),
    );
  }
  const rowTrash = async (name: string) =>
    (await rowOf(name)).querySelector("[class*='lucide-trash']");

  /** Purging a key holding the kms flag pauses the Cores wrapped
   * under it for good: an admin's, whatever the client holds. */
  it("leaves purging a kms key to an admin", async () => {
    servePurges();
    renderApp(<ArchivePage />);
    await waitFor(async () =>
      expect(await rowTrash("plain-key")).not.toBeNull(),
    );
    expect(await rowTrash("kms-key")).toBeNull();
    // The batch leaves it out (Core refuses a batch holding one).
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all rows" }));
    fireEvent.click(
      screen.getByRole("button", { name: "Permanently Delete Items" }),
    );
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByText(/kms-key/)).toBeNull();
    fireEvent.click(
      within(dialog).getByRole("button", { name: /^Permanently Delete/ }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchDeleteEncryptionKeys", {
        ids: ["key_plain"],
      }),
    );
  });

  it("lets an admin purge a kms key", async () => {
    mocks.admin = true;
    servePurges();
    renderApp(<ArchivePage />);
    await waitFor(async () => expect(await rowTrash("kms-key")).not.toBeNull());
  });
});
