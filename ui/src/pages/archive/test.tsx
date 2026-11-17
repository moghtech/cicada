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
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import ArchivePage from "./index";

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

  /** The row's confirm dialog waits for the purge, and stays open
   * when Core refuses it (eg. a key still referenced). */
  it("keeps a row's confirm open while the purge runs, and when refused", async () => {
    serve(["archive:list", "secret:list", "secret:restore", "secret:purge"]);
    let refuse = (_: unknown) => {};
    mocks.write.mockImplementation(
      () => new Promise((_, reject) => (refuse = reject)),
    );
    renderApp(<ArchivePage />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Permanently Delete Secret" }),
    );
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("OLD_TOKEN");
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Permanently Delete Secret" }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("DeleteSecret", {
        id: "secret-1",
      }),
    );
    // While it runs.
    await act(() => new Promise((resolve) => setTimeout(resolve, 20)));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    await act(async () =>
      refuse({ status: 409, result: { error: "Still referenced" } }),
    );
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ color: "red" }),
      ),
    );
    expect(screen.getByRole("dialog")).toHaveTextContent("OLD_TOKEN");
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

/** What a restore names, as `ListArchive` lists it: an environment
 * and a filesystem (a group of each name reads it), and two keys,
 * one holding the kms flag, whose names grant nothing. */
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
  /** The reader role's capabilities of each kind: what a group of
   * the name gets on what comes back. */
  const ENVIRONMENT_READER = [
    "secret:list",
    "secret:read",
    "environment:list",
    "mapping:list",
  ];
  const FILESYSTEM_READER = ["file:list", "file:read", "filesystem:list"];

  // A title left by an earlier test would pass for this one's.
  beforeEach(() => {
    document.title = "";
  });

  /** A group of the name reads what comes back: the restore takes
   * what that group gets while implied group access is on. */
  it("locks the restores whose name gives a read the client lacks", async () => {
    serveNamed(ON);
    renderApp(<ArchivePage />);
    await coreInfoRead();
    for (const name of ["old-env", "old-files"]) {
      await waitFor(async () => expect(await rowRestore(name)).toBeDisabled());
    }
    // A key's name gives no group anything, the kms flag aside.
    expect(await rowRestore("kms-key")).toBeEnabled();
    expect(await rowRestore("plain-key")).toBeEnabled();
    // Nor does the context menu offer the locked restore.
    fireEvent.contextMenu(await rowOf("old-env"));
    expect(
      screen.queryByRole("menuitem", { name: "Restore" }),
    ).not.toBeInTheDocument();
  });

  it("restores with everything the name gives", async () => {
    serveNamed(ON, [...ENVIRONMENT_READER, ...FILESYSTEM_READER]);
    renderApp(<ArchivePage />);
    await coreInfoRead();
    for (const name of ["old-env", "old-files", "kms-key", "plain-key"]) {
      await waitFor(async () => expect(await rowRestore(name)).toBeEnabled());
    }
  });

  /** The value read alone is not what a group of the name gets. */
  it("locks the restores holding the value reads alone", async () => {
    serveNamed(ON, ["secret:read", "file:read"]);
    renderApp(<ArchivePage />);
    await coreInfoRead();
    for (const name of ["old-env", "old-files"]) {
      await waitFor(async () => expect(await rowRestore(name)).toBeDisabled());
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

  /** Core skips what the rule refuses: the batch keeps the rest. */
  it("keeps the batch restore, leaving out the rows the rule locks", async () => {
    serveNamed(ON, ENVIRONMENT_READER);
    renderApp(<ArchivePage />);
    await coreInfoRead();
    await waitFor(async () =>
      expect(await rowRestore("old-files")).toBeDisabled(),
    );
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all rows" }));
    await waitFor(() => expect(batchRestore()).toBeEnabled());
    fireEvent.click(batchRestore());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchRestoreEncryptionKeys", {
        ids: ["key_kms", "key_plain"],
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

/** Core answers a batch with the records it acted on, leaving out the
 * ids the client may not act on; since C-B-1 also an encryption key
 * whose restore would make it the default key. */
describe("ArchivePage batch answers", () => {
  const OFF = { users: false, devices: false };
  const toast = (message: string, color: string) =>
    waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({ message, color }),
    );
  /** Whether each listed row is selected, by its name. */
  const selected = async () =>
    Object.fromEntries(
      await Promise.all(
        ["old-env", "old-files", "kms-key", "plain-key"].map(async (name) => [
          name,
          (
            within(await rowOf(name)).getByRole("checkbox", {
              name: "Select row",
            }) as HTMLInputElement
          ).checked,
        ]),
      ),
    );

  beforeEach(() => {
    document.title = "";
  });

  it("counts every row Core restored", async () => {
    serveNamed(OFF);
    renderApp(<ArchivePage />);
    await coreInfoRead();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all rows" }));
    await waitFor(() => expect(batchRestore()).toBeEnabled());
    fireEvent.click(batchRestore());
    await toast("Restored 4 items.", "green");
  });

  it("says how many Core left out, why a key may be held back, and keeps them selected", async () => {
    serveNamed(OFF);
    const answer = mocks.write.getMockImplementation()!;
    // The plain key is older than the default key: Core leaves it out.
    mocks.write.mockImplementation(async (type, params) =>
      type === "BatchRestoreEncryptionKeys"
        ? [{ id: "key_kms", name: "kms-key" }]
        : answer(type, params),
    );
    renderApp(<ArchivePage />);
    await coreInfoRead();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all rows" }));
    await waitFor(() => expect(batchRestore()).toBeEnabled());
    fireEvent.click(batchRestore());
    await toast(
      "Restored 3 of 4 items: 1 was left out, which you may not restore. An encryption key left out may be older than the default key, which its restore would make the default: flag a default key first, or restore it with encryption_key:update on every key.",
      "yellow",
    );
    await waitFor(async () =>
      expect(await selected()).toEqual({
        "old-env": false,
        "old-files": false,
        "kms-key": false,
        "plain-key": true,
      }),
    );
  });

  it("says how many a permanent delete left out", async () => {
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
              "encryption_key:custody",
            ].map((capability) => ({ capability, all: true, ids: [] })),
          };
        case "ListArchive":
          return NAMED;
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    mocks.write.mockImplementation(async (type, params) =>
      type === "BatchDeleteEnvironments"
        ? []
        : (params as { ids: string[] }).ids.map((id) => ({ id, name: id })),
    );
    renderApp(<ArchivePage />);
    await screen.findByText("old-env");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all rows" }));
    fireEvent.click(
      await screen.findByRole("button", { name: "Permanently Delete Items" }),
    );
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(
      within(dialog).getByRole("button", { name: /^Permanently Delete/ }),
    );
    await toast(
      "Permanently deleted 3 of 4 items: 1 was left out, which you may not delete.",
      "yellow",
    );
  });

  /** A single restore of such a key answers 403 with Core's reason,
   * which the page shows as it is. */
  it("shows Core's refusal of a key's restore as it is", async () => {
    serveNamed(OFF);
    const refusal =
      "Permission denied: restoring encryption key 'plain-key' would make it the default key: no key is flagged default, so the oldest active key is, and this key is older. That needs 'encryption_key:update' on every key, as flagging the default key does. Flag a default key first (then the restore moves nothing), or have someone holding that capability restore it.";
    mocks.write.mockRejectedValue({ status: 403, result: { error: refusal } });
    renderApp(<ArchivePage />);
    await coreInfoRead();
    const restore = await rowRestore("plain-key");
    await waitFor(() => expect(restore).toBeEnabled());
    fireEvent.click(restore);
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        title: "Write request RestoreEncryptionKey failed",
        message: `${refusal} | See console for details`,
        color: "red",
      }),
    );
    expect(notifications.show).not.toHaveBeenCalledWith(
      expect.objectContaining({ color: "green" }),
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
   * everything, and `encryption_key:custody` on the `custody` keys. */
  function servePurges(custody: string[] = []) {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetMyAccess":
          return {
            admin: false,
            grants: [
              ...[
                "archive:list",
                "environment:purge",
                "filesystem:purge",
                "encryption_key:purge",
              ].map((capability) => ({ capability, all: true, ids: [] })),
              {
                capability: "encryption_key:custody",
                all: false,
                ids: custody,
              },
            ],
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
   * under it for good: it takes `encryption_key:custody` on the key,
   * whatever else the client holds. */
  it("leaves purging a kms key to encryption_key:custody on it", async () => {
    servePurges();
    renderApp(<ArchivePage />);
    await waitFor(async () =>
      expect(await rowTrash("plain-key")).not.toBeNull(),
    );
    expect(await rowTrash("kms-key")).toBeNull();
    // The batch leaves it out (Core refuses a batch holding one the
    // client has no custody of).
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

  it("lets a holder of encryption_key:custody on it purge a kms key", async () => {
    servePurges(["key_kms"]);
    renderApp(<ArchivePage />);
    await waitFor(async () => expect(await rowTrash("kms-key")).not.toBeNull());
  });

  it("lets an admin, custodian of every key, purge a kms key", async () => {
    mocks.admin = true;
    servePurges();
    renderApp(<ArchivePage />);
    await waitFor(async () => expect(await rowTrash("kms-key")).not.toBeNull());
  });
});
