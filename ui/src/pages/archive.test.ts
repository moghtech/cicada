import { Types } from "cicada_client";
import { describe, expect, it, vi } from "vitest";
import { ARCHIVE_KINDS, TYPE_ORDER, type ArchivedType } from "./archive";

// The page module imports the app's hooks, which import `@/main`
// (the app entry: mounts the app and its styles).
vi.mock("@/main", () => ({ CICADA_BASE_URL: "http://cicada.test" }));

/** Every archived type the page knows. Typed as a complete record
 * so adding a member to `ArchivedType` fails this file to compile
 * until it is listed here. */
const ALL_TYPES: Record<ArchivedType, true> = {
  Filesystem: true,
  Folder: true,
  File: true,
  Environment: true,
  Secret: true,
  "Secret Provider": true,
  "Filesystem Provider": true,
  "Key Provider": true,
  "Encryption Key": true,
};
const ALL = Object.keys(ALL_TYPES) as ArchivedType[];

/** The archived types each `ListArchive` entry type becomes on the
 * page (a `Node` entry is a folder or a file, by `node.kind`).
 * Complete over the client's entry types, so a new entry type
 * fails to compile until it is mapped. */
const ROWS_OF_ENTRY: Record<Types.ArchiveItem["type"], ArchivedType[]> = {
  Filesystem: ["Filesystem"],
  Node: Object.values(Types.NodeKind),
  Environment: ["Environment"],
  Secret: ["Secret"],
  SecretProvider: ["Secret Provider"],
  FilesystemProvider: ["Filesystem Provider"],
  KeyProvider: ["Key Provider"],
  EncryptionKey: ["Encryption Key"],
};

const sorted = (types: readonly string[]) => [...types].sort();

describe("ARCHIVE_KINDS", () => {
  it("covers every archived type the client can list", () => {
    const fromClient = Object.values(ROWS_OF_ENTRY).flat();
    expect(sorted(fromClient)).toEqual(sorted(ALL));
    expect(sorted(Object.keys(ARCHIVE_KINDS))).toEqual(sorted(ALL));
  });

  it("names a batch endpoint pair per type", () => {
    for (const type of ALL) {
      const kind = ARCHIVE_KINDS[type];
      expect(kind.batchRestore).toMatch(/^BatchRestore/);
      expect(kind.batchDelete).toMatch(/^BatchDelete/);
      expect(typeof kind.restore).toBe("function");
      expect(typeof kind.purge).toBe("function");
    }
  });

  it("restores and purges a named kind through its by-id requests", async () => {
    const write = vi.fn(async (_type: string, _params: unknown) => ({
      name: "fs-1",
    }));
    const kind = ARCHIVE_KINDS.Filesystem;
    await expect(kind.restore(write as never, "id-1")).resolves.toBe(
      "Restored filesystem fs-1.",
    );
    expect(write).toHaveBeenLastCalledWith("RestoreFilesystem", { id: "id-1" });
    await expect(kind.purge(write as never, "id-1")).resolves.toBe(
      "filesystem fs-1",
    );
    expect(write).toHaveBeenLastCalledWith("DeleteFilesystem", { id: "id-1" });
  });

  it("counts the subtree of a node restore / purge", async () => {
    const write = vi.fn(async (_type: string, _params: unknown) => [{}, {}]);
    await expect(ARCHIVE_KINDS.Folder.restore(write as never, "n")).resolves.toBe(
      "Restored 2 nodes.",
    );
    expect(write).toHaveBeenLastCalledWith("RestoreNode", { id: "n" });
    await expect(ARCHIVE_KINDS.File.purge(write as never, "n")).resolves.toBe(
      "2 nodes",
    );
    expect(write).toHaveBeenLastCalledWith("DeleteNode", { id: "n" });
  });
});

describe("TYPE_ORDER", () => {
  const at = (type: ArchivedType) => {
    const i = TYPE_ORDER.indexOf(type);
    expect(i, `${type} missing from TYPE_ORDER`).toBeGreaterThanOrEqual(0);
    return i;
  };
  const before = (a: ArchivedType, b: ArchivedType) =>
    expect(at(a), `${a} must restore before ${b}`).toBeLessThan(at(b));

  it("is a permutation of the archived types", () => {
    expect(TYPE_ORDER).toHaveLength(ALL.length);
    expect(new Set(TYPE_ORDER).size).toBe(ALL.length);
    expect(sorted(TYPE_ORDER)).toEqual(sorted(ALL));
  });

  it("restores providers before what references them", () => {
    before("Key Provider", "Encryption Key");
    before("Filesystem Provider", "Filesystem");
    before("Secret Provider", "Environment");
    before("Secret Provider", "Secret");
  });

  it("restores encryption keys before the filesystems using them", () => {
    before("Encryption Key", "Filesystem");
  });

  it("restores filesystems before their nodes", () => {
    before("Filesystem", "Folder");
    before("Filesystem", "File");
    before("Folder", "File");
  });

  it("restores environments before their secrets", () => {
    before("Environment", "Secret");
  });
});
