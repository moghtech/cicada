import { Types } from "cicada_client";
import { describe, expect, it, vi } from "vitest";
import { ARCHIVE_KINDS, batchRequests, type ArchivedType } from "./archive";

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
    await expect(
      ARCHIVE_KINDS.Folder.restore(write as never, "n"),
    ).resolves.toBe("Restored 2 nodes.");
    expect(write).toHaveBeenLastCalledWith("RestoreNode", { id: "n" });
    await expect(ARCHIVE_KINDS.File.purge(write as never, "n")).resolves.toBe(
      "2 nodes",
    );
    expect(write).toHaveBeenLastCalledWith("DeleteNode", { id: "n" });
  });
});

/** One selected row of every archived type, plus an External key
 * (living on a key provider) next to the plain key. */
const ROWS = [
  ...ALL.map((type) => ({ type, id: `${type} id` })),
  { type: "Encryption Key" as const, id: "external key id", keyProvider: "kp" },
];

/** The steps of the batch requests for `action` over ROWS, the
 * encryption keys told apart by whether they live on a provider. */
function steps(action: "batchRestore" | "batchDelete") {
  return batchRequests(action, ROWS).map(({ type, ids }) =>
    type === "Encryption Key"
      ? ids.includes("external key id")
        ? "External Key"
        : "Key"
      : type,
  );
}

type Step = Exclude<ArchivedType, "Encryption Key"> | "External Key" | "Key";

describe("batchRequests", () => {
  const order = (action: "batchRestore" | "batchDelete") => {
    const sent = steps(action);
    const at = (step: Step) => {
      const i = sent.indexOf(step);
      expect(
        i,
        `${step} missing from the ${action} order`,
      ).toBeGreaterThanOrEqual(0);
      return i;
    };
    return (a: Step, b: Step) =>
      expect(at(a), `${action}: ${a} must go before ${b}`).toBeLessThan(at(b));
  };

  it("sends every selected id once, one request per step", () => {
    for (const action of ["batchRestore", "batchDelete"] as const) {
      const requests = batchRequests(action, ROWS);
      expect(requests.flatMap(({ ids }) => ids).sort()).toEqual(
        ROWS.map(({ id }) => id).sort(),
      );
      expect(requests.every(({ ids }) => ids.length > 0)).toBe(true);
    }
  });

  it("restores what an item references before it", () => {
    const before = order("batchRestore");
    // A provider's credential needs its key active.
    before("Key", "Key Provider");
    before("Key", "Secret Provider");
    before("Key", "Filesystem Provider");
    before("External Key", "Secret Provider");
    before("External Key", "Filesystem Provider");
    // An External key needs its key provider active.
    before("Key Provider", "External Key");
    before("Filesystem Provider", "Filesystem");
    before("Secret Provider", "Environment");
    before("Secret Provider", "Secret");
    for (const key of ["Key", "External Key"] as const) {
      before(key, "Filesystem");
      before(key, "Environment");
      before(key, "Folder");
      before(key, "File");
      before(key, "Secret");
    }
    before("Filesystem", "Folder");
    before("Filesystem", "File");
    before("Folder", "File");
    before("Environment", "Secret");
  });

  it("purges what references an item before it", () => {
    const before = order("batchDelete");
    // The foreign keys hold a key until everything under it is gone.
    for (const key of ["Key", "External Key"] as const) {
      before("Secret", key);
      before("File", key);
      before("Folder", key);
      before("Environment", key);
      before("Filesystem", key);
      before("Secret Provider", key);
      before("Filesystem Provider", key);
    }
    // A key provider refuses to go while keys live on it, and holds
    // its bootstrap key.
    before("External Key", "Key Provider");
    before("Key Provider", "Key");
    // A filesystem holds its provider; nodes and secrets go with
    // their filesystem / environment.
    before("Filesystem", "Filesystem Provider");
    before("File", "Folder");
    before("Folder", "Filesystem");
    before("Secret", "Environment");
  });

  it("purges in the reverse of the restore order", () => {
    expect(steps("batchDelete")).toEqual(steps("batchRestore").reverse());
  });
});
