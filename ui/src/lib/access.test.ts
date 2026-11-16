import { Types } from "cicada_client";
import { newQueryClient } from "@/lib/query-client";
import { QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import { createElement, type ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CAPABILITIES, ROLES } from "@/test/catalog";
import { type CapabilityName, impliedCapabilities } from "./capabilities";
import {
  allows,
  allowsBelow,
  allowsNode,
  allowsSubtree,
  fileAccess,
  groupsRequired,
  holds,
  holdsAll,
  managedGroups,
  manages,
  managesGroup,
  mayName,
  type MyAccess,
  nodePath,
  reachesPolicy,
  renameNamingRule,
  restoreNamingRule,
  touches,
  useMyAccess,
} from "./access";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The signed in user's admin flag. */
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
      getUser: async () => ({ id: "u", admin: mocks.admin }),
    }),
  };
});

afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
});

const grant = (
  capability: CapabilityName,
  ids: string[] | "all",
  all_kinds: Types.ScopeKind[] = [],
  subtrees: string[] = [],
  paths: string[] = [],
) => ({
  capability: capability as MyAccess["grants"][number]["capability"],
  all: ids === "all",
  ids: ids === "all" ? [] : ids,
  subtrees,
  paths,
  all_kinds,
});

const ADMIN: MyAccess = { admin: true, grants: [], loaded: true };

/** A member holding `grants`, no admin. */
const member = (...grants: MyAccess["grants"]): MyAccess => ({
  admin: false,
  grants,
  loaded: true,
});

describe("an admin", () => {
  it("holds every capability on everything, custody included", () => {
    for (const capability of [
      "secret:read",
      "encryption_key:custody",
      "provider:connect",
      "role:update",
      "log:read",
    ] as CapabilityName[]) {
      expect(holds(ADMIN, capability)).toBe(true);
      expect(holdsAll(ADMIN, capability)).toBe(true);
      expect(allows(ADMIN, capability, "anything")).toBe(true);
    }
  });

  it("manages every group", () => {
    expect(managedGroups(ADMIN, "user:update")).toBe("all");
    expect(managedGroups(ADMIN, "device:update")).toBe("all");
    expect(managesGroup(ADMIN, "user:assign", "ops")).toBe(true);
  });

  it("reaches every principal, other admins included", () => {
    expect(manages(ADMIN, "user:update", { groups: ["ops"] })).toBe(true);
    expect(
      manages(ADMIN, "user:delete", { groups: ["ops"], admin: true }),
    ).toBe(true);
    expect(manages(ADMIN, "device:command", { groups: [] })).toBe(true);
  });

  it("reaches every policy, every user's and a groupless one included", () => {
    expect(reachesPolicy(ADMIN, "policy:update", { groups: ["ops"] })).toBe(
      true,
    );
    expect(reachesPolicy(ADMIN, "policy:delete", { groups: ["*"] })).toBe(true);
    expect(reachesPolicy(ADMIN, "policy:create", { groups: [] })).toBe(true);
  });
});

describe("a member", () => {
  it("holds what its grants say, where they say", () => {
    const access = member(
      grant("secret:read", ["env-1"]),
      grant("encryption_key:custody", ["key-1"]),
    );
    expect(holds(access, "secret:read")).toBe(true);
    expect(holdsAll(access, "secret:read")).toBe(false);
    expect(allows(access, "secret:read", "env-1")).toBe(true);
    expect(allows(access, "secret:read", "env-2")).toBe(false);
    // Custody is a capability like the others: granted per key.
    expect(allows(access, "encryption_key:custody", "key-1")).toBe(true);
    expect(allows(access, "encryption_key:custody", "key-2")).toBe(false);
    expect(holds(access, "secret:update")).toBe(false);
  });

  it("holds a grant on everything of its kind", () => {
    const access = member(grant("provider:connect", "all"));
    expect(holdsAll(access, "provider:connect")).toBe(true);
    expect(allows(access, "provider:connect", "any-provider")).toBe(true);
  });

  /** A checkpoint capability held on every environment reaches no
   * filesystem but those it names. */
  it("holds a checkpoint capability on one container kind whole", () => {
    const access = member(
      grant("checkpoint:delete", ["fs_named"], [Types.ScopeKind.Environment]),
    );
    expect(holdsAll(access, "checkpoint:delete")).toBe(false);
    expect(allows(access, "checkpoint:delete", "env_any")).toBe(true);
    expect(allows(access, "checkpoint:delete", "fs_named")).toBe(true);
    expect(allows(access, "checkpoint:delete", "fs_other")).toBe(false);
  });

  /** Core lists the environments below a held subtree among the ids,
   * as they are now. The subtree leaves its anchor out. */
  it("holds a subtree's environments, not its anchor", () => {
    const access = member(
      grant("secret:read", ["env_prod", "env_eu"], [], ["env_app"]),
    );
    expect(allows(access, "secret:read", "env_prod")).toBe(true);
    expect(allows(access, "secret:read", "env_eu")).toBe(true);
    expect(allows(access, "secret:read", "env_app")).toBe(false);
  });

  it("reaches the principals within its managed groups", () => {
    const access = member(grant("user:update", ["ops"]));
    expect(managedGroups(access, "user:update")).toEqual(["ops"]);
    expect(manages(access, "user:update", { groups: ["ops"] })).toBe(true);
    // A principal without groups takes every group.
    expect(manages(access, "user:update", { groups: [] })).toBe(false);
    expect(manages(access, "user:update", { groups: ["ops", "prod"] })).toBe(
      false,
    );
    // Not without the capability.
    expect(manages(access, "user:delete", { groups: ["ops"] })).toBe(false);
    expect(managedGroups(access, "user:delete")).toEqual([]);
  });

  /** user:assign reaches groups, not users: held on a group by name,
   * or on every group. */
  it("holds a managed group capability on a group by name", () => {
    const access = member(grant("user:assign", ["ops"]));
    expect(managesGroup(access, "user:assign", "ops")).toBe(true);
    expect(managesGroup(access, "user:assign", "prod")).toBe(false);
    // Not without the capability.
    expect(managesGroup(access, "user:update", "ops")).toBe(false);
    const everywhere = member(grant("user:assign", "all"));
    expect(managesGroup(everywhere, "user:assign", "prod")).toBe(true);
  });

  /** A prefix entry (`team/*`) reaches the groups below the prefix,
   * at any depth, not the prefix's own group (named next to it) or
   * a name sharing its text. */
  it("reaches the groups below a held prefix entry", () => {
    const access = member(
      grant("user:update", ["team", "team/*"]),
      grant("policy:update", ["team", "team/*"]),
    );
    // The entries as the grant lists them.
    expect(managedGroups(access, "user:update")).toEqual(["team", "team/*"]);
    for (const group of ["team", "team/eu", "team/eu/west"]) {
      expect(managesGroup(access, "user:update", group)).toBe(true);
      expect(manages(access, "user:update", { groups: [group] })).toBe(true);
      expect(reachesPolicy(access, "policy:update", { groups: [group] })).toBe(
        true,
      );
    }
    const below = { groups: ["team/eu", "team/us"] };
    expect(manages(access, "user:update", below)).toBe(true);
    expect(reachesPolicy(access, "policy:update", below)).toBe(true);
    // Not a name sharing the text, nor a group outside.
    expect(managesGroup(access, "user:update", "teams")).toBe(false);
    expect(manages(access, "user:update", { groups: ["teams"] })).toBe(false);
    const outside = { groups: ["team/eu", "ops"] };
    expect(manages(access, "user:update", outside)).toBe(false);
    expect(reachesPolicy(access, "policy:update", outside)).toBe(false);
    // The prefix entry alone leaves the group of its name out.
    const prefixAlone = member(grant("user:update", ["team/*"]));
    expect(managesGroup(prefixAlone, "user:update", "team")).toBe(false);
    expect(manages(prefixAlone, "user:update", { groups: ["team"] })).toBe(
      false,
    );
    expect(manages(prefixAlone, "user:update", { groups: ["team/eu"] })).toBe(
      true,
    );
    // Some groups still: a principal keeps a group.
    expect(groupsRequired(prefixAlone, "user:update")).toBe(
      "Pick at least one of your managed groups.",
    );
  });

  it("never reaches an admin user, even within every group", () => {
    const access = member(grant("user:update", "all"));
    expect(managedGroups(access, "user:update")).toBe("all");
    expect(manages(access, "user:update", { groups: [] })).toBe(true);
    expect(manages(access, "user:update", { groups: [], admin: true })).toBe(
      false,
    );
  });

  /** A team lead editing the policies of its own team. */
  it("reaches the policies within its managed groups", () => {
    const access = member(grant("policy:update", ["payments", "billing"]));
    expect(
      reachesPolicy(access, "policy:update", { groups: ["payments"] }),
    ).toBe(true);
    expect(
      reachesPolicy(access, "policy:update", {
        groups: ["payments", "billing"],
      }),
    ).toBe(true);
    // A group outside them.
    expect(
      reachesPolicy(access, "policy:update", { groups: ["payments", "ops"] }),
    ).toBe(false);
    // No group, or every user, takes every group.
    expect(reachesPolicy(access, "policy:update", { groups: [] })).toBe(false);
    expect(reachesPolicy(access, "policy:update", { groups: ["*"] })).toBe(
      false,
    );
    // Not without the capability.
    expect(
      reachesPolicy(access, "policy:delete", { groups: ["payments"] }),
    ).toBe(false);
  });

  /** A principal of no group is reached only by the capability on
   * every group: Core refuses one to a manager of some groups. */
  it("asks a manager of some groups to keep a group", () => {
    expect(
      groupsRequired(member(grant("user:create", ["ops"])), "user:create"),
    ).toBe("Pick at least one of your managed groups.");
    expect(
      groupsRequired(member(grant("user:create", "all")), "user:create"),
    ).toBeNull();
    expect(groupsRequired(ADMIN, "device:update")).toBeNull();
  });

  it("reaches every policy with the capability on every group", () => {
    const access = member(grant("policy:delete", "all"));
    expect(reachesPolicy(access, "policy:delete", { groups: ["ops"] })).toBe(
      true,
    );
    expect(reachesPolicy(access, "policy:delete", { groups: ["*"] })).toBe(
      true,
    );
    expect(reachesPolicy(access, "policy:delete", { groups: [] })).toBe(true);
  });
});

/**
 * The file capabilities on a node, by its path: the filesystem held
 * whole, the node's own path entry, or a folder entry above it.
 */
describe("nodes by path", () => {
  /** `file:read` on everything below certs of fs-1. */
  const BELOW_CERTS = grant("file:read", [], [], [], ["fs-1/certs/*"]);
  /** `file:read` on the file certs/ca.pem of fs-1 alone. */
  const CA = grant("file:read", [], [], [], ["fs-1/certs/ca.pem"]);

  it("joins a node's path", () => {
    expect(nodePath("", "certs")).toBe("certs");
    expect(nodePath("certs", "ca.pem")).toBe("certs/ca.pem");
  });

  it("holds a capability on the filesystem whole: by id, on all, or on every filesystem", () => {
    const whole = member(grant("file:read", ["fs-1"]));
    expect(allowsNode(whole, "file:read", "fs-1", "certs/ca.pem")).toBe(true);
    expect(allowsNode(whole, "file:read", "fs-1", "")).toBe(true);
    expect(allowsNode(whole, "file:read", "fs-2", "certs/ca.pem")).toBe(false);
    expect(
      allowsNode(member(grant("file:read", "all")), "file:read", "fs-2", ""),
    ).toBe(true);
    expect(
      allowsNode(
        member(grant("checkpoint:update", [], [Types.ScopeKind.Filesystem])),
        "checkpoint:update",
        "fs-2",
        "x",
      ),
    ).toBe(true);
    expect(allowsNode(ADMIN, "file:read", "fs-2", "x")).toBe(true);
  });

  it("holds it below a folder entry, never on the folder itself", () => {
    const access = member(BELOW_CERTS);
    expect(allowsNode(access, "file:read", "fs-1", "certs/ca.pem")).toBe(true);
    expect(allowsNode(access, "file:read", "fs-1", "certs/sub/x")).toBe(true);
    expect(allowsNode(access, "file:read", "fs-1", "certs")).toBe(false);
    // Not a sibling sharing the folder's name as a prefix, nor
    // another filesystem.
    expect(allowsNode(access, "file:read", "fs-1", "certs2/ca.pem")).toBe(
      false,
    );
    expect(allowsNode(access, "file:read", "fs-2", "certs/ca.pem")).toBe(false);
    // Another capability is not held there.
    expect(allowsNode(access, "file:update", "fs-1", "certs/ca.pem")).toBe(
      false,
    );
  });

  it("holds it on a node entry's node alone", () => {
    const access = member(CA);
    expect(allowsNode(access, "file:read", "fs-1", "certs/ca.pem")).toBe(true);
    expect(allowsNode(access, "file:read", "fs-1", "certs/ca.pem/x")).toBe(
      false,
    );
    expect(allowsNode(access, "file:read", "fs-1", "certs")).toBe(false);
  });

  /** Core lists the way down to what a path entry of `file:list`
   * covers. The list is a capability like the others: a read's entry
   * lists nothing. */
  it("lists the way down to an entry of file:list", () => {
    const listBelowCerts = grant("file:list", [], [], [], ["fs-1/certs/*"]);
    const listCa = grant("file:list", [], [], [], ["fs-1/certs/ca.pem"]);
    for (const access of [
      member(BELOW_CERTS, listBelowCerts),
      member(CA, listCa),
    ]) {
      expect(allowsNode(access, "file:list", "fs-1", "")).toBe(true);
      expect(allowsNode(access, "file:list", "fs-1", "certs")).toBe(true);
      expect(allowsNode(access, "file:list", "fs-1", "other")).toBe(false);
    }
    expect(
      allowsNode(member(listBelowCerts), "file:list", "fs-1", "certs/ca.pem"),
    ).toBe(true);
    expect(
      allowsNode(member(listCa), "file:list", "fs-1", "certs/key.pem"),
    ).toBe(false);
    // The read's entry alone lists nothing, not even the way down.
    for (const access of [member(BELOW_CERTS), member(CA)]) {
      expect(allowsNode(access, "file:list", "fs-1", "")).toBe(false);
      expect(allowsNode(access, "file:list", "fs-1", "certs")).toBe(false);
    }
    // Nor does a grant on another filesystem, or of another kind.
    expect(allowsNode(member(listBelowCerts), "file:list", "fs-2", "")).toBe(
      false,
    );
    expect(
      allowsNode(
        member(grant("secret:read", ["env-1"])),
        "file:list",
        "fs-1",
        "",
      ),
    ).toBe(false);
  });

  it("holds it below a folder at or under a folder entry", () => {
    const access = member(BELOW_CERTS);
    expect(allowsBelow(access, "file:read", "fs-1", "certs")).toBe(true);
    expect(allowsBelow(access, "file:read", "fs-1", "certs/sub")).toBe(true);
    expect(allowsBelow(access, "file:read", "fs-1", "")).toBe(false);
    expect(allowsBelow(access, "file:read", "fs-1", "certs2")).toBe(false);
    // A node entry covers nothing below its node.
    expect(allowsBelow(member(CA), "file:read", "fs-1", "certs")).toBe(false);
    expect(
      allowsBelow(
        member(grant("file:read", ["fs-1"])),
        "file:read",
        "fs-1",
        "",
      ),
    ).toBe(true);
  });

  /** Core's `allows_tree`: a folder's restore, purge, rename, move or
   * copy takes the capability on the folder and on everything below
   * it, a file's on the file alone. */
  it("holds it on a subtree: the node, and a folder's contents with it", () => {
    const { File, Folder } = Types.NodeKind;
    const subtree = (access: MyAccess, path: string, kind: Types.NodeKind) =>
      allowsSubtree(access, "file:read", "fs-1", path, kind);
    // Below a folder entry: a file, and a folder with its contents.
    const belowCerts = member(BELOW_CERTS);
    expect(subtree(belowCerts, "certs/ca.pem", File)).toBe(true);
    expect(subtree(belowCerts, "certs/sub", Folder)).toBe(true);
    // The folder the entry is anchored at is not covered, nor
    // anything off the entry.
    expect(subtree(belowCerts, "certs", Folder)).toBe(false);
    expect(subtree(belowCerts, "other", File)).toBe(false);
    // A plain entry covers its file, and a folder without what is
    // below it: the folder's name and contents stay out of reach.
    expect(subtree(member(CA), "certs/ca.pem", File)).toBe(true);
    const onFolder = member(grant("file:read", [], [], [], ["fs-1/certs"]));
    expect(subtree(onFolder, "certs", Folder)).toBe(false);
    expect(subtree(onFolder, "certs", File)).toBe(true);
    // Both entries, or the filesystem whole, cover the folder and
    // everything below it.
    const both = member(
      grant("file:read", [], [], [], ["fs-1/certs", "fs-1/certs/*"]),
    );
    expect(subtree(both, "certs", Folder)).toBe(true);
    expect(subtree(member(grant("file:read", ["fs-1"])), "certs", Folder)).toBe(
      true,
    );
    expect(subtree(ADMIN, "certs", Folder)).toBe(true);
  });

  it("touches a filesystem whole or through an entry", () => {
    expect(touches(member(BELOW_CERTS), "file:read", "fs-1")).toBe(true);
    expect(touches(member(BELOW_CERTS), "file:read", "fs-2")).toBe(false);
    expect(touches(member(BELOW_CERTS), "file:update", "fs-1")).toBe(false);
    expect(
      touches(member(grant("file:read", ["fs-1"])), "file:read", "fs-1"),
    ).toBe(true);
  });

  /** The record's marks (the whole-filesystem grants) are the fast
   * path; a path entry's holder is marked with nothing there. */
  it("decides a filesystem's files by the record's marks, else by the path", () => {
    const marked = fileAccess(member(), {
      id: "fs-1",
      capabilities: [Types.Capability.FileRead],
    });
    expect(marked.on("file:read", "anything")).toBe(true);
    expect(marked.on("file:read", undefined)).toBe(true);
    expect(marked.on("file:update", "anything")).toBe(false);

    const unmarked = fileAccess(member(BELOW_CERTS), {
      id: "fs-1",
      capabilities: [],
    });
    expect(unmarked.on("file:read", "certs/ca.pem")).toBe(true);
    expect(unmarked.on("file:read", "certs")).toBe(false);
    // An unknown path holds nothing yet.
    expect(unmarked.on("file:read", undefined)).toBe(false);
    expect(unmarked.below("file:read", "certs")).toBe(true);
    // A folder takes the capability on its contents too, a file not.
    expect(
      unmarked.subtree("file:read", "certs/sub", Types.NodeKind.Folder),
    ).toBe(true);
    expect(unmarked.subtree("file:read", "certs", Types.NodeKind.Folder)).toBe(
      false,
    );
    const node = fileAccess(member(CA), { id: "fs-1", capabilities: [] });
    expect(node.subtree("file:read", "certs/ca.pem", Types.NodeKind.File)).toBe(
      true,
    );
    expect(
      node.subtree("file:read", "certs/ca.pem", Types.NodeKind.Folder),
    ).toBe(false);
    expect(unmarked.anywhere("file:read")).toBe(true);
    expect(unmarked.anywhere("file:update")).toBe(false);
    // No record: nothing.
    expect(
      fileAccess(member(BELOW_CERTS), undefined).on(
        "file:read",
        "certs/ca.pem",
      ),
    ).toBe(false);
  });
});

describe("the naming rule", () => {
  const ON = { users: true, devices: true };
  const DEVICES = { users: false, devices: true };
  const OFF = { users: false, devices: false };
  /** The reader role on `environment` and on `filesystem`: what
   * implied group access hands a group's users there. */
  const readerOn = (environment: string, filesystem: string) => [
    grant("secret:list", [environment]),
    grant("secret:read", [environment]),
    grant("environment:list", [environment]),
    grant("mapping:list", [environment]),
    grant("file:list", [filesystem]),
    grant("file:read", [filesystem]),
    grant("filesystem:list", [filesystem]),
  ];

  /** A name hands a group of it every capability implied access
   * gives there, not the value read alone (Core's `may_name`). */
  it("takes every capability a name gives while implied group access is on", () => {
    const access = member(...readerOn("env_named", "fs_named"));
    expect(mayName(access, "secret:read", "env_named", ON)).toBe(true);
    expect(mayName(access, "file:read", "fs_named", ON)).toBe(true);
    expect(mayName(access, "secret:read", "env_other", ON)).toBe(false);
    expect(mayName(access, "file:read", "fs_other", ON)).toBe(false);

    // The value read alone no longer names.
    const reads = member(
      grant("secret:read", ["env_named"]),
      grant("file:read", ["fs_named"]),
    );
    expect(mayName(reads, "secret:read", "env_named", ON)).toBe(false);
    expect(mayName(reads, "file:read", "fs_named", ON)).toBe(false);

    // Off, a name gives nothing.
    expect(mayName(reads, "secret:read", "env_other", OFF)).toBe(true);
    expect(mayName(reads, "file:read", "fs_other", OFF)).toBe(true);
  });

  /** On for devices alone, a group's devices get the capabilities a
   * device can hold: the secret and file ones, and filesystem:list. */
  it("takes the device capabilities while implied access is on for devices alone", () => {
    const devices = member(
      grant("secret:list", ["env_named"]),
      grant("secret:read", ["env_named"]),
      grant("file:list", ["fs_named"]),
      grant("file:read", ["fs_named"]),
      grant("filesystem:list", ["fs_named"]),
    );
    expect(mayName(devices, "secret:read", "env_named", DEVICES)).toBe(true);
    expect(mayName(devices, "file:read", "fs_named", DEVICES)).toBe(true);
    // The users' share needs the lists a device cannot hold.
    expect(mayName(devices, "secret:read", "env_named", ON)).toBe(false);
    expect(
      mayName(
        member(
          grant("file:list", ["fs_named"]),
          grant("file:read", ["fs_named"]),
        ),
        "file:read",
        "fs_named",
        DEVICES,
      ),
    ).toBe(false);
  });

  it("names what a rename and a restore take", () => {
    expect(renameNamingRule("secret:read", ON)).toBe(
      "A group named like the environment's path reads it without a policy: renaming it takes secret:list, secret:read, environment:list and mapping:list on it and on every environment below it.",
    );
    expect(renameNamingRule("file:read", DEVICES)).toBe(
      "A group named like the filesystem reads it without a policy: renaming it takes file:list, file:read and filesystem:list on it.",
    );
    expect(restoreNamingRule("secret:read", DEVICES)).toBe(
      "A group named like the environment's path reads it without a policy: restoring it takes secret:list and secret:read on it.",
    );
  });

  /** Core takes the `reader` role's capabilities of the resource's
   * kind: the UI's list follows the role's definition. */
  it("takes the reader role's capabilities of each kind", () => {
    const reader = ROLES.find((role) => role.name === "reader")!;
    const kindOf = (capability: string) =>
      CAPABILITIES.find((entry) => entry.capability === capability)?.scope_kind;
    expect(impliedCapabilities("secret:read", ON)).toEqual(
      reader.capabilities.filter(
        (capability) => kindOf(capability) === Types.ScopeKind.Environment,
      ),
    );
    expect(impliedCapabilities("file:read", ON)).toEqual(
      reader.capabilities.filter(
        (capability) => kindOf(capability) === Types.ScopeKind.Filesystem,
      ),
    );
    expect(impliedCapabilities("file:read", OFF)).toEqual([]);
  });

  it("lets an admin name anything", () => {
    expect(mayName(ADMIN, "secret:read", "env_any", ON)).toBe(true);
    expect(mayName(ADMIN, "file:read", "fs_any", ON)).toBe(true);
  });
});

function wrapper({ children }: { children: ReactNode }) {
  return createElement(
    QueryClientProvider,
    { client: newQueryClient() },
    children,
  );
}

describe("useMyAccess", () => {
  it("takes an admin's flag before GetMyAccess answers", async () => {
    mocks.admin = true;
    // Never answers.
    mocks.read.mockImplementation(() => new Promise(() => {}));
    const { result } = renderHook(() => useMyAccess(), { wrapper });
    await waitFor(() => expect(result.current.admin).toBe(true));
    expect(result.current.loaded).toBe(false);
    expect(holds(result.current, "encryption_key:custody")).toBe(true);
  });

  it("takes GetMyAccess's admin for the admin flag", async () => {
    mocks.read.mockResolvedValue({ admin: true, grants: [] });
    const { result } = renderHook(() => useMyAccess(), { wrapper });
    await waitFor(() => expect(result.current.loaded).toBe(true));
    expect(result.current.admin).toBe(true);
  });

  it("holds a member's grants alone", async () => {
    mocks.read.mockResolvedValue({
      admin: false,
      grants: [grant("log:read", "all")],
    });
    const { result } = renderHook(() => useMyAccess(), { wrapper });
    await waitFor(() => expect(result.current.loaded).toBe(true));
    expect(result.current.admin).toBe(false);
    expect(holds(result.current, "log:read")).toBe(true);
    expect(holds(result.current, "encryption_key:custody")).toBe(false);
    expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {});
  });
});
