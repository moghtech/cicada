import { CAPABILITIES, CUSTOM_ROLE, ROLES } from "@/test/catalog";
import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import {
  accessLevel,
  below,
  type ClientGrants,
  coversGroupEntry,
  effectiveCapabilities,
  grantedCapabilities,
  groupPrefix,
  has,
  isScopeAll,
  pathEntry,
  pathEntryHint,
  pathEntryOf,
  policyGrantsState,
  policySubset,
  reachesGroup,
  roleModified,
  roleRef,
  scopeEntryHint,
  scopesInUse,
  type SubsetDraft,
  type SubsetSaved,
  subtreeAnchor,
  subtreeEntry,
  subtreeHint,
  unscopedCapabilities,
} from "./capabilities";
import { environmentTree } from "./environment";

const {
  SecretList,
  SecretRead,
  SecretCreate,
  SecretUpdate,
  FileList,
  FileRead,
  EnvironmentList,
  MappingList,
  FilesystemList,
  CheckpointUpdate,
  EncryptionKeyWrap,
  EncryptionKeyCreate,
  EnvironmentCreate,
  FilesystemCreate,
  ProviderConnect,
  UserUpdate,
  LogRead,
} = Types.Capability;

const NO_SCOPES = {
  environments: [],
  filesystems: [],
  encryption_keys: [],
  providers: [],
  managed_groups: [],
};
/** No scope list in use. */
const UNUSED = {
  environments: false,
  filesystems: false,
  encryption_keys: false,
  providers: false,
  managed_groups: false,
};

describe("has", () => {
  it("checks the record's capabilities", () => {
    const record = { capabilities: [SecretCreate] };
    expect(has(record, "secret:create")).toBe(true);
    // Write does not imply read.
    expect(has(record, "secret:read")).toBe(false);
    expect(has(record, "file:create")).toBe(false);
  });

  /** A list is a capability like the others: the record names it, or
   * it is not held. */
  it("implies no list from another capability of the area", () => {
    expect(has({ capabilities: [SecretUpdate] }, "secret:list")).toBe(false);
    expect(
      has({ capabilities: [SecretList, SecretUpdate] }, "secret:list"),
    ).toBe(true);
    expect(has({ capabilities: [FileRead] }, "secret:list")).toBe(false);
  });

  it("holds nothing without a record or its capabilities", () => {
    expect(has(undefined, "secret:list")).toBe(false);
    expect(has({}, "secret:list")).toBe(false);
  });
});

describe("policy grants", () => {
  it("unions the roles' and the explicit capabilities in catalog order", () => {
    expect(
      grantedCapabilities(
        ["reader"],
        [EncryptionKeyWrap, SecretList, SecretRead],
        ROLES,
        CAPABILITIES,
      ),
    ).toEqual([
      SecretList,
      SecretRead,
      FileList,
      FileRead,
      EnvironmentList,
      MappingList,
      FilesystemList,
      EncryptionKeyWrap,
    ]);
  });

  /** A policy grants a built-in role by its name, a custom one by its
   * id: nothing else matches. */
  it("matches a built-in role by name, a custom role by id", () => {
    const roles = [...ROLES, CUSTOM_ROLE];
    expect(roleRef(ROLES[1])).toBe("reader");
    expect(roleRef(CUSTOM_ROLE)).toBe("role_01jdeployers");
    expect(
      grantedCapabilities(
        ["role_01jdeployers"],
        [EncryptionKeyWrap],
        roles,
        CAPABILITIES,
      ),
    ).toEqual([SecretRead, SecretCreate, EncryptionKeyWrap]);
    expect(
      grantedCapabilities(
        ["deployers", "role_builtin_reader"],
        [],
        roles,
        CAPABILITIES,
      ),
    ).toEqual([]);
  });

  it("tells a modified built-in role", () => {
    expect(roleModified(ROLES[0])).toBe(false);
    expect(roleModified({ ...ROLES[0], auto_update: false })).toBe(true);
    // A custom role has no built-in definition to be off.
    expect(roleModified(CUSTOM_ROLE)).toBe(false);
  });

  it("tells the scopes in use per scope kind", () => {
    expect(scopesInUse([SecretRead], CAPABILITIES)).toEqual({
      ...UNUSED,
      environments: true,
    });
    // A checkpoint's container: environments or filesystems.
    expect(scopesInUse([CheckpointUpdate], CAPABILITIES)).toEqual({
      ...UNUSED,
      environments: true,
      filesystems: true,
    });
    expect(scopesInUse([EncryptionKeyWrap, LogRead], CAPABILITIES)).toEqual({
      ...UNUSED,
      encryption_keys: true,
    });
    expect(scopesInUse([ProviderConnect, UserUpdate], CAPABILITIES)).toEqual({
      ...UNUSED,
      providers: true,
      managed_groups: true,
    });
    // The creates are global: no scope.
    expect(
      scopesInUse(
        [EnvironmentCreate, FilesystemCreate, EncryptionKeyCreate],
        CAPABILITIES,
      ),
    ).toEqual(UNUSED);
  });

  it("leaves out of the effective ones those without a scope", () => {
    const granted = [SecretRead, FileRead, CheckpointUpdate, LogRead];
    expect(effectiveCapabilities(granted, NO_SCOPES, CAPABILITIES)).toEqual([
      LogRead,
    ]);
    expect(
      effectiveCapabilities(
        granted,
        { ...NO_SCOPES, environments: ["*"] },
        CAPABILITIES,
      ),
    ).toEqual([SecretRead, CheckpointUpdate, LogRead]);
  });

  it("applies the provider and managed group capabilities to their scopes", () => {
    const granted = [ProviderConnect, UserUpdate, EnvironmentCreate];
    expect(effectiveCapabilities(granted, NO_SCOPES, CAPABILITIES)).toEqual([
      EnvironmentCreate,
    ]);
    expect(
      effectiveCapabilities(
        granted,
        { ...NO_SCOPES, providers: ["prov-1"], managed_groups: ["*"] },
        CAPABILITIES,
      ),
    ).toEqual(granted);
  });

  it("finds the explicit capabilities Core would refuse", () => {
    expect(
      unscopedCapabilities(
        [SecretCreate, EncryptionKeyWrap],
        { ...NO_SCOPES, encryption_keys: ["key-1"] },
        CAPABILITIES,
      ),
    ).toEqual([SecretCreate]);
    // Unknown while the catalog loads.
    expect(unscopedCapabilities([SecretCreate], NO_SCOPES, undefined)).toEqual(
      [],
    );
  });

  it("shows a scope in use, or holding something", () => {
    const state = policyGrantsState(
      {
        roles: ["key-manager"],
        capabilities: [],
        ...NO_SCOPES,
        filesystems: ["fs-1"],
      },
      ROLES,
      CAPABILITIES,
    );
    expect(state.shown).toEqual({
      ...UNUSED,
      filesystems: true,
      encryption_keys: true,
    });
    expect(state.inUse.filesystems).toBe(false);
    // The global create needs no scope. The rest reach no key.
    expect(state.effective).toEqual(["encryption_key:create"]);
    // A role's capability without a scope is inert, not refused.
    expect(state.unscoped).toEqual([]);
  });

  it('reads "*" alone as every one of a kind', () => {
    expect(isScopeAll(["*"])).toBe(true);
    expect(isScopeAll(["*", "env-1"])).toBe(false);
    expect(isScopeAll([])).toBe(false);
  });

  it("reads an environment's subtree entry by its anchor", () => {
    expect(subtreeEntry("env_app")).toBe("env_app/*");
    expect(subtreeAnchor("env_app/*")).toBe("env_app");
    // Its name names the anchor's path.
    expect(subtreeAnchor("app/prod/*")).toBe("app/prod");
    for (const entry of ["env_app", "*", "/*", "app/prod"]) {
      expect(subtreeAnchor(entry)).toBeUndefined();
    }
    expect(subtreeHint("app")).toBe(
      "Every environment below app, current and future, but not app itself.",
    );
  });
});

describe("path entries", () => {
  it("parses a filesystem's path entries, not its ids", () => {
    expect(pathEntry("fs_x/certs/*")).toEqual({
      filesystem: "fs_x",
      path: "certs",
      descendants: true,
    });
    expect(pathEntry("fs_x/certs/ca.pem")).toEqual({
      filesystem: "fs_x",
      path: "certs/ca.pem",
      descendants: false,
    });
    expect(pathEntry("fs_x")).toBeUndefined();
    expect(pathEntry("*")).toBeUndefined();
    // The whole filesystem is written as the id.
    expect(pathEntry("fs_x/*")).toBeUndefined();
    // A name resolved for an entry parses the same way.
    expect(pathEntry("configs/certs/*")).toEqual({
      filesystem: "configs",
      path: "certs",
      descendants: true,
    });
  });

  it("writes an entry back as Core reads it", () => {
    expect(
      pathEntryOf({ filesystem: "fs_x", path: "certs", descendants: true }),
    ).toBe("fs_x/certs/*");
    expect(
      pathEntryOf({
        filesystem: "fs_x",
        path: "certs/ca.pem",
        descendants: false,
      }),
    ).toBe("fs_x/certs/ca.pem");
  });

  it("tells what lies below a folder", () => {
    expect(below("certs/ca.pem", "certs")).toBe(true);
    expect(below("certs/a/b", "certs")).toBe(true);
    expect(below("certs", "certs")).toBe(false);
    expect(below("certs2/x", "certs")).toBe(false);
    // Everything is below the root.
    expect(below("anything", "")).toBe(true);
    expect(below("", "")).toBe(false);
  });

  /** A plain entry on a folder covers the folder's modes and
   * settings alone: its name and its contents take a folder entry,
   * as renaming, moving, archiving, restoring or copying a folder
   * changes everything below it. */
  it("hints what a path entry covers", () => {
    const certs = { filesystem: "fs_x", path: "certs" };
    expect(pathEntryHint({ ...certs, descendants: false }, "configs")).toBe(
      "The file or folder at certs of configs alone: a folder's modes and settings, not its contents nor its name.",
    );
    expect(pathEntryHint({ ...certs, descendants: true }, "configs")).toBe(
      "Everything below the folder certs of configs, current and future, but not the folder itself.",
    );
  });

  it("hints what an entry covers, by its name", () => {
    expect(
      scopeEntryHint("filesystems", "fs_x/certs/*", "configs/certs/*"),
    ).toBe(
      "Everything below the folder certs of configs, current and future, but not the folder itself.",
    );
    expect(
      scopeEntryHint("filesystems", "fs_x/app.env", "configs/app.env"),
    ).toBe(
      "The file or folder at app.env of configs alone: a folder's modes and settings, not its contents nor its name.",
    );
    expect(scopeEntryHint("filesystems", "fs_x", "configs")).toBeUndefined();
    expect(scopeEntryHint("environments", "env_app/*", "app/*")).toBe(
      subtreeHint("app"),
    );
    // An environment named `*`: no subtree entry.
    expect(
      scopeEntryHint("environments", "env_star", "other/*"),
    ).toBeUndefined();
    expect(scopeEntryHint("encryption_keys", "key/x", "k/x")).toBeUndefined();
  });
});

/** A prefix entry of the managed groups (`"<prefix>/*"`): every
 * group below the prefix, never the group of its name. */
describe("group prefix entries", () => {
  it("tells a prefix entry's prefix", () => {
    expect(groupPrefix("team/*")).toBe("team");
    expect(groupPrefix("team/eu/*")).toBe("team/eu");
    expect(groupPrefix("team")).toBeUndefined();
    expect(groupPrefix("team/eu")).toBeUndefined();
    expect(groupPrefix("*")).toBeUndefined();
    // Core refuses it: no prefix.
    expect(groupPrefix("/*")).toBeUndefined();
  });

  it("reaches a named group, or one below a prefix entry", () => {
    const entries = ["team", "team/*", "ops"];
    for (const group of ["team", "team/eu", "team/eu/west", "ops"]) {
      expect(reachesGroup(entries, group), group).toBe(true);
    }
    for (const group of ["teams", "team2/eu", "other", "*", "/*"]) {
      expect(reachesGroup(entries, group), group).toBe(false);
    }
    // The prefix entry alone leaves the group of its name out.
    expect(reachesGroup(["team/*"], "team")).toBe(false);
    expect(reachesGroup(["team/*"], "team/eu")).toBe(true);
    expect(reachesGroup([], "team")).toBe(false);
  });

  it("covers a group by name or a prefix entry above it, a prefix entry by one at or above it", () => {
    const held = ["team/*"];
    for (const entry of ["team/eu", "team/eu/west", "team/*", "team/eu/*"]) {
      expect(coversGroupEntry(held, entry), entry).toBe(true);
    }
    for (const entry of ["team", "teams", "teams/*", "other/eu", "*"]) {
      expect(coversGroupEntry(held, entry), entry).toBe(false);
    }
    // The group of the prefix's name covers that group alone.
    expect(coversGroupEntry(["team"], "team")).toBe(true);
    expect(coversGroupEntry(["team"], "team/*")).toBe(false);
    expect(coversGroupEntry(["team"], "team/eu")).toBe(false);
    // Entries on every current group below cover no prefix entry.
    expect(coversGroupEntry(["team/eu", "team/us"], "team/*")).toBe(false);
  });
});

describe("accessLevel", () => {
  it.each([
    [[SecretRead, SecretUpdate], "Read / Write"],
    [[SecretList, SecretRead], "Read"],
    [[SecretCreate], "Write only"],
    [[SecretList], "List"],
    [[FileRead], undefined],
  ])("%j: %s", (capabilities, level) => {
    expect(accessLevel(capabilities, "secret")).toBe(level);
  });
});

describe("policySubset", () => {
  const { SecretDelete, CheckpointUpdate: Checkpoint } = Types.Capability;

  const grant = (
    capability: Types.Capability,
    ids: string[] | "all",
    all_kinds: Types.ScopeKind[] = [],
    subtrees: string[] = [],
    paths: string[] = [],
  ): Types.CapabilityGrant => ({
    capability,
    all: ids === "all",
    ids: ids === "all" ? [] : ids,
    subtrees,
    paths,
    all_kinds,
  });
  /** A member holding `grants`, its access loaded. */
  const member = (...grants: Types.CapabilityGrant[]): ClientGrants => ({
    admin: false,
    loaded: true,
    grants,
  });
  /** An enabled draft of `granted` over `scopes`, for the ops group. */
  const draft = (
    granted: Types.Capability[],
    scopes: Partial<SubsetDraft> = {},
  ): SubsetDraft => ({
    ...NO_SCOPES,
    enabled: true,
    groups: ["ops"],
    granted,
    ...scopes,
  });
  /** The saved policy an update edits: the draft as Core derived it. */
  const saved = (policy: SubsetDraft): SubsetSaved => ({
    ...policy,
    effective_capabilities: effectiveCapabilities(
      policy.granted,
      policy,
      CAPABILITIES,
    ),
  });

  describe("a create", () => {
    it("lacks what the client holds nowhere it is granted", () => {
      const client = member(grant(SecretRead, ["env-prod"]));
      const subset = policySubset(
        client,
        draft([SecretRead], { environments: ["env-prod", "env-dev"] }),
        undefined,
        CAPABILITIES,
      );
      expect(subset.whole).toBe(true);
      expect(subset.lacks).toEqual([
        { capability: SecretRead, field: "environments", lacking: ["env-dev"] },
      ]);
      expect(subset.mayPick("environments", "env-prod")).toBe(true);
      expect(subset.mayPick("environments", "env-dev")).toBe(false);
      expect(subset.mayPickAll("environments")).toBe(false);
      expect(subset.limiting("environments")).toEqual([SecretRead]);
      // Nothing granted on the filesystems: any one fits.
      expect(subset.mayPick("filesystems", "fs-any")).toBe(true);
      expect(subset.mayPickAll("filesystems")).toBe(true);
    });

    it("lacks everything of a kind short of the capability on all", () => {
      const subset = policySubset(
        member(grant(SecretRead, ["env-prod"]), grant(LogRead, "all")),
        draft([SecretRead, LogRead, UserUpdate], {
          environments: ["*"],
          managed_groups: ["ops"],
        }),
        undefined,
        CAPABILITIES,
      );
      expect(subset.lacks).toEqual([
        { capability: SecretRead, field: "environments", lacking: "all" },
        { capability: UserUpdate, field: "managed_groups", lacking: ["ops"] },
      ]);
    });

    it("lacks a global capability the client does not hold", () => {
      const subset = policySubset(
        member(),
        draft([EnvironmentCreate]),
        undefined,
        CAPABILITIES,
      );
      expect(subset.lacks).toEqual([
        { capability: EnvironmentCreate, field: "global", lacking: "all" },
      ]);
    });

    /** A list is a capability like the others: a read held implies
     * none, so a role's lists take the lists held. */
    it("lacks a list the client holds no more than its read", () => {
      const subset = policySubset(
        member(grant(SecretRead, ["env-prod"])),
        draft([SecretList], { environments: ["env-prod"] }),
        undefined,
        CAPABILITIES,
      );
      expect(subset.lacks).toEqual([
        {
          capability: SecretList,
          field: "environments",
          lacking: ["env-prod"],
        },
      ]);
      expect(subset.lacksOn(SecretList)).toBe("environments");
      // The reader role's lists, granted by a client holding its
      // reads alone.
      const reader = ROLES.find((role) => role.name === "reader")!;
      const roleSubset = policySubset(
        member(grant(SecretRead, "all"), grant(FileRead, "all")),
        draft(reader.capabilities, {
          environments: ["*"],
          filesystems: ["*"],
        }),
        undefined,
        CAPABILITIES,
      );
      expect(roleSubset.lacks).toEqual([
        { capability: SecretList, field: "environments", lacking: "all" },
        { capability: FileList, field: "filesystems", lacking: "all" },
        { capability: EnvironmentList, field: "environments", lacking: "all" },
        { capability: MappingList, field: "environments", lacking: "all" },
        { capability: FilesystemList, field: "filesystems", lacking: "all" },
      ]);
    });

    it("refuses adding a capability lacked on a picked scope", () => {
      const subset = policySubset(
        member(grant(SecretRead, "all"), grant(SecretUpdate, ["env-prod"])),
        draft([SecretRead], { environments: ["*"] }),
        undefined,
        CAPABILITIES,
      );
      expect(subset.lacksOn(SecretRead)).toBeUndefined();
      expect(subset.lacksOn(SecretUpdate)).toBe("environments");
      // No filesystem picked: nothing granted there yet.
      expect(subset.lacksOn(FileRead)).toBeUndefined();
    });

    /** A checkpoint capability counts kind by kind. */
    it("holds a checkpoint capability on one container kind whole", () => {
      const client = member(
        grant(Checkpoint, ["fs-held"], [Types.ScopeKind.Environment]),
      );
      const subset = policySubset(
        client,
        draft([Checkpoint], {
          environments: ["*"],
          filesystems: ["fs-held", "fs-other"],
        }),
        undefined,
        CAPABILITIES,
      );
      expect(subset.lacks).toEqual([
        {
          capability: Checkpoint,
          field: "filesystems",
          lacking: ["fs-other"],
        },
      ]);
      expect(subset.mayPickAll("environments")).toBe(true);
      expect(subset.mayPickAll("filesystems")).toBe(false);
    });

    it("offers the managed groups the identity capabilities fit", () => {
      const client = member(
        grant(UserUpdate, ["ops", "dev", "web"]),
        grant(Types.Capability.UserDelete, ["ops", "dev"]),
      );
      const subset = policySubset(
        client,
        draft([UserUpdate, Types.Capability.UserDelete]),
        undefined,
        CAPABILITIES,
      );
      expect(subset.groupsWithin()).toEqual(["dev", "ops"]);
      expect(subset.mayPickAll("managed_groups")).toBe(false);
      // On every group: any group fits.
      expect(
        policySubset(
          member(grant(UserUpdate, "all")),
          draft([UserUpdate]),
          undefined,
          CAPABILITIES,
        ).groupsWithin(),
      ).toBe("all");
    });
  });

  describe("an update", () => {
    const client = member(grant(SecretRead, ["env-prod"]));
    const before = draft([SecretRead], { environments: ["env-team"] });

    it("counts what it adds alone", () => {
      // The saved environment stays, though the client lacks it.
      const kept = policySubset(
        client,
        draft([SecretRead], { environments: ["env-team", "env-prod"] }),
        saved(before),
        CAPABILITIES,
      );
      expect(kept.whole).toBe(false);
      expect(kept.lacks).toEqual([]);
      expect(kept.mayPick("environments", "env-team")).toBe(true);
      expect(kept.mayPick("environments", "env-dev")).toBe(false);
      // A new capability counts on every environment picked.
      const added = policySubset(
        member(grant(SecretRead, ["env-prod"]), grant(SecretDelete, "all")),
        draft([SecretRead, SecretUpdate, SecretDelete], {
          environments: ["env-team"],
        }),
        saved(before),
        CAPABILITIES,
      );
      expect(added.lacks).toEqual([
        {
          capability: SecretUpdate,
          field: "environments",
          lacking: ["env-team"],
        },
      ]);
    });

    it("counts the whole policy once it adds a group", () => {
      const subset = policySubset(
        client,
        draft([SecretRead], {
          environments: ["env-team"],
          groups: ["ops", "web"],
        }),
        saved(before),
        CAPABILITIES,
      );
      expect(subset.whole).toBe(true);
      expect(subset.lacks).toEqual([
        {
          capability: SecretRead,
          field: "environments",
          lacking: ["env-team"],
        },
      ]);
      expect(subset.mayPick("environments", "env-team")).toBe(false);
    });

    it("counts the whole policy once it enables it", () => {
      const subset = policySubset(
        client,
        before,
        saved({ ...before, enabled: false }),
        CAPABILITIES,
      );
      expect(subset.whole).toBe(true);
      expect(subset.lacks).toHaveLength(1);
    });

    /** The saved policy granted its read alone: its list is new,
     * however the read is held. */
    it("counts a list the saved policy's read did not grant", () => {
      const subset = policySubset(
        member(grant(SecretRead, "all")),
        draft([SecretList], { environments: ["env-team"] }),
        saved(before),
        CAPABILITIES,
      );
      expect(subset.lacks).toEqual([
        {
          capability: SecretList,
          field: "environments",
          lacking: ["env-team"],
        },
      ]);
      // Granted with the read, it stays.
      const listed = draft([SecretList, SecretRead], {
        environments: ["env-team"],
      });
      expect(
        policySubset(member(), listed, saved(listed), CAPABILITIES).lacks,
      ).toEqual([]);
    });

    it("lets a policy of every environment narrow freely", () => {
      const all = draft([SecretRead], { environments: ["*"] });
      const subset = policySubset(
        member(),
        draft([SecretRead], { environments: ["env-dev"] }),
        saved(all),
        CAPABILITIES,
      );
      expect(subset.lacks).toEqual([]);
      expect(subset.mayPick("environments", "env-any")).toBe(true);
      expect(subset.mayPickAll("environments")).toBe(true);
    });
  });

  describe("subtree entries", () => {
    /** The environments the client lists: app's tree, and app2 (a
     * sibling sharing app's name as a prefix). */
    const ENVIRONMENTS = [
      { id: "env_app", path: "app" },
      { id: "env_prod", path: "app/prod", parent: "env_app" },
      { id: "env_eu", path: "app/prod/eu", parent: "env_prod" },
      { id: "env_dev", path: "app/dev", parent: "env_app" },
      { id: "env_app2", path: "app2" },
    ];
    const TREE = environmentTree(ENVIRONMENTS);
    /** secret:read on everything below app: Core lists the
     * environments below it among the ids. */
    const BELOW_APP = grant(
      SecretRead,
      ["env_prod", "env_eu", "env_dev"],
      [],
      ["env_app"],
    );
    /** What a create of `environments` lacks, granting secret:read. */
    const lacking = (
      client: ClientGrants,
      environments: string[],
      tree = TREE,
    ) =>
      policySubset(
        client,
        draft([SecretRead], { environments }),
        undefined,
        CAPABILITIES,
        tree,
      ).lacks;

    it("takes a subtree held at or above it", () => {
      // app2 held by itself too: its name starts like app's.
      const client = member({
        ...BELOW_APP,
        ids: [...BELOW_APP.ids, "env_app2"],
      });
      expect(lacking(client, ["env_app/*"])).toEqual([]);
      expect(lacking(client, ["env_prod/*", "env_eu/*"])).toEqual([]);
      // Not a sibling sharing the anchor's name as a prefix.
      expect(lacking(client, ["env_app2/*"])).toEqual([
        {
          capability: SecretRead,
          field: "environments",
          lacking: ["env_app2/*"],
        },
      ]);
      const subset = policySubset(
        client,
        draft([SecretRead]),
        undefined,
        CAPABILITIES,
        TREE,
      );
      expect(subset.mayPick("environments", "env_dev/*")).toBe(true);
      expect(subset.mayPick("environments", "env_app2/*")).toBe(false);
    });

    /** Holding everything below app covers the environments below
     * it, not app itself. */
    it("covers the environments below a held subtree, not its anchor", () => {
      const client = member(BELOW_APP);
      expect(lacking(client, ["env_prod", "env_eu"])).toEqual([]);
      expect(lacking(client, ["env_app"])).toEqual([
        { capability: SecretRead, field: "environments", lacking: ["env_app"] },
      ]);
    });

    /** Future children would be granted too. */
    it("is not covered by grants on every current child", () => {
      const client = member(
        grant(SecretRead, ["env_app", "env_prod", "env_eu", "env_dev"]),
      );
      expect(lacking(client, ["env_app/*", "env_prod"])).toEqual([
        {
          capability: SecretRead,
          field: "environments",
          lacking: ["env_app/*"],
        },
      ]);
      const subset = policySubset(
        client,
        draft([SecretRead]),
        undefined,
        CAPABILITIES,
        TREE,
      );
      expect(subset.mayPick("environments", "env_eu")).toBe(true);
      expect(subset.mayPick("environments", "env_eu/*")).toBe(false);
    });

    it("is covered by a capability held on every environment", () => {
      expect(lacking(member(grant(SecretRead, "all")), ["env_app/*"])).toEqual(
        [],
      );
      // A checkpoint capability held on every environment alone.
      const subset = policySubset(
        member(grant(Checkpoint, [], [Types.ScopeKind.Environment])),
        draft([Checkpoint], { environments: ["env_app/*"] }),
        undefined,
        CAPABILITIES,
        TREE,
      );
      expect(subset.lacks).toEqual([]);
    });

    /** A subtree held for the read holds nothing for the list: the
     * list takes a subtree of its own. */
    it("takes the list itself on a subtree, not its read", () => {
      const listLacks = (client: ClientGrants) =>
        policySubset(
          client,
          draft([SecretList], { environments: ["env_prod/*"] }),
          undefined,
          CAPABILITIES,
          TREE,
        ).lacks;
      expect(listLacks(member(BELOW_APP))).toEqual([
        {
          capability: SecretList,
          field: "environments",
          lacking: ["env_prod/*"],
        },
      ]);
      expect(
        listLacks(member(BELOW_APP, { ...BELOW_APP, capability: SecretList })),
      ).toEqual([]);
    });

    /** A subtree held on app lists every environment below it, so
     * app shows through its children's paths. */
    it("reads a held anchor out of sight through its children", () => {
      const seen = environmentTree(ENVIRONMENTS.slice(1));
      expect(lacking(member(BELOW_APP), ["env_eu/*"], seen)).toEqual([]);
    });

    /** Until the tree is in, a held subtree may cover an anchor the
     * grant covers. One it does not cover is lacked. */
    it("covers what a held subtree may cover until the tree is in", () => {
      const client = member(BELOW_APP);
      const unknown = (environments: string[]) =>
        policySubset(
          client,
          draft([SecretRead], { environments }),
          undefined,
          CAPABILITIES,
        ).lacks;
      expect(unknown(["env_prod/*"])).toEqual([]);
      expect(unknown(["env_app2/*"])).toEqual([
        {
          capability: SecretRead,
          field: "environments",
          lacking: ["env_app2/*"],
        },
      ]);
    });

    describe("an update", () => {
      const client = member(
        grant(SecretRead, ["env_app", "env_prod", "env_eu", "env_dev"]),
      );
      const update = (before: string[], after: string[]) =>
        policySubset(
          client,
          draft([SecretRead], { environments: after }),
          saved(draft([SecretRead], { environments: before })),
          CAPABILITIES,
          TREE,
        );

      it("counts a subtree entry it adds", () => {
        expect(update(["env_app"], ["env_app", "env_app/*"]).lacks).toEqual([
          {
            capability: SecretRead,
            field: "environments",
            lacking: ["env_app/*"],
          },
        ]);
      });

      it("keeps or removes a saved subtree entry freely", () => {
        const kept = update(["env_app/*"], ["env_app/*", "env_app"]);
        expect(kept.lacks).toEqual([]);
        expect(kept.mayPick("environments", "env_app/*")).toBe(true);
        expect(kept.mayPick("environments", "env_prod/*")).toBe(false);
        expect(update(["env_app", "env_app/*"], ["env_app"]).lacks).toEqual([]);
      });
    });
  });

  /** A path entry of the filesystems (`"<id>/<path>"`,
   * `"<id>/<path>/*"`) takes the capability on the filesystem whole,
   * on the same entry, or on a folder entry above its path. */
  describe("path entries", () => {
    const lacking = (client: ClientGrants, filesystems: string[]) =>
      policySubset(
        client,
        draft([FileRead], { filesystems }),
        undefined,
        CAPABILITIES,
      ).lacks;
    const lacks = (entries: string[]) => [
      { capability: FileRead, field: "filesystems", lacking: entries },
    ];
    /** `file:read` on these path entries alone. */
    const onPaths = (...paths: string[]) => grant(FileRead, [], [], [], paths);

    it("takes the filesystem held whole", () => {
      const client = member(grant(FileRead, ["fs_x"]));
      expect(
        lacking(client, ["fs_x/certs/*", "fs_x/certs/ca.pem", "fs_x"]),
      ).toEqual([]);
      expect(lacking(client, ["fs_y/certs/*"])).toEqual(
        lacks(["fs_y/certs/*"]),
      );
    });

    it("takes the same entry, or a folder entry above it", () => {
      const client = member(onPaths("fs_x/certs/*", "fs_x/app.env"));
      expect(
        lacking(client, [
          "fs_x/certs/*",
          "fs_x/certs/ca.pem",
          "fs_x/certs/sub/*",
          "fs_x/app.env",
        ]),
      ).toEqual([]);
      // Not the folder itself, a sibling sharing its name as a
      // prefix, nor the filesystem whole.
      expect(lacking(client, ["fs_x/certs"])).toEqual(lacks(["fs_x/certs"]));
      expect(lacking(client, ["fs_x/certs2/x"])).toEqual(
        lacks(["fs_x/certs2/x"]),
      );
      expect(lacking(client, ["fs_x"])).toEqual(lacks(["fs_x"]));
      // A node entry covers the node alone.
      expect(lacking(client, ["fs_x/app.env/*"])).toEqual(
        lacks(["fs_x/app.env/*"]),
      );
      const subset = policySubset(
        client,
        draft([FileRead]),
        undefined,
        CAPABILITIES,
      );
      expect(subset.mayPick("filesystems", "fs_x/certs/ca.pem")).toBe(true);
      expect(subset.mayPick("filesystems", "fs_x/certs")).toBe(false);
      expect(subset.mayPickAll("filesystems")).toBe(false);
      expect(subset.limiting("filesystems")).toEqual([FileRead]);
    });

    /** Future children would be granted too. */
    it("is not covered by entries on every current child", () => {
      const client = member(onPaths("fs_x/certs/ca.pem", "fs_x/certs/key.pem"));
      expect(lacking(client, ["fs_x/certs/*"])).toEqual(
        lacks(["fs_x/certs/*"]),
      );
    });

    it("is covered by a capability held on every filesystem", () => {
      expect(lacking(member(grant(FileRead, "all")), ["fs_x/certs/*"])).toEqual(
        [],
      );
      // A checkpoint capability held on every filesystem alone.
      const subset = policySubset(
        member(grant(Checkpoint, [], [Types.ScopeKind.Filesystem])),
        draft([Checkpoint], { filesystems: ["fs_x/certs/*"] }),
        undefined,
        CAPABILITIES,
      );
      expect(subset.lacks).toEqual([]);
    });

    describe("an update", () => {
      const client = member(onPaths("fs_x/certs/*"));
      const update = (before: string[], after: string[]) =>
        policySubset(
          client,
          draft([FileRead], { filesystems: after }),
          saved(draft([FileRead], { filesystems: before })),
          CAPABILITIES,
        );

      it("counts an entry it adds beyond the saved ones", () => {
        expect(
          update(["fs_x/certs/*"], ["fs_x/certs/*", "fs_x/app.env"]).lacks,
        ).toEqual(lacks(["fs_x/app.env"]));
      });

      /** Core's `beyond` reads the saved scope with its coverage. */
      it("adds nothing within a saved folder entry or filesystem", () => {
        expect(
          update(["fs_x/logs/*"], ["fs_x/logs/*", "fs_x/logs/app.log"]).lacks,
        ).toEqual([]);
        expect(update(["fs_x"], ["fs_x", "fs_x/app.env"]).lacks).toEqual([]);
        // The saved entries stay and go freely.
        const kept = update(
          ["fs_x/app.env"],
          ["fs_x/app.env", "fs_x/certs/ca.pem"],
        );
        expect(kept.lacks).toEqual([]);
        expect(kept.mayPick("filesystems", "fs_x/app.env")).toBe(true);
        expect(kept.mayPick("filesystems", "fs_x/other.env")).toBe(false);
        expect(update(["fs_x/app.env"], []).lacks).toEqual([]);
      });
    });
  });

  /** A prefix entry of the managed groups takes the capability held
   * on the same entry or on a prefix entry above it; a held prefix
   * entry covers the groups below it, never the group of its name. */
  describe("group prefix entries", () => {
    const lacking = (client: ClientGrants, managed_groups: string[]) =>
      policySubset(
        client,
        draft([UserUpdate], { managed_groups }),
        undefined,
        CAPABILITIES,
      ).lacks;
    const lacks = (entries: string[] | "all") => [
      { capability: UserUpdate, field: "managed_groups", lacking: entries },
    ];
    /** `user:update` on every group below team alone. */
    const client = member(grant(UserUpdate, ["team/*"]));

    it("covers the groups below a held prefix entry, and the prefix entries at or below it", () => {
      for (const covered of [
        ["team/eu"],
        ["team/eu/west"],
        ["team/*"],
        ["team/eu/*"],
        ["team/eu", "team/eu/*"],
      ]) {
        expect(lacking(client, covered), covered.join(", ")).toEqual([]);
      }
      const subset = policySubset(
        client,
        draft([UserUpdate], { managed_groups: ["team/eu"] }),
        undefined,
        CAPABILITIES,
      );
      expect(subset.lacks).toEqual([]);
      expect(subset.mayPick("managed_groups", "team/eu")).toBe(true);
      expect(subset.mayPick("managed_groups", "team/eu/*")).toBe(true);
      expect(subset.mayPick("managed_groups", "team")).toBe(false);
      expect(subset.mayPickAll("managed_groups")).toBe(false);
      expect(subset.limiting("managed_groups")).toEqual([UserUpdate]);
      // The held entry is the candidate offered: it fits itself.
      expect(subset.groupsWithin()).toEqual(["team/*"]);
    });

    it("lacks the group of the prefix's name, a name sharing its text, and every group", () => {
      for (const outside of [
        ["team"],
        ["teams"],
        ["teams/*"],
        ["other"],
        ["other/eu"],
      ]) {
        expect(lacking(client, outside), outside.join(", ")).toEqual(
          lacks(outside),
        );
      }
      expect(lacking(client, ["*"])).toEqual(lacks("all"));
      // Of a mixed list, the entries outside.
      expect(lacking(client, ["team/eu", "team"])).toEqual(lacks(["team"]));
    });

    /** The group of the prefix's name covers that group alone. */
    it("takes no prefix entry on the group of its name", () => {
      const named = member(grant(UserUpdate, ["team"]));
      expect(lacking(named, ["team"])).toEqual([]);
      expect(lacking(named, ["team/*"])).toEqual(lacks(["team/*"]));
      expect(lacking(named, ["team/eu"])).toEqual(lacks(["team/eu"]));
      // Entries on every current group below cover no prefix entry.
      const each = member(grant(UserUpdate, ["team/eu", "team/us"]));
      expect(lacking(each, ["team/*"])).toEqual(lacks(["team/*"]));
      expect(
        policySubset(
          each,
          draft([UserUpdate]),
          undefined,
          CAPABILITIES,
        ).groupsWithin(),
      ).toEqual(["team/eu", "team/us"]);
    });

    describe("an update", () => {
      const update = (before: string[], after: string[]) =>
        policySubset(
          client,
          draft([UserUpdate], { managed_groups: after }),
          saved(draft([UserUpdate], { managed_groups: before })),
          CAPABILITIES,
        );

      /** Core's `beyond` reads the saved scope with its coverage. */
      it("adds nothing below a saved prefix entry", () => {
        expect(
          update(["ops/*"], ["ops/*", "ops/eu", "ops/eu/*"]).lacks,
        ).toEqual([]);
        // Beyond it, what the client holds counts.
        expect(update(["ops/*"], ["ops/*", "team/eu"]).lacks).toEqual([]);
        expect(update(["ops/*"], ["ops/*", "ops"]).lacks).toEqual(
          lacks(["ops"]),
        );
        // The saved entries stay and go freely, and are offered.
        const kept = update(["ops"], ["ops", "team/eu"]);
        expect(kept.lacks).toEqual([]);
        expect(kept.groupsWithin()).toEqual(["ops", "team/*"]);
        expect(update(["ops"], []).lacks).toEqual([]);
      });
    });
  });

  it("lacks nothing for an admin, a disabled policy, or before the access loads", () => {
    const wide = draft([SecretRead, LogRead], { environments: ["*"] });
    const cases: [ClientGrants, SubsetDraft][] = [
      [{ admin: true, loaded: false, grants: [] }, wide],
      [member(), { ...wide, enabled: false }],
      [{ admin: false, loaded: false, grants: [] }, wide],
    ];
    for (const [client, policy] of cases) {
      const subset = policySubset(client, policy, undefined, CAPABILITIES);
      expect(subset.lacks).toEqual([]);
      expect(subset.mayPickAll("environments")).toBe(true);
      expect(subset.lacksOn(SecretUpdate)).toBeUndefined();
    }
    // Nor without the catalog.
    expect(policySubset(member(), wide, undefined, undefined).lacks).toEqual(
      [],
    );
  });
});
