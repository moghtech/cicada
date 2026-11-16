import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import {
  environmentHref,
  environmentTree,
  isInSubtree,
  listedAncestors,
  mayCreateUnder,
  mayMove,
  mayMoveUnder,
  moveRule,
  splitPath,
  validateRemoteEnvironmentRef,
} from "./environment";
import { validateEnvironmentName } from "./names";

describe("splitPath", () => {
  it("splits a root path into a leaf without ancestors", () => {
    expect(splitPath("app")).toEqual({ ancestors: [], leaf: "app", depth: 1 });
  });

  it("splits a nested path root first", () => {
    expect(splitPath("app/prod/eu")).toEqual({
      ancestors: ["app", "prod"],
      leaf: "eu",
      depth: 3,
    });
  });

  it("treats the empty path as depth 0", () => {
    expect(splitPath("")).toEqual({ ancestors: [], leaf: "", depth: 0 });
  });

  it("round trips through a join", () => {
    for (const path of ["a", "a/b", "a/b/c", "my-app.v2/prod"]) {
      const { ancestors, leaf } = splitPath(path);
      expect([...ancestors, leaf].join("/")).toBe(path);
    }
  });
});

describe("validateEnvironmentName", () => {
  it.each(["prod", "my-app.v2", "  padded  ", "UPPER_case"])(
    "accepts %j",
    (name) => {
      expect(validateEnvironmentName(name)).toBeNull();
    },
  );

  it.each([
    ["", "empty"],
    ["   ", "empty"],
    [".", "'.' or '..'"],
    ["..", "'.' or '..'"],
    [" .. ", "'.' or '..'"],
    ["app/prod", "'/'"],
    ["/", "'/'"],
    ["a\0b", "NUL"],
    ["a\nb", "line breaks"],
    ["a\rb", "line breaks"],
    // The separators of the environment list grammars.
    ["c++", "'+'"],
    ["a,b", "','"],
    ["a&b", "'&'"],
    ["a|b", "'|'"],
    ["a;b", "';'"],
    ["a?b", "'?'"],
    ["a=b", "'='"],
  ])("refuses %j", (name, fragment) => {
    const error = validateEnvironmentName(name);
    expect(error).not.toBeNull();
    expect(error).toContain(fragment);
  });
});

describe("validateRemoteEnvironmentRef", () => {
  // Core trims whitespace, then `/`, off the whole reference.
  it.each(["env_abc123", "app", "app/prod", " /app/prod/ ", "my app/prod eu"])(
    "accepts %j",
    (reference) => {
      expect(validateRemoteEnvironmentRef(reference)).toBeNull();
    },
  );

  it.each([
    ["", "remote environment"],
    [" / ", "remote environment"],
    ["app//prod", "empty"],
    ["app/../prod", "'.' or '..'"],
    ["app / prod", "surrounding whitespace"],
    ["/ app", "surrounding whitespace"],
    ["app/a+b", "'+'"],
    ["app,prod", "','"],
    [`app/${"x".repeat(256)}`, "255 bytes"],
  ])("refuses %j", (reference, fragment) => {
    const error = validateRemoteEnvironmentRef(reference);
    expect(error).not.toBeNull();
    expect(error).toContain(fragment);
  });
});

describe("environmentHref", () => {
  it("leaves an id as it is", () => {
    expect(environmentHref("env_01j5q2v8x3k7")).toBe(
      "/environments/env_01j5q2v8x3k7",
    );
  });

  it("encodes a path into the route's single segment", () => {
    // `/environments/app/prod` would match no route (a 404).
    expect(environmentHref("app/prod")).toBe("/environments/app%2Fprod");
    expect(environmentHref("a?b#c%d")).toBe("/environments/a%3Fb%23c%25d");
  });
});

describe("isInSubtree", () => {
  it.each([
    ["app", "app"],
    ["app/prod", "app"],
    ["app/prod/eu", "app"],
    ["app/prod/eu", "app/prod"],
  ])("puts %j under %j", (path, root) => {
    expect(isInSubtree(path, root)).toBe(true);
  });

  it.each([
    // Siblings sharing a name prefix are not descendants.
    ["app-2", "app"],
    ["application/prod", "app"],
    ["app", "app/prod"],
    ["other/app", "app"],
    ["App/prod", "app"],
  ])("keeps %j out of %j", (path, root) => {
    expect(isInSubtree(path, root)).toBe(false);
  });
});

/** Implied group access on for users and devices, for devices
 * alone, and off. */
const ON = { users: true, devices: true };
const DEVICES = { users: false, devices: true };
const OFF = { users: false, devices: false };

/** The reader role's environment capabilities: what implied group
 * access hands a group's users on the environment named like it. */
const READER = [
  Types.Capability.SecretList,
  Types.Capability.SecretRead,
  Types.Capability.EnvironmentList,
  Types.Capability.MappingList,
];

describe("nesting under a parent", () => {
  const { EnvironmentAttach, EnvironmentUpdate, SecretList, SecretRead } =
    Types.Capability;
  /** A parent's record, the client holding `capabilities` on it. */
  const parent = (...capabilities: Types.Capability[]) => ({ capabilities });

  /** A group named like the new path reads it: Core's naming rule
   * takes every capability implied access hands out there, on the
   * parent, not the value read alone. */
  it("creates with environment:attach, and what a group of the new path gets while implied group access is on", () => {
    expect(mayCreateUnder(parent(EnvironmentAttach), OFF)).toBe(true);
    expect(mayCreateUnder(parent(EnvironmentAttach), ON)).toBe(false);
    expect(mayCreateUnder(parent(EnvironmentAttach, SecretRead), ON)).toBe(
      false,
    );
    expect(mayCreateUnder(parent(EnvironmentAttach, ...READER), ON)).toBe(true);
    // For devices alone: the capabilities a device can hold.
    expect(
      mayCreateUnder(
        parent(EnvironmentAttach, SecretList, SecretRead),
        DEVICES,
      ),
    ).toBe(true);
    expect(mayCreateUnder(parent(EnvironmentAttach, SecretRead), DEVICES)).toBe(
      false,
    );
    // Reading or updating it is no attach.
    expect(mayCreateUnder(parent(...READER, EnvironmentUpdate), OFF)).toBe(
      false,
    );
    expect(mayCreateUnder(undefined, OFF)).toBe(false);
  });

  it("moves with environment:attach and secret:read in every configuration", () => {
    expect(mayMoveUnder(parent(EnvironmentAttach, SecretRead))).toBe(true);
    expect(mayMoveUnder(parent(EnvironmentAttach))).toBe(false);
    expect(mayMoveUnder(parent(SecretRead, EnvironmentUpdate))).toBe(false);
  });
});

describe("moving an environment", () => {
  const { EnvironmentMove, EnvironmentUpdate, SecretList, SecretRead } =
    Types.Capability;
  /** The moved environment's record, the client holding
   * `capabilities` on it. */
  const moved = (...capabilities: Types.Capability[]) => ({ capabilities });

  /** A move hands what it moves to the policies granting everything
   * below the new parent or one of its ancestors: Core takes the
   * read, implied group access on or off. */
  it("takes environment:move and secret:read on it", () => {
    expect(mayMove(moved(EnvironmentMove, SecretRead), OFF)).toBe(true);
    expect(mayMove(moved(EnvironmentMove, SecretList), OFF)).toBe(false);
    expect(mayMove(moved(SecretRead, EnvironmentUpdate), OFF)).toBe(false);
    expect(mayMove(undefined, OFF)).toBe(false);
  });

  /** The new path is a name: while implied access is on, Core's
   * naming rule takes what a group of that name gets there too. */
  it("takes the naming rule's capabilities on it while implied group access is on", () => {
    expect(mayMove(moved(EnvironmentMove, SecretRead), ON)).toBe(false);
    expect(mayMove(moved(EnvironmentMove, ...READER), ON)).toBe(true);
    expect(mayMove(moved(EnvironmentMove, SecretRead), DEVICES)).toBe(false);
    expect(
      mayMove(moved(EnvironmentMove, SecretList, SecretRead), DEVICES),
    ).toBe(true);
    expect(moveRule(OFF)).toBe(
      "Moving it takes secret:read on it and on every environment below it.",
    );
    expect(moveRule(ON)).toBe(
      "Moving it takes secret:list, secret:read, environment:list and mapping:list on it and on every environment below it.",
    );
  });
});

describe("environmentTree", () => {
  const ENVIRONMENTS = [
    { id: "env_app", path: "app" },
    { id: "env_prod", path: "app/prod", parent: "env_app" },
    { id: "env_eu", path: "app/prod/eu", parent: "env_prod" },
    { id: "env_app2", path: "app2" },
  ];

  it("tells an environment at or below another by their paths", () => {
    const tree = environmentTree(ENVIRONMENTS);
    expect(tree("env_app", "env_app")).toBe(true);
    expect(tree("env_prod", "env_app")).toBe(true);
    expect(tree("env_eu", "env_app")).toBe(true);
    expect(tree("env_eu", "env_prod")).toBe(true);
    expect(tree("env_app", "env_prod")).toBe(false);
    // A sibling sharing the name as a prefix.
    expect(tree("env_app2", "env_app")).toBe(false);
  });

  /** A subtree held on app lists the environments below it, not
   * app. */
  it("reads an anchor out of sight through its children", () => {
    const tree = environmentTree(ENVIRONMENTS.slice(1));
    expect(tree("env_eu", "env_app")).toBe(true);
    expect(tree("env_app2", "env_app")).toBe(false);
    // Out of sight without children: below none.
    expect(tree("env_eu", "env_gone")).toBe(false);
  });

  it("knows nothing of an environment out of sight", () => {
    expect(environmentTree(ENVIRONMENTS)("env_archived", "env_app")).toBe(
      undefined,
    );
  });
});

describe("listedAncestors", () => {
  const listed = (...paths: string[]) => new Set(paths);

  it("counts every listed ancestor", () => {
    const all = listed("app", "app/prod", "app/prod/eu");
    expect(listedAncestors("app", all)).toBe(0);
    expect(listedAncestors("app/prod", all)).toBe(1);
    expect(listedAncestors("app/prod/eu", all)).toBe(2);
  });

  it("leaves a row without listed ancestors at the left edge", () => {
    // A client granted only `other` and `team/app/prod`, or a page
    // opening with a subtree its parent is on the previous page of.
    const rows = listed("other", "team/app/prod");
    expect(listedAncestors("team/app/prod", rows)).toBe(0);
  });

  it("nests under the nearest listed ancestor", () => {
    const rows = listed("team", "team/app/prod");
    expect(listedAncestors("team/app/prod", rows)).toBe(1);
  });

  it("matches whole ancestor paths, not leaf names", () => {
    // `prod` listed as a root is not `app/prod`.
    const rows = listed("prod", "app/prod/eu");
    expect(listedAncestors("app/prod/eu", rows)).toBe(0);
  });
});
