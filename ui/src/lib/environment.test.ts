import { describe, expect, it } from "vitest";
import {
  environmentHref,
  isInSubtree,
  listedAncestors,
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
