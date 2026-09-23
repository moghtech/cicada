import { describe, expect, it } from "vitest";
import { splitPath, validateEnvironmentName } from "./environment";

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
  ])("refuses %j", (name, fragment) => {
    const error = validateEnvironmentName(name);
    expect(error).not.toBeNull();
    expect(error).toContain(fragment);
  });
});
