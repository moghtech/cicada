import { CUSTOM_ROLE, ROLES } from "@/test/catalog";
import { describe, expect, it } from "vitest";
import {
  entryPathError,
  labelError,
  MAX_NAME_BYTES,
  nameBytes,
  nodeNameError,
  pathComponentError,
  plainNameError,
  roleNameError,
} from "./names";

describe("node names and path entries", () => {
  /** In a policy's path entry a trailing `*` is everything below
   * the folder: no node is named it. */
  it("never names a node `*`", () => {
    expect(nodeNameError("*")).toMatch(/cannot be '\*'/);
    expect(nodeNameError(" * ")).toMatch(/cannot be '\*'/);
    expect(nodeNameError("a*")).toBeNull();
    expect(nodeNameError("ca.pem")).toBeNull();
    // The path component rule first.
    expect(nodeNameError("a/b")).toMatch(/'\/'/);
    expect(nodeNameError("")).toMatch(/empty/);
  });

  /** Core takes the components as written: no trimming. */
  it("holds a path entry's components to the node name rule as written", () => {
    expect(entryPathError("certs/ca.pem")).toBeNull();
    expect(entryPathError("certs")).toBeNull();
    expect(entryPathError("")).toMatch(/Enter a path/);
    expect(entryPathError("/certs")).toMatch(/start or end with '\/'/);
    expect(entryPathError("certs/")).toMatch(/start or end with '\/'/);
    expect(entryPathError("certs//ca.pem")).toMatch(/start or end with '\/'/);
    expect(entryPathError("certs/ ca.pem")).toMatch(/surrounding whitespace/);
    expect(entryPathError("certs/*")).toMatch(/cannot be '\*'/);
    expect(entryPathError("../certs")).toMatch(/'\.' or '\.\.'/);
    expect(entryPathError("certs/a\0b")).toMatch(/NUL/);
  });
});

describe("name rules (Core's names.rs)", () => {
  it("counts utf-8 bytes", () => {
    expect(nameBytes("abc")).toBe(3);
    expect(nameBytes("é")).toBe(2);
    expect(nameBytes("🔑")).toBe(4);
  });

  it("checks the trimmed name, as Core stores it", () => {
    for (const rule of [plainNameError, labelError, pathComponentError]) {
      expect(rule("")).toMatch(/empty/);
      expect(rule("   ")).toMatch(/empty/);
      expect(rule(" web 1 ")).toBeNull();
    }
  });

  it("refuses control characters in plain names and labels", () => {
    for (const rule of [plainNameError, labelError]) {
      expect(rule("a\tb")).toMatch(/control characters/);
      expect(rule("a\u001bb")).toMatch(/control characters/);
      // Any printable character is fine.
      expect(rule("a/b, c|d;e")).toBeNull();
    }
  });

  it("caps labels and path components at 255 bytes, not plain names", () => {
    const fits = "x".repeat(MAX_NAME_BYTES);
    // 128 two-byte characters: 256 bytes.
    const over = "é".repeat(128);
    expect(labelError(fits)).toBeNull();
    expect(labelError(over)).toBe(
      "Name is 256 bytes long, at most 255 allowed",
    );
    expect(pathComponentError(fits)).toBeNull();
    expect(pathComponentError(over)).toMatch(/256 bytes/);
    expect(plainNameError(over)).toBeNull();
  });

  it("keeps a role's name its own: no built-in or other role has it", () => {
    const roles = [...ROLES, CUSTOM_ROLE];
    expect(roleNameError(" ops ", roles)).toBeNull();
    expect(roleNameError("", roles)).toMatch(/empty/);
    // Policies grant a built-in role by its name.
    expect(roleNameError(" reader ", roles)).toBe(
      "A built-in role has this name",
    );
    expect(roleNameError("deployers", roles)).toBe(
      "A role of this name exists",
    );
    // Unless it is the role's own, kept on a rename.
    expect(roleNameError("deployers", roles, CUSTOM_ROLE.id)).toBeNull();
    // Unknown while the roles load: Core decides.
    expect(roleNameError("reader", undefined)).toBeNull();
  });

  it("keeps a path component a single directory entry", () => {
    for (const name of [".", "..", " .. ", "a/b", "a\0b"]) {
      expect(pathComponentError(name)).not.toBeNull();
    }
    for (const name of ["app.env", "...", ".hidden", "a b", "a\tb"]) {
      expect(pathComponentError(name)).toBeNull();
    }
  });
});
