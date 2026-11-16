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
  usernameError,
  validateEnvironmentName,
  validateFilesystemName,
  validateSecretName,
} from "./names";
import { validateRemoteEnvironmentRef } from "./environment";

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
      // Core trims a NEL around the name (Rust's trim): no refusal.
      expect(rule("ops\u0085")).toBeNull();
    }
  });

  /** A node's and a secret's name reach log lines raw: Core refuses
   * a control character in a new one (`refuse_control_characters`). */
  it("refuses control characters in node and secret names", () => {
    for (const name of [
      "a\tb",
      "a\u001bb",
      "a\u007fb",
      "a\u0085b",
      "a\u009bb",
    ]) {
      expect(nodeNameError(name)).toBe(
        "Name cannot contain control characters (line breaks, tabs, escapes)",
      );
      expect(validateSecretName(name.toUpperCase())).toBe(
        "Name cannot contain control characters (line breaks, tabs, escapes)",
      );
    }
    // Inside a path entry's component too.
    expect(entryPathError("certs/a\u001bb")).toMatch(/control characters/);
    // A secret's line breaks keep their env file refusal.
    expect(validateSecretName("A\nB")).toBe("Name cannot contain line breaks");
    // Trimmed as Core trims, around the name.
    expect(nodeNameError(" app.env\t")).toBeNull();
    expect(nodeNameError("app.env\u0085")).toBeNull();
    expect(validateSecretName("\tDB_URL ")).toBeNull();
  });

  /** Core refuses a control character in a new environment or
   * filesystem name too, line breaks with their separator message. */
  it("refuses control characters in environment and filesystem names", () => {
    for (const rule of [validateEnvironmentName, validateFilesystemName]) {
      for (const name of [
        "a\tb",
        "a\u001bb",
        "a\u007fb",
        "a\u0085b",
        "a\u009bb",
      ]) {
        expect(rule(name)).toBe(
          "Name cannot contain control characters (line breaks, tabs, escapes)",
        );
      }
      expect(rule("a\nb")).toBe("Name cannot contain line breaks");
      expect(rule("a\rb")).toBe("Name cannot contain line breaks");
      // Trimmed as Core trims, around the name.
      expect(rule(" prod\t")).toBeNull();
      expect(rule("prod\u0085")).toBeNull();
    }
    // A remote environment reference's segments too.
    expect(validateRemoteEnvironmentRef("app/pr\u001bod")).toMatch(
      /control characters/,
    );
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

describe("usernameError (the auth server's validate_username)", () => {
  it.each([
    "alice",
    "a",
    "ops.bot-1_x@example.com",
    "x".repeat(100),
    // 23 and 25 hex digits: no id's shape.
    "0123456789abcdef0123456",
    "0123456789abcdef012345678",
  ])("takes %j", (username) => expect(usernameError(username)).toBeNull());

  it.each([
    ["", /cannot be empty/],
    ["x".repeat(101), /at most 100 characters/],
    // Not trimmed: a space is a refused character like any other.
    [" alice", /Only alphanumeric/],
    ["alice ", /Only alphanumeric/],
    ["john smith", /Only alphanumeric/],
    ["josé", /Only alphanumeric/],
    ["a/b", /Only alphanumeric/],
    ["0123456789abcdef01234567", /24 hex digits/],
    ["0123456789ABCDEF01234567", /24 hex digits/],
  ])("refuses %j", (username, error) =>
    expect(usernameError(username)).toMatch(error),
  );
});
