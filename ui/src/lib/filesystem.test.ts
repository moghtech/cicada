import { describe, expect, it } from "vitest";
import {
  MAX_SOURCE_ENVIRONMENTS,
  parsePerm,
  permError,
  syncFailing,
  validateRemoteEnvironments,
} from "./filesystem";

describe("syncFailing", () => {
  it("is set while the last sync attempt failed", () => {
    expect(syncFailing({ last_error: "Failed to reach repository" })).toBe(
      true,
    );
  });

  it("is clear after a successful sync, locally and while loading", () => {
    expect(syncFailing({ last_error: undefined })).toBe(false);
    expect(syncFailing({ last_error: "" })).toBe(false);
    expect(syncFailing(undefined)).toBe(false);
  });
});

describe("validateRemoteEnvironments", () => {
  it("accepts an empty list (raw contents) and ordered references", () => {
    expect(validateRemoteEnvironments([])).toBeNull();
    expect(validateRemoteEnvironments(["env_a", "app/prod", "app"])).toBeNull();
  });

  it("refuses an invalid reference", () => {
    expect(validateRemoteEnvironments(["app", "app//prod"])).toMatch(/empty/);
  });

  it("refuses duplicates, compared as Core stores them", () => {
    expect(validateRemoteEnvironments(["app/prod", "/app/prod "])).toMatch(
      /'app\/prod' is listed twice/,
    );
  });

  it("refuses more than Core takes", () => {
    const many = Array.from(
      { length: MAX_SOURCE_ENVIRONMENTS + 1 },
      (_, i) => `env_${i}`,
    );
    expect(validateRemoteEnvironments(many.slice(1))).toBeNull();
    expect(validateRemoteEnvironments(many)).toMatch(/At most 32/);
  });
});

describe("permError", () => {
  it.each([
    "",
    "644",
    "0o644",
    "0o0644",
    "0o00644",
    "7777",
    "0o4755",
    "0o7777",
  ])("takes %j", (perm) => expect(permError(perm)).toBeUndefined());

  it.each(["0o7a0", "64", "0o", "rwxr-xr-x", "0x1ff"])(
    "asks for an octal instead of %j",
    (perm) =>
      expect(permError(perm)).toBe("Enter an octal permission like 0o644."),
  );

  // Core's refusal (validate_perm), the value in octal: a file mode
  // is the permission bits with setuid, setgid and sticky.
  it.each([
    ["0o10000", "0o10000"],
    ["10000", "0o10000"],
    ["17777", "0o17777"],
    ["0o0177777", "0o177777"],
  ])("refuses %j above a file mode, in Core's words", (perm, octal) =>
    expect(permError(perm)).toBe(
      `Invalid perm ${octal}: a file mode is at most 0o7777`,
    ),
  );

  it("parses what it takes as octal", () => {
    expect(parsePerm("0o00644")).toBe(0o644);
    expect(parsePerm("7777")).toBe(0o7777);
  });
});
