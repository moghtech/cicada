import { describe, expect, it } from "vitest";
import { validVaultPath, vaultSettingError, vaultSettingsError } from "./vault";

/** Core's refusals (validate_vault_setting), word for word. */
const SURROUNDING = (field: string) =>
  `Invalid Vault '${field}': write it without surrounding slashes or whitespace`;
const SEGMENTS = (field: string) =>
  `Invalid Vault '${field}': it must not contain empty, '.' or '..' path components, '%', '?', '#', '\\' or control characters`;
const ASCII =
  "Invalid Vault 'namespace': it is sent as a header, in printable ASCII";
const AUTH =
  "Invalid Vault 'approle_mount': an auth method is mounted under 'auth/', eg. 'auth/approle'";

describe("vaultSettingError", () => {
  it.each([
    ["namespace", "admin"],
    ["namespace", "admin/team-a"],
    ["kv_mount", "secret"],
    ["kv_mount", "teams/a"],
    ["approle_mount", "auth/approle"],
    ["approle_mount", "auth/team-approle"],
  ] as const)("takes %s %j", (field, value) =>
    expect(vaultSettingError(field, value)).toBeNull(),
  );

  it.each(["namespace", "kv_mount", "approle_mount"] as const)(
    "takes an empty %s (unset on a create, a clear on an update)",
    (field) => expect(vaultSettingError(field, "")).toBeNull(),
  );

  // Core's own malformed values (vault_settings_suite), each with its
  // message.
  it.each([
    ["namespace", "/admin", SURROUNDING("namespace")],
    ["namespace", "admin/", SURROUNDING("namespace")],
    ["namespace", " admin", SURROUNDING("namespace")],
    ["namespace", "admin\t", SURROUNDING("namespace")],
    ["namespace", "ädmin", ASCII],
    ["kv_mount", "teams//a", SEGMENTS("kv_mount")],
    ["kv_mount", "teams/../a", SEGMENTS("kv_mount")],
    ["kv_mount", "teams/a?list=true", SEGMENTS("kv_mount")],
    ["approle_mount", "approle", AUTH],
    ["approle_mount", "auth/", SURROUNDING("approle_mount")],
    ["approle_mount", "auth/team%2fapprole", SEGMENTS("approle_mount")],
    // And the rest of the segment rule.
    ["kv_mount", "teams/./a", SEGMENTS("kv_mount")],
    ["kv_mount", "teams#a", SEGMENTS("kv_mount")],
    ["kv_mount", "teams\\a", SEGMENTS("kv_mount")],
    ["kv_mount", "teams/a\u0085b", SEGMENTS("kv_mount")],
    ["namespace", "  ", SURROUNDING("namespace")],
  ] as const)("refuses %s %j as Core does", (field, value, message) =>
    expect(vaultSettingError(field, value)).toBe(message),
  );

  it("names the first refused setting of a draft", () => {
    expect(vaultSettingsError({})).toBeUndefined();
    expect(
      vaultSettingsError({
        namespace: "admin",
        kv_mount: "",
        approle_mount: undefined,
      }),
    ).toBeUndefined();
    expect(vaultSettingsError({ namespace: "admin", kv_mount: "/teams" })).toBe(
      SURROUNDING("kv_mount"),
    );
  });
});

describe("validVaultPath", () => {
  it("is Core's valid_path_mode_name", () => {
    expect(validVaultPath("app")).toBe(true);
    expect(validVaultPath("ok/sub")).toBe(true);
    for (const name of [
      "",
      "/",
      "a//b",
      "../b",
      "a/.",
      "a%2e",
      "a?",
      "a#",
      "a\\b",
      "a\nb",
    ]) {
      expect(validVaultPath(name), name).toBe(false);
    }
  });
});
