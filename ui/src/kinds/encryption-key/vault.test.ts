import { describe, expect, it } from "vitest";
import { VAULT_LOCATION_ERROR } from "@/kinds/shared/connections";
import { Vault } from "./vault";

describe("Vault key path", () => {
  const validate = (path: string) => Vault.validate.path?.(path, {} as never);

  it("takes a location under its mount", () => {
    expect(validate("secret/cicada/master-key")).toBeNull();
    expect(validate("/secret/cicada/master-key/")).toBeNull();
  });

  it("refuses a location escaping its mount, as Core does", () => {
    for (const path of [
      "secret/../sys/policy",
      "secret//key",
      "secret/./key",
      "secret/key?x",
      "secret/key#x",
      "secret/%2e%2e/key",
      "secret\\..\\sys",
      "secret/a\tb",
    ]) {
      expect(validate(path)).toBe(VAULT_LOCATION_ERROR);
    }
  });
});

describe("Vault key path under a KV mount", () => {
  const validate = (path: string, kv_mount?: string) =>
    Vault.validate.path?.(path, {} as never, { kv_mount });

  it("takes the location under the mount", () => {
    expect(validate("k1", "teams/a")).toBeNull();
    expect(validate("keys/k1", "teams/a")).toBeNull();
  });

  it("still needs a location, under the same rule", () => {
    expect(validate("", "teams/a")).toMatch(/required/);
    expect(validate("/", "teams/a")).toMatch(/required/);
    expect(validate("keys/../k1", "teams/a")).toBe(VAULT_LOCATION_ERROR);
    // Without one, the first segment names the mount.
    expect(validate("k1")).toMatch(/full location/);
  });
});
