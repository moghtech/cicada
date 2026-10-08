import { describe, expect, it } from "vitest";
import { Vault } from "./vault";

describe("Vault key path", () => {
  const validate = (path: string) => Vault.validate.path?.(path, {} as never);

  it("takes a location under its mount", () => {
    expect(validate("secret/cicada/master-key")).toBeNull();
    expect(validate("/secret/cicada/master-key/")).toBeNull();
  });

  it("refuses a location escaping its mount", () => {
    for (const path of [
      "secret/../sys/policy",
      "secret//key",
      "secret/./key",
      "secret/key?x",
      "secret/%2e%2e/key",
    ]) {
      expect(validate(path)).toMatch(/must stay under its mount/);
    }
  });
});
