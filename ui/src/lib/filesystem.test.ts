import { describe, expect, it } from "vitest";
import {
  MAX_SOURCE_ENVIRONMENTS,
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
