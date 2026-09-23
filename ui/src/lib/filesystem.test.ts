import { describe, expect, it } from "vitest";
import { syncFailing } from "./filesystem";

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
