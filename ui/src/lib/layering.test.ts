import { describe, expect, it } from "vitest";

/** The sources of lib (tests left out), by path. */
const sources = import.meta.glob(["./*.ts", "./*.tsx", "!./*.test.*"], {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

describe("lib", () => {
  it("is the bottom layer: it imports no kinds, forms, components or pages", () => {
    expect(Object.keys(sources).length).toBeGreaterThan(10);
    for (const [path, source] of Object.entries(sources)) {
      expect(
        source.match(/from "@\/(kinds|create|components|pages|app)\//g),
        path,
      ).toBeNull();
    }
  });
});
