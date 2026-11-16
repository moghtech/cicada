import { describe, expect, it } from "vitest";
import { expiresTimestamp, type ExpiresOption } from "./expires";

describe("expiresTimestamp", () => {
  it("counts a preset from now", () => {
    const before = Date.now();
    expect(expiresTimestamp("7 days")).toBeGreaterThanOrEqual(
      before + 7 * 24 * 3600 * 1000,
    );
  });

  it("is 0 for Never", () => expect(expiresTimestamp("Never")).toBe(0));

  // 0 is the api's "no expiry": an unknown value taken for it would
  // create a key that never expires.
  it.each([
    ["a blanked select", null],
    ["a preset no form offers", "2 weeks"],
    ["an inherited property", "toString"],
  ])("refuses %s, never reading it as Never", (_, option) =>
    expect(() => expiresTimestamp(option as ExpiresOption)).toThrow(
      /Unknown expiry preset/,
    ),
  );
});
