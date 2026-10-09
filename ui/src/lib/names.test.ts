import { describe, expect, it } from "vitest";
import {
  labelError,
  MAX_NAME_BYTES,
  nameBytes,
  pathComponentError,
  plainNameError,
} from "./names";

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

  it("keeps a path component a single directory entry", () => {
    for (const name of [".", "..", " .. ", "a/b", "a\0b"]) {
      expect(pathComponentError(name)).not.toBeNull();
    }
    for (const name of ["app.env", "...", ".hidden", "a b", "a\tb"]) {
      expect(pathComponentError(name)).toBeNull();
    }
  });
});
