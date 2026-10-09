import { describe, expect, it } from "vitest";
import { cappedSearchInput, searchTerms } from "./search";

/** `n` distinct search words. */
const words = (n: number) => Array.from({ length: n }, (_, i) => `w${i}`);

// A character outside the BMP: one code point (Core's `char`), two
// UTF-16 units (a JS string's length).
const CLEF = "\u{1D11E}";

describe("searchTerms", () => {
  it("splits on spaces, dropping empty terms", () => {
    expect(searchTerms("  db  password ")).toEqual(["db", "password"]);
    expect(searchTerms("")).toEqual([]);
  });

  it("keeps Core's first 10 terms", () => {
    expect(searchTerms(words(12).join(" "))).toEqual(words(10));
  });

  it("cuts a term to 256 characters, counted as Core counts them", () => {
    expect(searchTerms(CLEF.repeat(300))).toEqual([CLEF.repeat(256)]);
    expect(searchTerms("x".repeat(256))).toEqual(["x".repeat(256)]);
  });
});

describe("cappedSearchInput", () => {
  it("leaves a search within the caps as typed", () => {
    for (const search of [
      "",
      " db  password ",
      `${words(10).join(" ")} `,
      CLEF.repeat(256),
    ]) {
      expect(cappedSearchInput(search)).toBe(search);
    }
  });

  it("stops at the 10th term", () => {
    expect(cappedSearchInput(words(12).join(" "))).toBe(
      `${words(10).join(" ")} `,
    );
  });

  it("stops a term at 256 characters, keeping the terms after it", () => {
    expect(cappedSearchInput(`a ${CLEF.repeat(300)} b`)).toBe(
      `a ${CLEF.repeat(256)} b`,
    );
  });

  it("holds exactly what searchTerms sends", () => {
    const search = `${words(9).join(" ")} ${"y".repeat(300)} z`;
    expect(searchTerms(cappedSearchInput(search))).toEqual(searchTerms(search));
  });
});
