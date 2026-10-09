/**
 * Core's bounds on search input (db/sql.rs `check_search_terms` /
 * `check_search_term`): a `List*` read with more than
 * {@link MAX_SEARCH_TERMS} `terms`, or a term (or a Search keyword)
 * longer than {@link MAX_SEARCH_TERM_CHARS} characters, is refused
 * with a 400. A table searched past them kept showing the rows of the
 * last search Core took, so the UI never sends more.
 */

/** The most `terms` a `List*` read takes (Core's `MAX_SEARCH_TERMS`). */
export const MAX_SEARCH_TERMS = 10;

/** The longest search term, and the longest Search keyword, Core takes
 * (`MAX_SEARCH_TERM_CHARS`), in characters: code points, as Core
 * counts a Rust `char`, not UTF-16 units. */
export const MAX_SEARCH_TERM_CHARS = 256;

/** `text` cut to {@link MAX_SEARCH_TERM_CHARS} characters. */
export function capSearchChars(text: string): string {
  const chars = Array.from(text);
  return chars.length > MAX_SEARCH_TERM_CHARS
    ? chars.slice(0, MAX_SEARCH_TERM_CHARS).join("")
    : text;
}

/**
 * The `terms` of a `List*` read for a search: its space separated
 * words (the server matches names containing every term), the first
 * {@link MAX_SEARCH_TERMS} of them, each cut to
 * {@link MAX_SEARCH_TERM_CHARS} characters.
 */
export function searchTerms(search: string): string[] {
  return search
    .split(" ")
    .filter(Boolean)
    .slice(0, MAX_SEARCH_TERMS)
    .map(capSearchChars);
}

/**
 * A search input's value held to what {@link searchTerms} sends:
 * typing stops at the start of an 11th term and past a term's 256th
 * character, as an input's `maxLength` would (the omni search caps its
 * keyword the same way), so the input never shows a word the search
 * ignores.
 */
export function cappedSearchInput(search: string): string {
  let capped = "";
  let terms = 0;
  // The characters of the term being read.
  let chars = 0;
  for (const char of search) {
    if (char === " ") {
      chars = 0;
      capped += char;
      continue;
    }
    if (chars === 0 && ++terms > MAX_SEARCH_TERMS) break;
    if (++chars <= MAX_SEARCH_TERM_CHARS) capped += char;
  }
  return capped;
}
