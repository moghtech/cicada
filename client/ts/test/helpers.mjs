// Shared test helpers. Run the tests with `npm test` (builds first).

import assert from "node:assert/strict";

/** Replace the `localStorage` global (a getter in node 25+). */
export function setLocalStorage(descriptor) {
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    ...descriptor,
  });
}

const realFetch = globalThis.fetch;

/** The requests sent since the last `mockFetch`. */
export const sent = [];

/**
 * Answer every `fetch` with `respond()`: a `Response`, or a thrown
 * error for a network failure. Undo with `restoreFetch`.
 */
export function mockFetch(respond) {
  sent.length = 0;
  globalThis.fetch = async (url, init) => {
    sent.push({ url, init });
    return respond();
  };
}

export function restoreFetch() {
  globalThis.fetch = realFetch;
}

/** The rejection of `promise`, failing the test when it resolves. */
export async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected the request to fail");
}
