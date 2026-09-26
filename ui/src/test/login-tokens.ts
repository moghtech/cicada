import type { LoginTokensStore } from "mogh_auth_client";

/**
 * A login tokens store for the tests' `mogh_auth_client` mocks (the
 * app reads `MoghAuth.LOGIN_TOKENS`), with one signed in user whose
 * token is `jwt` (none when `""`). `set(jwt, user_id?)` changes the
 * token the way a login, or a sign out in another tab, does: the
 * store's listeners are called.
 *
 * In a `vi.mock` factory, which is hoisted above the imports:
 * `LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens()`.
 */
export function fakeLoginTokens(jwt = "test-jwt") {
  let current = jwt;
  let user = "test-user";
  const listeners = new Set<() => void>();
  const set = (next: string, next_user = "test-user") => {
    current = next;
    user = next_user;
    for (const listener of [...listeners]) listener();
  };
  const store: LoginTokensStore = {
    jwt: () => current,
    accounts: () => (current ? [{ user_id: user, jwt: current }] : []),
    add_and_change: (jwt) => set(jwt),
    remove: () => set(""),
    remove_all: () => set(""),
    change: () => {},
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
  return { ...store, set };
}
