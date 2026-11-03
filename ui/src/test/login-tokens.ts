import type { LoginToken, LoginTokensStore } from "mogh_auth_client";

/**
 * A login tokens store for the tests' `mogh_auth_client` mocks (the
 * app reads `MoghAuth.LOGIN_TOKENS`), with one signed in user whose
 * token is `jwt` (none when `""`). `set(jwt, user_id?)` changes the
 * token the way a login, or a sign out in another tab, does: the
 * store's listeners are called.
 *
 * `setOthers(accounts)` signs other accounts in beside it, as the
 * account menu lists them; `remove(user_id)` signs one of them out.
 *
 * In a `vi.mock` factory, which is hoisted above the imports:
 * `LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens()`.
 */
export function fakeLoginTokens(jwt = "test-jwt") {
  let current = jwt;
  let user = "test-user";
  let others: LoginToken[] = [];
  const listeners = new Set<() => void>();
  const refusalListeners = new Set<() => void>();
  // The tokens Core refused, as the real store keeps them (its
  // latch): never sendable again, whoever refused them.
  const refused = new Set<string>();
  const notify = (listeners: Set<() => void>) => {
    for (const listener of [...listeners]) listener();
  };
  const set = (next: string, next_user = "test-user") => {
    current = next;
    user = next_user;
    notify(listeners);
  };
  const subscribeTo = (set: Set<() => void>) => (listener: () => void) => {
    set.add(listener);
    return () => {
      set.delete(listener);
    };
  };
  const setOthers = (accounts: LoginToken[]) => {
    others = accounts;
    notify(listeners);
  };
  const store: LoginTokensStore = {
    jwt: () => current,
    accounts: () => [
      ...(current ? [{ user_id: user, jwt: current }] : []),
      ...others,
    ],
    add_and_change: (jwt) => set(jwt),
    remove: (user_id) => {
      if (user_id === user) {
        set("");
      } else {
        setOthers(others.filter((other) => other.user_id !== user_id));
      }
    },
    remove_all: () => {
      others = [];
      set("");
    },
    change: () => {},
    subscribe: subscribeTo(listeners),
    refuse: (jwt) => {
      if (!jwt || refused.has(jwt)) return;
      refused.add(jwt);
      notify(refusalListeners);
      notify(listeners);
    },
    isRefused: (jwt) => refused.has(jwt),
    sendableJwt: () => (current && !refused.has(current) ? current : ""),
    subscribeRefusals: subscribeTo(refusalListeners),
  };
  return { ...store, set, setOthers };
}
