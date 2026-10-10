import { MoghAuth } from "cicada_client";
import { useCurrentUserId } from "mogh_ui";
import {
  useCallback,
  useMemo,
  useState,
  useSyncExternalStore,
  type SetStateAction,
} from "react";

/*
 * Form drafts: what a create form or an entity's Config holds while
 * being edited, kept in localStorage so it survives a closed popover,
 * a reload or a navigation. Secrets never reach a draft (each form
 * strips its own, `lib/provider-draft.ts` for the providers), but what
 * remains is configuration in progress (endpoints, grants, admin
 * flags), so a draft belongs to the user who made it: its key carries
 * the user id, another account of the browser never sees it, and a
 * sign out removes it.
 */

/** Every draft's localStorage key starts with this, then the id of
 * the user it belongs to and the draft's name. */
export const DRAFT_PREFIX = "cicada-draft:";

/** The localStorage key of `userId`'s draft `name`. */
export function draftStorageKey(userId: string, name: string): string {
  return `${DRAFT_PREFIX}${userId}:${name}`;
}

/** The keys under which older versions kept their drafts for whoever
 * used the browser: never read now, removed on sight. */
const LEGACY_DRAFT_KEYS = [
  /^create-[a-z-]+-draft-v\d+(-.+)?$/,
  /-update-v1$/,
  /^(node|filesystem)-.+-(config|environments)-v1$/,
  /-edit-v1$/,
];

/** The stored keys (this tab's own while localStorage is blocked). */
function storageKeys(): string[] {
  try {
    return Object.keys(localStorage);
  } catch {
    return [...memory.keys()];
  }
}

function removeKeys(keys: string[]) {
  for (const key of keys) writeRaw(key, null);
}

/** Removes the drafts older versions kept unscoped (by every account
 * of the browser). */
export function purgeLegacyDrafts() {
  removeKeys(
    storageKeys().filter((key) =>
      LEGACY_DRAFT_KEYS.some((legacy) => legacy.test(key)),
    ),
  );
}

/**
 * Removes the drafts of the users signed out (`userIds`), after their
 * tokens were removed. With no account left signed in in the browser
 * ("Log Out All", or the last one), every account's drafts go: also
 * those of an account which ended otherwise (an expired session).
 */
export function purgeDrafts(userIds: string[]) {
  const everyone = MoghAuth.LOGIN_TOKENS.accounts().length === 0;
  const prefixes = userIds.map((id) => `${DRAFT_PREFIX}${id}:`);
  removeKeys(
    storageKeys().filter((key) =>
      everyone
        ? key.startsWith(DRAFT_PREFIX)
        : prefixes.some((prefix) => key.startsWith(prefix)),
    ),
  );
  purgeLegacyDrafts();
}

// The drafts' store: localStorage, followed in this tab (the setter
// notifies) and in the others (their `storage` events).

const listeners = new Set<() => void>();

function notify() {
  for (const listener of [...listeners]) listener();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  const onStorage = (e: StorageEvent) => {
    // A clear (no key) or a draft of any user.
    if (e.key === null || e.key.startsWith(DRAFT_PREFIX)) listener();
  };
  window.addEventListener("storage", onStorage);
  return () => {
    listeners.delete(listener);
    window.removeEventListener("storage", onStorage);
  };
}

/** The drafts of this tab while localStorage is blocked (they last
 * as long as the tab). */
const memory = new Map<string, string>();

function readRaw(key: string | undefined): string | null {
  if (!key) return null;
  try {
    return localStorage.getItem(key);
  } catch {
    return memory.get(key) ?? null;
  }
}

function writeRaw(key: string, value: string | null) {
  // Unchanged (a form stripping a secret typed into it saves the
  // same draft on each keystroke): nothing to store or notify.
  if (readRaw(key) === value) return;
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    if (value === null) memory.delete(key);
    else memory.set(key, value);
  }
  notify();
}

function parse<T>(raw: string | null, empty: T): T {
  if (raw === null) return empty;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return empty;
  }
}

/**
 * The signed in user's draft `name` (eg. `create-policy-draft-v1`, or
 * `policy:<id>` for an entity's Config), `empty` while there is none.
 * A draft set back to `empty` is removed rather than stored. Like
 * `useState`, the setter takes a value or an update of the current
 * draft. Without a name (an entity still loading) or a signed in user
 * the draft is kept by the component only, never stored.
 */
export function useDraft<T>(
  name: string | undefined,
  empty: T,
): [T, (next: SetStateAction<T>) => void] {
  const userId = useCurrentUserId();
  const key = name && userId ? draftStorageKey(userId, name) : undefined;
  // The first `empty` stands for every render's (often a literal), so
  // an absent draft keeps one identity.
  const [initialEmpty] = useState(empty);
  const [unstored, setUnstored] = useState(empty);
  const raw = useSyncExternalStore(
    subscribe,
    () => readRaw(key),
    () => null,
  );
  const stored = useMemo(() => parse(raw, initialEmpty), [raw, initialEmpty]);
  const setStored = useCallback(
    (next: SetStateAction<T>) => {
      if (!key) return;
      const value =
        typeof next === "function"
          ? (next as (current: T) => T)(parse(readRaw(key), initialEmpty))
          : next;
      const serialized = JSON.stringify(value);
      writeRaw(
        key,
        serialized === JSON.stringify(initialEmpty) ? null : serialized,
      );
    },
    [key, initialEmpty],
  );
  return key ? [stored, setStored] : [unstored, setUnstored];
}
