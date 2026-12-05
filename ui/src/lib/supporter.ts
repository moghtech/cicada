import type { RootKeys } from "mogh_supporter";

/** The app Cicada's supporter keys are for. */
export const SUPPORTER_APP = "cicada";

/**
 * The root public keys of mogh.tech which sign Cicada's supporter
 * keys: Cicada's own, hardcoded. The browser verifies the supporter
 * key under them, so a key shows a badge only if its root is here.
 * Core hardcodes the same keys (`SUPPORTER_ROOT_KEYS` in
 * `bin/core/src/supporter.rs`) and serves a key only when it
 * verifies under them: change both together, a test of Core compares
 * them.
 *
 * An entry is the Ed25519 public key as base64 SPKI DER, given by
 * Mogh. Its id is derived from it. Rotation adds an entry, and the
 * old one is removed a few releases later.
 *
 * An entry can also contain the ML-DSA-65 public key of the root.
 * This key is after the Ed25519 key, with a `.` between the two keys.
 * Cicada then accepts only supporter keys that have a signature from
 * each of the two keys. If the ML-DSA-65 key is not in the entry, a
 * quantum computer can make a signature that Cicada accepts. Write
 * each entry as one string literal, because a test of Core reads this
 * list.
 */
export const SUPPORTER_ROOT_KEYS: RootKeys = Object.freeze([
  "MCowBQYDK2VwAyEASZ8iuxINsUCs1arjo/pDlkC9J0xj+Rb4ue4D+lPhnsk=",
]);
