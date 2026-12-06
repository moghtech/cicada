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
  "MCowBQYDK2VwAyEASZ8iuxINsUCs1arjo/pDlkC9J0xj+Rb4ue4D+lPhnsk=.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",
]);
