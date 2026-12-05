// Cicada's side of the public key checks: the checks themselves
// (`publicKeyError`, `publicKeyValue`, `isPrivateKey`, the SPKI
// prefixes) are mogh_ui's, shared with Komodo. What stays here is
// what only Cicada knows: whose key a field takes (a user's signing
// key, a device's, an onboarding key's) and so what the user is told
// to do with a key which can't be used, the drafts' rule, and the
// signing key snippets. Every field takes a public key followed by
// `.` and the fingerprint of its post-quantum key (mogh_ui's
// `splitHybridPublicKey`), which registers the key enrolled.
import {
  FINGERPRINT_HINT,
  publicKeyError,
  publicKeyHints,
  type PublicKeyHints,
} from "mogh_ui";

/** What `publicKeyError` tells about a key which can't be used, by
 * whose key a field takes: who holds its private key, and so what
 * to do. mogh_ui's default hints name another key file: pass one of
 * these to every check. */
export const KEY_HINTS = {
  /** A user's own pair, generated with openssl into `cicada.key`. */
  signingKey: publicKeyHints("cicada.key"),
  /** A device generates its own pair, and logs its public key with
   * the fingerprint of its post-quantum key. */
  device: {
    privateKey:
      "This is a private key, which never leaves the device. Paste its public key: the device logs it when it starts, and keeps it in the .pub file beside its key file",
    x25519:
      "This is an X25519 key: device keys are Ed25519 keys. A device generates its key pair when it starts without a key file: paste the public key it then logs, or give the device a recovery key",
    fingerprint:
      'After the public key and a "." comes the fingerprint of its post-quantum key: 44 characters of base64. Paste the whole Public Key the device logs when it starts, or the public key alone if Cicada does not require post-quantum signatures',
  },
  /** Core generates the pair of an onboarding key. */
  onboardingKey: {
    privateKey:
      "This is a private key: the one devices onboard with. Paste the public key of the pair",
    x25519:
      "This is an X25519 key: onboarding keys are Ed25519 keys. Create a new onboarding key",
    fingerprint: FINGERPRINT_HINT,
  },
} satisfies Record<string, PublicKeyHints>;

/** What a form's draft (`lib/drafts.ts`) keeps of a public key
 * field: the key once it is one (`null` from `publicKeyError`), else
 * nothing. A private key pasted in its place (which the form
 * refuses) never reaches localStorage, and a restored key which no
 * longer passes is typed again rather than silently blocking the
 * form: a restored value is never validated until it changes. */
export function draftPublicKey(value: string, hints: PublicKeyHints): string {
  return publicKeyError(value, hints) ? "" : value;
}

/** `publicKeyError` for a field which needs a key. */
export function requiredPublicKeyError(
  value: string,
  hints: PublicKeyHints,
): string | null {
  return value.trim()
    ? publicKeyError(value, hints)
    : "A public key is required";
}

export type SnippetKind = "Environment" | "Terraform";

/** How a client uses a new signing key, for the create form to
 * show: the environment the Terraform provider (and scripts) read,
 * or the provider block. `privateKey` is missing when the user
 * brought their own pair: the snippet then reads the key file the
 * form's openssl hint writes. */
export function signingKeySnippet(
  kind: SnippetKind,
  { address, privateKey }: { address: string; privateKey?: string },
): string {
  if (kind === "Terraform") {
    return [
      `provider "cicada" {`,
      `  address         = "${address}"`,
      privateKey
        ? `  # The private key (or leave unset for CICADA_SIGNING_KEY).`
        : `  # Or leave unset for CICADA_SIGNING_KEY.`,
      privateKey
        ? `  signing_key     = var.cicada_signing_key`
        : `  signing_key     = file("cicada.key")`,
      `}`,
    ].join("\n");
  }
  return [
    `CICADA_ADDRESS="${address}"`,
    privateKey
      ? `CICADA_SIGNING_KEY="${privateKey}"`
      : `CICADA_SIGNING_KEY="$(cat cicada.key)"`,
  ].join("\n");
}
