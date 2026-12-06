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

/** The text of mogh_ui's `PostQuantumStatus` where no header says what
 * the key is enrolled for. */
export function postQuantumLabel(
  fingerprint: string | null | undefined,
): string {
  return fingerprint ? "Post-quantum enrolled" : "Not post-quantum enrolled";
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

/** The create form's switch between a new signing key which is
 * enrolled for post-quantum signatures (the default) and one which
 * is not. */
export const ENROLLED_LABEL = "Post-quantum enrolled";

/** Shown when the browser can't make the key pair of a key which is
 * not enrolled: WebCrypto (`crypto.subtle`) is missing outside a
 * secure context (Cicada over plain http, on a host which isn't
 * localhost), and an older browser has no Ed25519 in it. */
export const BROWSER_KEY_PAIR_ERROR = `This browser can't make an Ed25519 key pair: it needs WebCrypto with Ed25519, which browsers only offer over https (or on localhost). Turn on "${ENROLLED_LABEL}" to have Core make the pair, or give the public key of a pair you made (openssl genpkey -algorithm ed25519 -out cicada.key && openssl pkey -in cicada.key -pubout).`;

/** A new key pair: the private key as base64 pkcs8 der (the form
 * Core's `CreateSigningKey` returns it in), the public key as base64
 * spki der. mogh_auth_client's `generateSigningKey` makes one. */
export type GenerateSigningKey = () => Promise<{
  privateKey: string;
  publicKey: string;
}>;

/**
 * The `public_key` of the `CreateSigningKey` of a new signing key,
 * and the private key to show once when the browser made the pair.
 *
 * - `publicKey` given (`publicKeyValue` of the field): sent as it is,
 *   and its value decides (`<public key>.<fingerprint>` is enrolled).
 *   No private key: it stays with the user.
 * - None, `enrolled`: an empty `public_key`. Core makes the pair and
 *   stores the fingerprint of its post-quantum key, as it knows the
 *   private key: Core then only takes the key's requests signed with
 *   both keys.
 * - None, not `enrolled`: the browser makes the pair (`generate`) and
 *   Core gets its public key alone, for a client which signs with the
 *   Ed25519 key alone. Its first request signed with both keys
 *   enrolls it, and Core refuses it where it only takes enrolled keys
 *   (`signed_request_post_quantum_signatures = "required"`). The
 *   private key never leaves the browser but for the form showing it
 *   once, as it shows one Core made. Throws [BROWSER_KEY_PAIR_ERROR]
 *   when the browser can't make the pair.
 */
export async function newSigningKeyRequest({
  publicKey,
  enrolled,
  generate,
}: {
  publicKey: string;
  enrolled: boolean;
  generate: GenerateSigningKey;
}): Promise<{ public_key: string; private_key?: string }> {
  if (publicKey) return { public_key: publicKey };
  if (enrolled) return { public_key: "" };
  let pair: Awaited<ReturnType<GenerateSigningKey>>;
  try {
    pair = await generate();
  } catch (cause) {
    // The cause isn't shown: the message says what to do instead.
    throw new Error(BROWSER_KEY_PAIR_ERROR, { cause });
  }
  // The public key alone, also where the browser could derive the
  // fingerprint of the post-quantum key too: with it the key would be
  // enrolled from the start.
  return { public_key: pair.publicKey, private_key: pair.privateKey };
}
