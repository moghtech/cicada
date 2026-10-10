/** The base64 SPKI DER header of every Ed25519 public key (the
 * algorithm identifier and the bit string header): the 32 key
 * bytes follow it. Core takes and lists signing keys in this form
 * (`openssl pkey -pubout` prints it inside a PEM). */
export const ED25519_SPKI_PREFIX = "MCowBQYDK2VwAyEA";

/** The same header of an X25519 public key, which Core refuses:
 * requests are signed with Ed25519 keys. */
export const X25519_SPKI_PREFIX = "MCowBQYDK2VuAyEA";

/** An excerpt of a public key telling signing keys apart in a
 * table. Every Ed25519 key shares its first 16 characters (the SPKI
 * header), so the excerpt skips them. A key of another algorithm
 * keeps its header, and so stands apart. */
export function publicKeyExcerpt(publicKey: string, length = 12): string {
  const key = publicKey.startsWith(ED25519_SPKI_PREFIX)
    ? publicKey.slice(ED25519_SPKI_PREFIX.length)
    : publicKey;
  const lead = key === publicKey ? "" : "…";
  return key.length > length
    ? `${lead}${key.slice(0, length)}…`
    : `${lead}${key}`;
}

/** Whether `value` is a private key: a PEM `PRIVATE KEY`, or base64
 * PKCS#8 DER (a sequence opening with its version integer, where a
 * public key's SPKI opens with the algorithm sequence). */
export function isPrivateKey(value: string): boolean {
  const trimmed = value.trim();
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(trimmed)) return true;
  if (trimmed.startsWith("-----BEGIN")) return false;
  let der: string;
  try {
    der = atob(trimmed);
  } catch {
    return false;
  }
  return (
    der.length > 3 && der.charCodeAt(0) === 0x30 && der.charCodeAt(2) === 0x02
  );
}

/** The line a PEM public key (SPKI) opens with. */
const PEM_PUBLIC_KEY = "-----BEGIN PUBLIC KEY-----";

/** A pasted public key as it is sent to Core: the base64 SPKI. A
 * PEM is reduced to its body, also one whose line breaks were lost:
 * a single line field drops them (a `.pub` file pasted into it),
 * and Core takes a PEM with its lines only. */
export function publicKeyValue(value: string): string {
  const trimmed = value.trim();
  if (!trimmed.startsWith(PEM_PUBLIC_KEY)) return trimmed;
  return trimmed
    .slice(PEM_PUBLIC_KEY.length)
    .split("-----END")[0]
    .replace(/\s+/g, "");
}

/** What a public key is the key of: who holds its private key, and
 * so what to do about a key which can't be used. */
export type PublicKeyOf = "signing key" | "device" | "onboarding key";

const KEY_HINTS: Record<PublicKeyOf, { privateKey: string; x25519: string }> = {
  "signing key": {
    privateKey:
      "This is a private key, which never leaves your machine. Paste its public key: openssl pkey -in cicada.key -pubout",
    x25519:
      "This is an X25519 key: signing keys are Ed25519 keys. Generate a new pair: openssl genpkey -algorithm ed25519 -out cicada.key",
  },
  device: {
    privateKey:
      "This is a private key, which never leaves the device. Paste its public key: the device logs it when it starts, and keeps it in the .pub file beside its key file",
    x25519:
      "This is an X25519 key: device keys are Ed25519 keys. A device generates its key pair when it starts without a key file: paste the public key it then logs, or give the device a recovery key",
  },
  "onboarding key": {
    privateKey:
      "This is a private key: the one devices onboard with. Paste the public key of the pair",
    x25519:
      "This is an X25519 key: onboarding keys are Ed25519 keys. Create a new onboarding key",
  },
};

/** A form's check of a pasted public key: `null` when it can be
 * sent, as [publicKeyValue] (empty is for the form to decide: the
 * signing key form has Core generate the pair). A private key is
 * refused before it leaves the browser, and so is anything which
 * can't be an Ed25519 public key (a short value could be a raw
 * private key). An X25519 key is refused saying so, and what to do
 * for a key `of` this kind. Core validates the rest. */
export function publicKeyError(
  value: string,
  of: PublicKeyOf = "signing key",
): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (isPrivateKey(trimmed)) return KEY_HINTS[of].privateKey;
  if (trimmed.startsWith("-----BEGIN") && !trimmed.startsWith(PEM_PUBLIC_KEY)) {
    return "Expected a PEM PUBLIC KEY";
  }
  // The base64 SPKI: the body of a PEM, or the value itself.
  const spki = publicKeyValue(trimmed);
  if (spki.startsWith(X25519_SPKI_PREFIX)) return KEY_HINTS[of].x25519;
  return spki.startsWith(ED25519_SPKI_PREFIX)
    ? null
    : `Not an Ed25519 public key: base64 SPKI starts with ${ED25519_SPKI_PREFIX}, or paste the PEM`;
}

/** What a form's draft (`lib/drafts.ts`) keeps of a public key
 * field: the key once it is one (`null` from [publicKeyError]), else
 * nothing. A private key pasted in its place (which the form
 * refuses) never reaches localStorage, and a restored key which no
 * longer passes is typed again rather than silently blocking the
 * form: a restored value is never validated until it changes. */
export function draftPublicKey(value: string, of: PublicKeyOf): string {
  return publicKeyError(value, of) ? "" : value;
}

/** [publicKeyError] for a field which needs a key. */
export function requiredPublicKeyError(
  value: string,
  of: PublicKeyOf,
): string | null {
  return value.trim() ? publicKeyError(value, of) : "A public key is required";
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
