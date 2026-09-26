/** The base64 SPKI DER header of every X25519 public key (the
 * algorithm identifier and the bit string header): the 32 key
 * bytes follow it. Core takes and lists signing keys in this form
 * (`openssl pkey -pubout` prints it inside a PEM). */
export const X25519_SPKI_PREFIX = "MCowBQYDK2VuAyEA";

/** An excerpt of a public key telling signing keys apart in a
 * table. Every X25519 key shares its first 16 characters (the SPKI
 * header), so the excerpt skips them. */
export function publicKeyExcerpt(publicKey: string, length = 12): string {
  const key = publicKey.startsWith(X25519_SPKI_PREFIX)
    ? publicKey.slice(X25519_SPKI_PREFIX.length)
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

/** The create form's check of a pasted public key: `null` when it
 * can be sent (empty has Core generate the pair). A private key is
 * refused before it leaves the browser, and so is anything which
 * can't be an X25519 public key (a short value could be a raw
 * private key). Core validates the rest. */
export function publicKeyError(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (isPrivateKey(trimmed)) {
    return "This is a private key, which never leaves your machine. Paste its public key: openssl pkey -in cicada.key -pubout";
  }
  if (trimmed.startsWith("-----BEGIN")) {
    return trimmed.startsWith("-----BEGIN PUBLIC KEY-----")
      ? null
      : "Expected a PEM PUBLIC KEY";
  }
  return trimmed.startsWith(X25519_SPKI_PREFIX)
    ? null
    : `Not an X25519 public key: base64 SPKI starts with ${X25519_SPKI_PREFIX}, or paste the PEM`;
}

export type SnippetKind = "Environment" | "Terraform";

/** How a client uses a new signing key, for the create form to
 * show: the environment the Terraform provider (and scripts) read,
 * or the provider block. `privateKey` is missing when the user
 * brought their own pair: the snippet then reads the key file the
 * form's openssl hint writes. `corePublicKey` pins Core's key
 * (clients fetch it from `/public_key` otherwise). */
export function signingKeySnippet(
  kind: SnippetKind,
  {
    address,
    privateKey,
    corePublicKey,
  }: { address: string; privateKey?: string; corePublicKey?: string },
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
      ...(corePublicKey ? [`  core_public_key = "${corePublicKey}"`] : []),
      `}`,
    ].join("\n");
  }
  return [
    `export CICADA_ADDRESS="${address}"`,
    privateKey
      ? `export CICADA_SIGNING_KEY="${privateKey}"`
      : `export CICADA_SIGNING_KEY="$(cat cicada.key)"`,
    ...(corePublicKey
      ? [`export CICADA_CORE_PUBLIC_KEY="${corePublicKey}"`]
      : []),
  ].join("\n");
}
