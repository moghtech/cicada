import {
  authModeOf,
  type AuthMode,
  type KindAuthModes,
} from "@/lib/kind-modules";
import { endpointUserinfoError } from "@/lib/endpoint-reentry";
import { ED25519_SPKI_PREFIX, X25519_SPKI_PREFIX } from "@/lib/signing-key";

/** Cicada providers (another Cicada Core as a secret provider or a
 * filesystem provider) authenticate as a user of the remote Core,
 * in one of two auth modes chosen by the provider's
 * `credential_id` (see [AuthMode]):
 * - API Key: `credential_id` is the remote api key (`K_…_K`), and
 *   the credential its secret (`S_…_S`). Core exchanges the pair
 *   for short-lived api tokens, so the secret only travels to the
 *   remote's token exchange.
 * - Signing Key: no `credential_id`, and the credential is the
 *   private key of a signing key of the remote user (base64 PKCS#8
 *   der as the remote's Create Signing Key shows it, or PEM). Every
 *   request is signed; nothing reusable leaves this Core.
 *
 * The checks here mirror Core's (which parses the credential before
 * anything reaches the remote): caught here, the draft survives to
 * be fixed. None of the errors repeats the value it refuses. */

/** Core's cap on an api key id / secret, in characters. */
export const MAX_API_KEY_PART_LENGTH = 256;

const API_KEY_ID = /^K_[A-Za-z0-9_]+_K$/;
const API_SECRET = /^S_[A-Za-z0-9_]+_S$/;

/** The validation error of a remote api key id (`K_…_K`). */
export function apiKeyIdError(value: string | null | undefined): string | null {
  const id = value?.trim() ?? "";
  if (!id) return "Enter the remote API key (K_…_K)";
  if (id.length > MAX_API_KEY_PART_LENGTH || !API_KEY_ID.test(id)) {
    return "The API key is the remote key id: K_…_K (letters, digits and _)";
  }
  return null;
}

/** The validation error of a remote api secret (`S_…_S`), refusing
 * the whole key pasted in its place. */
export function apiSecretError(value: string): string | null {
  const secret = value.trim();
  if (
    secret.includes(":") ||
    secret.includes("_KS_") ||
    secret.startsWith("K_")
  ) {
    return "Enter only the API secret (S_…_S) here: the API key (K_…_K) goes in its own field";
  }
  if (secret.length > MAX_API_KEY_PART_LENGTH || !API_SECRET.test(secret)) {
    return "With API key auth, the credential is the API key's secret (S_…_S)";
  }
  return null;
}

const SIGNING_KEY_FORMAT =
  "Not an Ed25519 private key: paste the signing key's private key (base64 PKCS#8, as the remote's Create Signing Key shows it, or PEM)";

const PUBLIC_KEY = "This is a public key: paste the signing key's private key";

const X25519_KEY =
  "This is an X25519 key: signing keys are Ed25519 keys. Create a new signing key on the remote Core, and paste its private key";

/** The DER of a PKCS#8 Ed25519 private key after its version: the
 * algorithm identifier (id-Ed25519, 1.3.101.112), then the private
 * key octet string wrapping the 32 byte seed. */
const ED25519_PKCS8_KEY_HEADER = [
  0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/** The same header of an X25519 private key (id-X25519,
 * 1.3.101.110), as signing keys were before: only the last byte of
 * the OID differs. */
const X25519_PKCS8_KEY_HEADER = [
  0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];

/** Whether `base64` decodes to a PKCS#8 private key (v1, or v2
 * carrying the public key too) with `header` after its version. */
function isPkcs8(base64: string, header: number[]): boolean {
  let der: string;
  try {
    der = atob(base64);
  } catch {
    return false;
  }
  const bytes = Array.from(der, (c) => c.charCodeAt(0));
  if (bytes.length < 2 || bytes[0] !== 0x30) return false;
  // Past the sequence header (short or long form length).
  let at = 2 + (bytes[1] & 0x80 ? bytes[1] & 0x7f : 0);
  // The version: INTEGER 0 (v1) or 1 (v2).
  if (bytes[at] !== 0x02 || bytes[at + 1] !== 0x01) return false;
  if (bytes[at + 2] !== 0x00 && bytes[at + 2] !== 0x01) return false;
  at += 3;
  return (
    header.every((byte, i) => bytes[at + i] === byte) &&
    bytes.length >= at + header.length + 32
  );
}

/** The base64 DER of a pasted private key as Core reads it: the
 * value, or a PEM's body (also one whose line breaks were lost on
 * paste), without ASCII whitespace. A PEM holding no private key is
 * `public` (a PUBLIC KEY), `label` (any other) or `format` (no
 * closing dashes). */
function privateKeyBody(
  trimmed: string,
): { body: string } | { error: "public" | "label" | "format" } {
  let body = trimmed;
  if (trimmed.startsWith("-----BEGIN ")) {
    const rest = trimmed.slice("-----BEGIN ".length);
    const end = rest.indexOf("-----");
    if (end < 0) return { error: "format" };
    const label = rest.slice(0, end).trim();
    if (label === "PUBLIC KEY") return { error: "public" };
    if (label !== "PRIVATE KEY") return { error: "label" };
    body = rest.slice(end + "-----".length).split("-----END")[0];
  }
  // As Core reads it: without ASCII whitespace. Any other space (a
  // no-break space pasted along) is part of what Core refuses.
  return { body: body.replace(/[ \t\n\f\r]+/g, "") };
}

const PKCS8_LABEL =
  "Not a PKCS#8 Ed25519 private key: expected -----BEGIN PRIVATE KEY-----";

/** The validation error of a signing key's private key: base64
 * PKCS#8 der, PEM, or PEM whose line breaks were lost on paste. A
 * raw key (32 characters or fewer) is refused, and so is a public
 * key or an api key. An X25519 key is told that a new signing key
 * is needed. */
export function signingKeyError(value: string): string | null {
  const trimmed = value.trim();
  if (
    trimmed.startsWith("K_") ||
    trimmed.startsWith("S_") ||
    trimmed.includes(":S_")
  ) {
    return "This looks like an API key: choose API Key auth, with the key (K_…_K) and its secret (S_…_S)";
  }
  const parsed = privateKeyBody(trimmed);
  if ("error" in parsed) {
    return parsed.error === "public"
      ? PUBLIC_KEY
      : parsed.error === "label"
        ? PKCS8_LABEL
        : SIGNING_KEY_FORMAT;
  }
  const { body } = parsed;
  if (body.length <= 32) {
    return "A raw key is not accepted: paste the signing key's private key (base64 PKCS#8, or PEM)";
  }
  if (
    body.startsWith(ED25519_SPKI_PREFIX) ||
    body.startsWith(X25519_SPKI_PREFIX)
  ) {
    return PUBLIC_KEY;
  }
  if (isPkcs8(body, X25519_PKCS8_KEY_HEADER)) return X25519_KEY;
  return isPkcs8(body, ED25519_PKCS8_KEY_HEADER) ? null : SIGNING_KEY_FORMAT;
}

const ONBOARDING_KEY_FORMAT =
  "Not an Ed25519 private key: paste a base64 PKCS#8 or PEM private key (openssl genpkey -algorithm ed25519), or a raw key of 32 characters or fewer";

const ONBOARDING_PUBLIC_KEY =
  "This is a public key: paste the private key devices onboard with";

/** The validation error of a pre-existing onboarding private key,
 * in the forms Core takes: a raw key of 32 characters or fewer
 * (bytes, as typed), used as the key itself like the `O_…_O` keys
 * Core generates, or an Ed25519 private key (base64 PKCS#8 der, or
 * PEM). Empty is fine: Core generates the key. */
export function onboardingPrivateKeyError(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (
    !trimmed.startsWith("-----BEGIN") &&
    new TextEncoder().encode(value).length <= 32
  ) {
    return null;
  }
  const parsed = privateKeyBody(trimmed);
  if ("error" in parsed) {
    return parsed.error === "public"
      ? ONBOARDING_PUBLIC_KEY
      : parsed.error === "label"
        ? PKCS8_LABEL
        : ONBOARDING_KEY_FORMAT;
  }
  const { body } = parsed;
  if (
    body.startsWith(ED25519_SPKI_PREFIX) ||
    body.startsWith(X25519_SPKI_PREFIX)
  ) {
    return ONBOARDING_PUBLIC_KEY;
  }
  if (isPkcs8(body, X25519_PKCS8_KEY_HEADER)) {
    return "This is an X25519 key: onboarding keys are Ed25519 keys (openssl genpkey -algorithm ed25519)";
  }
  return isPkcs8(body, ED25519_PKCS8_KEY_HEADER) ? null : ONBOARDING_KEY_FORMAT;
}

/** A pre-existing onboarding private key as it is sent: a PEM as its
 * base64 body (a single line field drops its line breaks, which
 * Core's PEM reader needs), anything else as typed (a raw key is
 * the key itself, byte for byte). */
export function onboardingPrivateKeyValue(value: string): string {
  const trimmed = value.trim();
  if (!trimmed.startsWith("-----BEGIN ")) return value;
  const parsed = privateKeyBody(trimmed);
  return "body" in parsed ? parsed.body : value;
}

/** Whether a `credential_id` input holds what looks like a secret:
 * an api secret (`S_…_S`, or the whole key with it), a PEM block or
 * a signing key's private key (an X25519 one too), pasted into the
 * wrong field. Such a value never reaches a
 * persisted draft, whatever the kind. */
export function looksLikeSecret(value: string | null | undefined): boolean {
  const trimmed = value?.trim() ?? "";
  if (!trimmed) return false;
  if (/^S_|:S_|_KS_|-----BEGIN /.test(trimmed)) return true;
  const error = signingKeyError(trimmed);
  return error === null || error === X25519_KEY;
}

/** The validation error of an inline Cicada credential in `mode`. */
export function cicadaCredentialError(
  value: string,
  mode: AuthMode,
): string | null {
  return mode === "ApiKey" ? apiSecretError(value) : signingKeyError(value);
}

/** The validation error of a Cicada provider endpoint (secret and
 * filesystem providers alike), the remote Core's address: an
 * `https://` or `http://` url (http is allowed, like for Vault, and
 * warned of: see [httpEndpointWarning]) with a host, and no
 * userinfo, query or fragment. A path prefix is fine; a local path
 * never is, even for a super admin. */
export function cicadaEndpointError(
  value: string | null | undefined,
): string | null {
  const endpoint = value?.trim() ?? "";
  if (!endpoint) return "Enter the remote Core's address";
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    return "The remote Core's address is a url, eg. https://cicada.example.com";
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return "The remote Core's address is an https:// (or http://) url, never a local path";
  }
  if (!url.hostname) return "The remote Core's address must name a host";
  const userinfo = endpointUserinfoError(endpoint);
  if (userinfo) return userinfo;
  if (endpoint.includes("?") || endpoint.includes("#")) {
    return "The address must not carry a query or a fragment";
  }
  return null;
}

/** What a Cicada provider of each type moves to or from the remote
 * Core, as its http warning names it. */
const FETCHED = {
  secret: "the secret values",
  filesystem: "the file contents",
  key: "the key material (every wrap and unwrap)",
} as const;

/** The type of a Cicada provider: a secret, filesystem or key
 * provider. */
export type CicadaProviderType = keyof typeof FETCHED;

/** The warning for a Cicada provider (`type`) over plain http
 * (allowed, like for Vault): what travels unencrypted in `mode`.
 * `null` for any other endpoint. */
export function httpEndpointWarning(
  endpoint: string | null | undefined,
  mode: AuthMode,
  type: CicadaProviderType,
): string | null {
  if (!endpoint?.trim().toLowerCase().startsWith("http://")) return null;
  return mode === "ApiKey"
    ? `Plain http: the API secret, the API tokens and ${FETCHED[type]} travel unencrypted, and responses can be forged. Use https, or at least Signing Key auth.`
    : `Plain http: ${FETCHED[type]} travel unencrypted, and responses can be forged. Use https.`;
}

/** Why a save changing a Cicada provider's `credential_id` (another
 * remote api key, or the auth mode) was refused: the server's 400,
 * word for word. The stored credential belongs to the old key or
 * mode. */
export const CREDENTIAL_ID_REENTRY_ERROR =
  "Changing 'credential_id' (the remote api key, or the auth mode) needs the credential again in the same request (the stored one belongs to the old key): send 'credential', or as a super admin the credential file path";

/** The auth modes of both Cicada provider kinds. */
export const CICADA_AUTH: KindAuthModes = {
  descriptions: {
    ApiKey:
      "Authenticate as the remote user with one of its API keys (its Profile on the remote Core). Core exchanges the key for short-lived API tokens.",
    SigningKey:
      "Authenticate as the remote user with one of its signing keys (its Profile on the remote Core): every request is signed, and nothing reusable leaves this Core. The remote Core must be configured with this endpoint's address (its host, or one of its extra_hosts), and both Cores' clocks must agree (run NTP).",
  },
  labels: {
    ApiKey: {
      credentialId: {
        label: "API Key",
        placeholder: "K_…_K",
        description:
          "The remote user's API key; its secret is the credential. Only the token exchange ever sees the secret.",
      },
      credential: "API Secret",
      credentialPlaceholder: "S_…_S",
      tokenPath: "API Secret File Path",
      tokenPathPlaceholder: "Path to the API secret file on the Core host",
    },
    SigningKey: {
      credential: "Signing Key (Private Key)",
      credentialPlaceholder: "MC4CAQAw… or -----BEGIN PRIVATE KEY-----",
      tokenPath: "Signing Key File Path",
      tokenPathPlaceholder: "/etc/cicada/remote.key",
    },
  },
  credentialError: cicadaCredentialError,
};

/** What a Cicada provider's config draft does to its auth: the
 * mode it leaves, and the `credential_id` to send. */
export type CicadaAuthPlan = {
  mode: AuthMode;
  /** The `credential_id` to send: a new api key, `""` to switch to
   * signing key auth, or undefined (left unchanged). */
  credential_id?: string;
  /** The draft changes `credential_id` (another api key, or the
   * auth mode): the credential is needed again in the same
   * request (see [CREDENTIAL_ID_REENTRY_ERROR]). */
  changed: boolean;
  /** Why the draft's auth cannot be saved as is. */
  error?: string;
};

/** Plan a Cicada provider draft's auth: the draft mode (`auth_mode`,
 * page only) and api key (`credential_id`) against the stored
 * `credential_id`. */
export function planCicadaAuth(
  stored: string | null | undefined,
  draftMode: AuthMode | undefined,
  draftId: string | null | undefined,
): CicadaAuthPlan {
  const storedId = stored?.trim() || undefined;
  const mode = draftMode ?? authModeOf(storedId);
  if (mode === "SigningKey") {
    return {
      mode,
      credential_id: storedId ? "" : undefined,
      changed: !!storedId,
    };
  }
  const id =
    draftId === undefined || draftId === null ? storedId : draftId.trim();
  // A switch from signing key auth always changes it, and so does
  // another api key, even one still being entered: the page asks
  // for the credential again from the first keystroke.
  const changed = id !== storedId || !storedId;
  const error = apiKeyIdError(id);
  if (error) {
    return {
      mode,
      changed,
      error: id
        ? error
        : "Enter the remote API key (K_…_K), or switch the auth to Signing Key",
    };
  }
  return { mode, credential_id: changed ? id : undefined, changed };
}
