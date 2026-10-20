import {
  credentialModeOf,
  type AuthMode,
  type ProviderAuth,
} from "@/lib/kind-modules";
import { endpointUserinfoError } from "@/lib/endpoint-reentry";
import { ED25519_SPKI_PREFIX, X25519_SPKI_PREFIX } from "@/lib/signing-key";

/** Cicada providers (another Cicada Core as a secret provider or a
 * filesystem provider) authenticate as a user of the remote Core,
 * in one of two auth modes chosen by the provider's
 * `credential_id` (see [AuthMode]), or with a workload identity
 * (`jwt_path`: a token file the platform issues, exchanged at the
 * remote's `/auth/token`, where a trusted issuer rule names the
 * workload user; no `credential_id`, no credential):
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

/** Core's refusal of a chosen onboarding private key it does not take
 * (`INVALID_CHOSEN_KEY`), word for word: the forms it takes, never
 * the value. */
const ONBOARDING_KEY_FORMAT =
  "Invalid onboarding private key: give an Ed25519 private key as PKCS#8 (PEM or base64 DER) or exactly 32 raw bytes, or leave it empty to have one generated";

const ONBOARDING_PUBLIC_KEY =
  "This is a public key: paste the private key devices onboard with";

/** What starts like a relative or home path, also with backslashes. */
const PATH_STARTS = ["./", "../", "~/", ".\\", "..\\", "~\\"];

/** What ends like a key file. */
const KEY_FILE_ENDINGS = [".key", ".pem", ".der", ".pk8", ".p8", ".priv"];

/** `text` with only its ASCII letters lowercased, as Rust's
 * `eq_ignore_ascii_case` compares (`toLowerCase` also folds other
 * letters, such as the Kelvin sign, onto ASCII ones). */
function asciiLowercase(text: string): string {
  return text.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

const BASE64_SYMBOLS =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Whether `text` is base64 as mogh_pki decodes it (data_encoding's
 * `BASE64`): the standard alphabet, padded to a multiple of 4, no
 * whitespace, and the unused bits of the last symbol zero (`atob`
 * lets each of these pass). */
function isStrictBase64(text: string): boolean {
  if (
    text.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)
  ) {
    return false;
  }
  const padding = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
  if (!padding) return true;
  // Before two `=` a symbol holds 4 unused bits, before one `=` 2.
  const last = BASE64_SYMBOLS.indexOf(text[text.length - padding - 1]);
  return (last & (padding === 2 ? 0x0f : 0x03)) === 0;
}

/** Whether a private key given inline reads as the path of a key
 * file, mogh_pki's `looks_like_a_path`, which Core refuses a chosen
 * onboarding key for: taken for raw bytes, the path would be the key
 * itself (Core reads no key file for it). By the text alone:
 * - the `file:` prefix, in any case;
 * - what starts like a path: `./`, `../`, `~/` (or with `\`), a
 *   drive (`C:\`), or `/`, excused where the rest reads as random
 *   base64 (an uppercase letter, a lowercase letter and a digit in
 *   it), as one in 64 raw keys `openssl rand -base64 24` prints
 *   starts;
 * - what ends like a key file: `.key`, `.pem`, `.der`, `.pk8`, `.p8`,
 *   `.priv`.
 *
 * No PKCS#8 key is any of these. */
export function looksLikeAPath(privateKey: string): boolean {
  const spec = privateKey.trim();
  const lower = asciiLowercase(spec);
  const drive = /^[A-Za-z]:[\\/]/.test(spec);
  const ending = KEY_FILE_ENDINGS.some(
    (end) => lower.length > end.length && lower.endsWith(end),
  );
  const random = () =>
    isStrictBase64(spec) &&
    /[A-Z]/.test(spec) &&
    /[a-z]/.test(spec) &&
    /[0-9]/.test(spec);
  return (
    lower.startsWith("file:") ||
    PATH_STARTS.some((start) => spec.startsWith(start)) ||
    drive ||
    ending ||
    (spec.startsWith("/") && !random())
  );
}

/** The validation error of a chosen onboarding private key, refusing
 * what Core's CreateOnboardingKey refuses (mogh_pki's
 * `from_inline_key`) with Core's words: an Ed25519 private key as
 * PKCS#8 (PEM, or base64 DER: surrounding whitespace ignored), or
 * exactly 32 raw bytes (as typed, measured in bytes), used as the key
 * itself like the `O_…_O` keys Core generates. A shorter raw value
 * would be zero padded into the key, so `prod` would be a key anyone
 * can guess; a value reading as a key file's path ([looksLikeAPath])
 * is refused whatever its length. Empty is fine: Core generates the
 * key. */
export function onboardingPrivateKeyError(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  // Core's order: a PEM is parsed as one; then a path is refused,
  // and a raw key is told apart from base64 DER by its length.
  if (!trimmed.startsWith("-----BEGIN")) {
    if (looksLikeAPath(value)) return ONBOARDING_KEY_FORMAT;
    const bytes = new TextEncoder().encode(value);
    if (bytes.length < 32) return ONBOARDING_KEY_FORMAT;
    if (bytes.length === 32) {
      // The all-zero key is everybody's.
      return bytes.every((byte) => byte === 0) ? ONBOARDING_KEY_FORMAT : null;
    }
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
 * (allowed, like for Vault): what travels unencrypted with `auth`
 * (an api key's secret and the api tokens, a workload identity's
 * token and the api tokens, nothing reusable with a signing key).
 * `null` for any other endpoint. */
export function httpEndpointWarning(
  endpoint: string | null | undefined,
  auth: ProviderAuth,
  type: CicadaProviderType,
): string | null {
  if (!endpoint?.trim().toLowerCase().startsWith("http://")) return null;
  switch (auth) {
    case "ApiKey":
      return `Plain http: the API secret, the API tokens and ${FETCHED[type]} travel unencrypted, and responses can be forged. Use https, or at least Signing Key auth.`;
    case "Identity":
      return `Plain http: the workload identity token, the API tokens and ${FETCHED[type]} travel unencrypted, and responses can be forged. Use https.`;
    case "SigningKey":
      return `Plain http: ${FETCHED[type]} travel unencrypted, and responses can be forged. Use https.`;
  }
}

/** Why a save changing a Cicada provider's `credential_id` (another
 * remote api key, or the auth mode) was refused: the server's 400,
 * word for word. The stored credential belongs to the old key or
 * mode. */
export const CREDENTIAL_ID_REENTRY_ERROR =
  "Changing 'credential_id' (the remote api key, or the auth mode) needs the credential again in the same request (the stored one belongs to the old key): send 'credential', or as a super admin the credential file path";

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
 * `credential_id`. A provider on a workload identity stores none:
 * the plan is then the auth of a credential replacing the identity
 * (signing key unless the draft says otherwise), and the page's
 * planner decides whether one is needed. */
export function planCicadaAuth(
  stored: string | null | undefined,
  draftMode: AuthMode | undefined,
  draftId: string | null | undefined,
): CicadaAuthPlan {
  const storedId = stored?.trim() || undefined;
  const mode = draftMode ?? credentialModeOf(storedId);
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
