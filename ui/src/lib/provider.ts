import { Types } from "cicada_client";
import {
  endpointReentry,
  endpointUserinfoError,
  normalizeEndpoint,
  type EndpointReentry,
} from "@/lib/endpoint-reentry";
import { cicadaEndpointError, httpEndpointWarning } from "@/lib/cicada";
import { localEndpointError } from "@/lib/host-paths";
import {
  connectionError,
  credentialMove,
  dropIdentityCompanions,
  identityCompanionsMissing,
  planConnection,
  planIdentity,
  reentryError,
} from "@/lib/provider-save";
import type { AuthMode, ProviderAuth } from "@/lib/kind-modules";
import { vaultSettingsError } from "@/lib/vault";
import {
  OVH_CLIENT_ID_WITH_CERTIFICATE,
  OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID,
} from "@/lib/ovh-kms";

const { OvhKms, Barbican, Vault, Cicada, Git } = Types.ProviderKind;
const { EncryptionKeys, Secrets, Filesystems } = Types.ProviderResource;

/** What each provider kind serves, as Core derives a record's
 * `serves` from its kind: known before a record exists (the create
 * form), and the fallback for a record without the field. */
export const KIND_SERVES: Record<Types.ProviderKind, Types.ProviderResource[]> =
  {
    [OvhKms]: [EncryptionKeys],
    [Barbican]: [EncryptionKeys, Secrets],
    [Vault]: [EncryptionKeys, Secrets],
    [Cicada]: [EncryptionKeys, Secrets, Filesystems],
    [Git]: [Filesystems],
  };

/** Whether a provider kind serves the resource type: whether an
 * encryption key, a secret mapping or a filesystem may be linked to
 * a provider of the kind. */
export function kindServes(
  kind: Types.ProviderKind,
  resource: Types.ProviderResource,
): boolean {
  return KIND_SERVES[kind].includes(resource);
}

/** What a provider serves: its record's derived `serves`, else (a
 * record from before the field) its kind's. */
export function providerServes(
  provider: Pick<Types.ProviderRecord, "kind" | "serves">,
): Types.ProviderResource[] {
  return provider.serves?.length ? provider.serves : KIND_SERVES[provider.kind];
}

/** The largest filesystem poll interval the server takes, in seconds
 * (100 years): larger ones would put the poller's interval
 * arithmetic out of range. */
export const MAX_POLL_INTERVAL_SECS = 3_153_600_000;

/** The validation error of a poll interval input (a number, or the
 * NumberInput's string), `null` when it is fine. Empty falls back to
 * the server default. */
export function pollIntervalError(value: string | number): string | null {
  if (value === "") return null;
  const secs = Number(value);
  if (!Number.isInteger(secs) || secs < 0) {
    return "Poll interval must be a whole number of seconds, 0 or more.";
  }
  if (secs > MAX_POLL_INTERVAL_SECS) {
    return `Poll interval can be at most ${MAX_POLL_INTERVAL_SECS} seconds (100 years).`;
  }
  return null;
}

/** The validation error of a cache TTL input (a number, or the
 * NumberInput's string), `null` when it is fine. Empty falls back to
 * the server default. */
export function cacheTtlError(value: string | number): string | null {
  if (value === "") return null;
  const secs = Number(value);
  return !Number.isInteger(secs) || secs < 0
    ? "Cache TTL must be a whole number of seconds, 0 or more."
    : null;
}

/** Core's refusal of an `ssh://` Git endpoint (400), checked before
 * the userinfo rule as Core does: `ssh://git@host` is no credential
 * in the url, and the credential fields do not apply to ssh. */
function gitTransportError(endpoint: string): string | null {
  return endpoint.trim().toLowerCase().startsWith("ssh://")
    ? "'ssh://' endpoints are not supported on Git providers: syncs use the https transport. Use an https url (or, as an admin, a path on the Core host)."
    : null;
}

/** Core's refusal of a cleartext `http://` Git endpoint (400): the
 * token would go out as plaintext basic auth. The other kinds take
 * http, warned on ([providerHttpWarning]). */
function gitCleartextError(endpoint: string): string | null {
  return endpoint.trim().toLowerCase().startsWith("http://")
    ? "Cleartext 'http://' endpoints are not supported on Git providers: the token would be sent unencrypted. Use https."
    : null;
}

/**
 * The validation error of a provider endpoint, by kind, as Core
 * refuses it (`ensure_kind_endpoint`): required on every kind, never
 * with url userinfo (the credential has its own field); a Cicada
 * endpoint is the remote Core's http(s) address (see
 * [cicadaEndpointError]); a Git endpoint is never `ssh://` nor
 * cleartext `http://`, and one that is not an https url names a
 * location on the Core host (git clones straight off it), an admin's
 * (`admin`, 403 for anyone else). `null` when Core takes it.
 */
export function endpointError(
  kind: Types.ProviderKind,
  endpoint: string,
  admin: boolean,
): string | null {
  switch (kind) {
    case Cicada:
      return cicadaEndpointError(endpoint);
    case Git:
      return endpoint.trim()
        ? (gitTransportError(endpoint) ??
            endpointUserinfoError(endpoint) ??
            gitCleartextError(endpoint) ??
            localEndpointError(endpoint, admin))
        : "Endpoint cannot be empty";
    case Vault:
      return endpoint.trim()
        ? endpointUserinfoError(endpoint)
        : "Vault address is required for Vault providers";
    case Barbican:
      return endpoint.trim()
        ? endpointUserinfoError(endpoint)
        : "Endpoint is required for Barbican providers";
    case OvhKms:
      return endpoint.trim()
        ? endpointUserinfoError(endpoint)
        : "Endpoint is required for OVH KMS providers";
  }
}

/** What travels to a provider of the kind, as its http warning names
 * it: the key material of the keys on it, the secret values its
 * mappings resolve, the file contents its filesystems sync. */
function fetched(kind: Types.ProviderKind): string {
  const parts = KIND_SERVES[kind].map((resource) =>
    resource === EncryptionKeys
      ? "the key material"
      : resource === Secrets
        ? "the secret values"
        : "the file contents",
  );
  return parts.length > 1
    ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`
    : parts[0];
}

/** The warning for a provider over plain http (allowed, for
 * in-cluster setups, on every kind but Git, whose http endpoint the
 * server refuses): what travels unencrypted, the credential and what
 * the kind serves (a Barbican provider's Keystone auth endpoint, an
 * OVH KMS service account's token endpoint: the credential). `null`
 * when neither endpoint is http. The Cicada kind words it per auth
 * mode (`auth`, see [httpEndpointWarning]). */
export function providerHttpWarning(
  kind: Types.ProviderKind,
  endpoint: string | null | undefined,
  authEndpoint?: string | null,
  auth: ProviderAuth = "ApiKey",
): string | null {
  if (kind === Cicada) return httpEndpointWarning(endpoint, auth);
  if (kind === Git) return null;
  const http = (url: string | null | undefined) =>
    !!url?.trim().toLowerCase().startsWith("http://");
  if (http(endpoint)) {
    return `Plain http: the credential and ${fetched(kind)} travel unencrypted, and responses can be forged. Use https.`;
  }
  if (http(authEndpoint)) {
    return "Plain http auth endpoint: the credential travels unencrypted, and responses can be forged. Use https.";
  }
  return null;
}

/** Why the connection and credential inputs of a provider encryption
 * keys live on (archived ones included) are disabled without
 * `encryption_key:custody` on each of them (the server answers 403):
 * every load of those keys goes through its endpoint, which anyone
 * else could point at a server capturing them. Renaming the
 * provider, its cache and poll intervals, and moving its stored
 * credential to another bootstrap key take `provider:update`
 * alone. */
export const KEYS_LIVE_ON_CUSTODY =
  "Changing it takes encryption_key:custody on every key living on this provider (archived ones included): every load of them goes through its endpoint.";

/** Whether encryption keys live on the provider, as the lists show
 * them: an active key on it (`active`: the provider filtered
 * listing), or an archived one (the archive listing). */
export function keysLiveOn(
  provider: Types.ProviderRecord,
  active: Types.EncryptionKeyEntity[] | undefined,
  archived: Types.EncryptionKeyEntity[] | undefined,
): boolean {
  return (
    !!active?.some((key) => key.provider === provider.id) ||
    !!archived?.some((key) => key.provider === provider.id)
  );
}

/** The provider page's config draft: the record plus the write-only
 * inputs UpdateProvider takes, and the page's own switches. */
export type ProviderConfig = Types.ProviderRecord & {
  /** A new inline credential to store (never returned by the API). */
  credential: string;
  /** OVH KMS only: a new mTLS access certificate PEM to store. */
  certificate: string;
  /** OVH KMS only: the private key PEM for `certificate`. */
  certificate_key: string;
  /** Git only: drop the credential entirely (public repositories). */
  clear_credential: boolean;
  /** Page only: send the stored credential file paths again, which
   * an endpoint change needs (see [endpointReentry]). */
  resend_credential_files: boolean;
  /** Page only (Cicada): the auth mode, stored as whether
   * `credential_id` is set (see [planCicadaAuth]). */
  auth_mode: AuthMode;
};

/** What saving a provider's config draft sends, in order: `update`,
 * `moveKey`. */
export type ProviderSave = {
  /** Why the draft cannot be saved as is (nothing is sent). */
  error?: string;
  /** Whether an endpoint (or Cicada credential id) change needs the
   * credential again, and whether the draft carries it. */
  reentry: EndpointReentry;
  /** The UpdateProvider request, when there is anything to update. */
  update?: Types.UpdateProvider;
  /** The bootstrap key to move the stored credential onto, when only
   * the key changed. */
  moveKey?: Types.UpdateProviderEncryptionKey;
  /** What an endpoint change entering credential file paths still
   * leaves behind: the stored paths neither set nor cleared (see
   * [missingPathsMessage]). Only when there are any. */
  missingPaths?: ProviderPathField[];
};

/** Why a save mixing inline credential material with credential file
 * paths is refused. */
export const PROVIDER_CREDENTIAL_CONFLICT =
  "Set either a new inline credential or credential file paths, not both.";

/** Why a save clearing the credential next to a new one is refused. */
export const CLEAR_CREDENTIAL_CONFLICT =
  "Clear the credential, or set a new one (inline, or a credential file path), not both.";

/** Why a Barbican provider's Keystone auth endpoint cannot be blanked
 * (the server's 400, "Barbican kind requires 'auth_endpoint'"), the
 * create form's words. */
export const BARBICAN_AUTH_ENDPOINT_REQUIRED =
  "Keystone auth endpoint is required for Barbican providers";

/** Why clearing the credential is refused on any kind but Git (the
 * server's 400): every other kind needs a credential or a workload
 * identity. */
export const CLEAR_CREDENTIAL_GIT_ONLY =
  "Only a Git provider can drop its credential (public repositories): a provider of any other kind always needs a credential or a workload identity. Set a new one instead of clearing it.";

/** The credential file paths of a provider (the certificate paths
 * are OVH KMS only). */
const FILE_FIELDS = [
  "token_path",
  "certificate_path",
  "certificate_key_path",
] as const;

/** The paths on the Core host a provider authenticates with: its
 * credential file paths, or its workload identity token file. */
const PATH_FIELDS = [...FILE_FIELDS, "jwt_path"] as const;

/** A provider credential file path field, or the identity token file
 * path. */
export type ProviderPathField = (typeof PATH_FIELDS)[number];

/** The page labels of the file path fields. The certificate paths
 * are OVH KMS only, and so is a file re-entry leaving a path behind
 * (another kind stores just `token_path`, which its re-entry sets):
 * the OVH KMS labels. */
const PATH_LABELS: Record<ProviderPathField, string> = {
  token_path: "Token File Path",
  certificate_path: "Certificate File Path",
  certificate_key_path: "Certificate Key File Path",
  jwt_path: "Workload Identity Token File Path",
};

/** Why an endpoint change entering credential file paths is refused
 * while it leaves stored paths behind (`missing`, see
 * [planProviderSave]): the path fields to set or clear too, with
 * their stored values. */
export function missingPathsMessage(
  provider: Types.ProviderRecord,
  missing: ProviderPathField[],
): string {
  const named = missing.map(
    (field) => `the ${PATH_LABELS[field]} (${provider[field]})`,
  );
  const list =
    named.length > 1
      ? `${named.slice(0, -1).join(", ")} and ${named[named.length - 1]}`
      : named[0];
  return `Changing the endpoint needs every stored credential file path again (none is left behind for the new endpoint): set or clear ${list} too.`;
}

/** Whether the provider holds something Core sends to its endpoints:
 * a credential, inline or in files on the Core host, or its workload
 * identity token (read from a file on the Core host). A Git provider
 * for public repositories holds none. */
export function providerHoldsCredential(
  provider: Types.ProviderRecord,
): boolean {
  return (
    provider.credential_set || PATH_FIELDS.some((field) => !!provider[field])
  );
}

/**
 * Translate the config draft into the update requests: new inline
 * credential material (with its bootstrap key), file paths, or (Git)
 * clearing the credential, only one of them. A file path blanked
 * while the provider holds one is sent as `""`, the api's clear;
 * untouched paths are left out. A bootstrap key change without new
 * material moves the stored credential to that key, its own request.
 *
 * Changing the endpoint (or a Barbican provider's Keystone auth
 * endpoint, an OVH KMS service account's token endpoint) of a
 * provider holding a credential needs it again (see
 * [endpointReentry]): a complete inline credential (OVH KMS: a token
 * and / or a certificate), or the token / certificate file path,
 * resent (`resend_credential_files`) or new. As on the server, file
 * paths count only when every stored path is set or cleared too,
 * none left behind for the new endpoint (else `missingPaths` names
 * them). The OVH KMS inline parts left empty then go as `""`: the
 * server would otherwise keep the stored part next to the new one,
 * and send it to the new endpoint. On a Git provider, clearing the
 * credential in the same request does too, as on the server:
 * nothing stored is left to reach the new endpoint, and the one
 * request applies (or is refused) as a whole. A provider holding no
 * credential (a Git provider for public repositories) moves freely.
 * Endpoints compare trimmed and without trailing slashes, as the
 * server stores them; a Git endpoint that is not an https url is an
 * admin's (`admin`), and a Barbican provider's Keystone
 * endpoint cannot be blanked. New inline material goes with the
 * bootstrap key picked, if any: without one the server seals it under
 * the provider's current key, else the default key.
 *
 * A workload identity (`jwt_path`, see [planIdentity]) replaces the
 * credential: a new token file path is exclusive with inline
 * material and file paths, a credential sent while the provider is
 * on one clears it along (`jwt_path: ""`), clearing it needs a
 * credential, and an endpoint change needs the path again (new, or
 * resent like a file path). Setting or changing it takes an admin.
 * A Vault provider's identity needs its role, a Barbican provider's
 * its federation idp and project.
 *
 * A Cicada provider's auth follows the draft's `auth_mode` (see
 * [planCicadaAuth]): changing its `credential_id` (another remote
 * api key, or the auth mode) needs the credential again the same
 * way, an inline credential must match the mode, and the endpoint
 * is the remote Core's address (see [cicadaEndpointError]). An OVH
 * KMS provider's `credential_id` is a service account's client id,
 * whose credential is the client secret: never next to an mTLS
 * certificate (a client id set on a provider storing an inline
 * credential clears the stored certificate along, which Core would
 * otherwise keep next to the client secret and refuse), and the only
 * case for a token endpoint (cleared along with the client id).
 */
export function planProviderSave(
  provider: Types.ProviderRecord,
  draft: Partial<ProviderConfig>,
  admin = true,
): ProviderSave {
  const {
    credential,
    certificate,
    certificate_key,
    encryption_key,
    token_path,
    certificate_path,
    certificate_key_path,
    jwt_path,
    clear_credential,
    resend_credential_files,
    auth_mode,
    ...rest
  } = draft;
  const kind = provider.kind;
  const ovh = kind === OvhKms;
  const vault = kind === Vault;
  const barbican = kind === Barbican;
  const git = kind === Git;
  const holdsCredential = providerHoldsCredential(provider);
  const storedFiles = FILE_FIELDS.some((field) => !!provider[field]);
  const { auth, credentialIdChanged, changed, resend } = planConnection({
    rest,
    stored: provider,
    cicada: kind === Cicada,
    authMode: auth_mode,
    // The credential goes to a Barbican provider's Keystone endpoint,
    // and a service account's client secret to its token endpoint.
    authEndpoint: barbican || ovh,
    trailingSlash: true,
    holdsCredential,
    resendFiles: resend_credential_files,
  });
  const inline = !!(credential || certificate || certificate_key);
  const clearing = !!clear_credential;
  // A blank input clears (`""`, as the server trims it), when there
  // is a stored path to clear.
  const pathValue = (
    value: string | null | undefined,
    stored: string | null | undefined,
  ) =>
    value?.trim()
      ? value
      : value === undefined && resend && stored
        ? stored
        : value !== undefined && value !== null && stored
          ? ""
          : undefined;
  const filePaths = {
    token_path: pathValue(token_path, provider.token_path),
    certificate_path: pathValue(certificate_path, provider.certificate_path),
    certificate_key_path: pathValue(
      certificate_key_path,
      provider.certificate_key_path,
    ),
  };
  const files = !!(
    token_path ||
    certificate_path ||
    certificate_key_path ||
    (resend && storedFiles)
  );
  // A complete credential by itself: a certificate key alone is not
  // one (the server refuses it without its certificate).
  const inlineComplete = ovh ? !!(credential || certificate) : !!credential;
  // Files enter the credential by a token or certificate path, and
  // only with every stored path set or cleared alongside: one left
  // out would still be read and sent to the new endpoint.
  const filesEntered = !!(filePaths.token_path || filePaths.certificate_path);
  const identity = planIdentity({
    stored: provider.jwt_path,
    draft: jwt_path,
    credentialSent: inline || files || clearing,
    resend,
    admin,
  });
  const paths = { ...filePaths, jwt_path: identity.jwt_path };
  const missing = filesEntered
    ? PATH_FIELDS.filter(
        (field) => !!provider[field] && paths[field] === undefined,
      )
    : [];
  const reentry = endpointReentry({
    changed,
    holdsCredential,
    resent:
      inlineComplete ||
      (filesEntered && !missing.length) ||
      !!identity.jwt_path ||
      clearing,
    credentialIdChanged,
  });
  if (inline && files) {
    return { error: PROVIDER_CREDENTIAL_CONFLICT, reentry };
  }
  if (clearing && (inline || files)) {
    return { error: CLEAR_CREDENTIAL_CONFLICT, reentry };
  }
  if (clearing && !git) return { error: CLEAR_CREDENTIAL_GIT_ONLY, reentry };
  if (identity.error) return { error: identity.error, reentry };
  // An empty endpoint is no change.
  const endpoint = normalizeEndpoint(rest.endpoint, true);
  const invalid = connectionError({
    fieldError:
      (endpoint !== undefined && endpointError(kind, endpoint, admin)) ||
      (barbican &&
        rest.auth_endpoint !== undefined &&
        !rest.auth_endpoint?.trim() &&
        BARBICAN_AUTH_ENDPOINT_REQUIRED) ||
      endpointUserinfoError(rest.auth_endpoint) ||
      vaultSettingsError(rest) ||
      (ovh && ovhServiceAccountError(provider, rest, draft)) ||
      (rest.poll_interval_secs !== undefined &&
        pollIntervalError(rest.poll_interval_secs)) ||
      (rest.cache_ttl_secs !== undefined &&
        cacheTtlError(rest.cache_ttl_secs)) ||
      (identity.on &&
        identityCompanionsMissing(
          vault ? "Vault" : barbican ? "Barbican" : undefined,
          provider,
          rest,
        )),
    auth,
    credential,
  });
  if (invalid) return { error: invalid, reentry };
  if (!reentry.satisfied) {
    return missing.length
      ? {
          error: missingPathsMessage(provider, missing),
          reentry,
          missingPaths: missing,
        }
      : { error: reentryError(reentry), reentry };
  }
  // Off the identity, its companions go nowhere (see
  // [dropIdentityCompanions]).
  if (!identity.on) dropIdentityCompanions(rest);
  const pathUpdate =
    !inline &&
    !clearing &&
    Object.values(filePaths).some((value) => value !== undefined);
  const identityUpdate =
    identity.jwt_path !== undefined ? { jwt_path: identity.jwt_path } : {};
  const serviceAccount = ovh
    ? ovhServiceAccountUpdate(provider, rest, {
        inline,
        certificate: !!certificate,
        pathUpdate,
      })
    : {};
  const sends =
    inline || pathUpdate || clearing || identity.jwt_path !== undefined;
  const moveKey = credentialMove(provider, encryption_key, sends);
  // Re-entered for a new endpoint: exactly what was entered.
  const cleared = (value: string | undefined) =>
    value || (reentry.required && ovh ? "" : undefined);
  const update =
    Object.keys(rest).length || sends || Object.keys(serviceAccount).length
      ? ({
          id: provider.id,
          ...rest,
          ...(inline
            ? {
                credential: cleared(credential),
                ...(ovh
                  ? {
                      certificate: cleared(certificate),
                      certificate_key: certificate_key || undefined,
                    }
                  : {}),
                encryption_key,
              }
            : {}),
          ...(pathUpdate ? filePaths : {}),
          ...(clearing ? { clear_credential: true } : {}),
          ...identityUpdate,
          ...serviceAccount,
        } as Types.UpdateProvider)
      : undefined;
  return { reentry, update, moveKey };
}

/** What an OVH KMS draft's service account login clears along, as
 * Core would otherwise refuse or keep it: a client id set (new, or
 * kept while a credential is entered) on a provider storing an
 * inline credential clears the stored certificate (`certificate:
 * ""`; Core keeps a part the request leaves alone, and refuses one
 * next to a client id), unless the request carries a certificate
 * (refused before) or switches to files (which clears the stored
 * credential anyway). A client id cleared drops the stored token
 * endpoint it belonged to (`auth_endpoint: ""`), unless the draft
 * sets one (refused before). */
function ovhServiceAccountUpdate(
  provider: Types.ProviderRecord,
  rest: { credential_id?: string; auth_endpoint?: string },
  {
    inline,
    certificate,
    pathUpdate,
  }: { inline: boolean; certificate: boolean; pathUpdate: boolean },
): Pick<Types.UpdateProvider, "certificate" | "auth_endpoint"> {
  const stored = provider.credential_id?.trim() ?? "";
  const drafted = rest.credential_id?.trim();
  const clientId = drafted ?? stored;
  const clientIdSet = !!drafted && drafted !== stored;
  const clientIdCleared = rest.credential_id !== undefined && !drafted;
  return {
    ...((clientIdSet || (inline && clientId)) &&
    provider.credential_set &&
    !certificate &&
    !pathUpdate
      ? { certificate: "" }
      : {}),
    ...(clientIdCleared &&
    !!provider.auth_endpoint &&
    rest.auth_endpoint === undefined
      ? { auth_endpoint: "" }
      : {}),
  };
}

/** Why an OVH KMS draft's service account login cannot be saved: a
 * token endpoint set without a client id (stored or set), or a
 * client id next to an mTLS certificate (stored as files, or
 * entered), in Core's words. `undefined` when it can (a stored token
 * endpoint goes along with a cleared client id: see
 * [ovhServiceAccountUpdate]). */
function ovhServiceAccountError(
  provider: Types.ProviderRecord,
  rest: { credential_id?: string; auth_endpoint?: string },
  draft: Partial<ProviderConfig>,
): string | undefined {
  const clientId = (rest.credential_id ?? provider.credential_id)?.trim();
  if (rest.auth_endpoint?.trim() && !clientId) {
    return OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID;
  }
  const certificate =
    draft.certificate?.trim() ||
    draft.certificate_key?.trim() ||
    (draft.certificate_path ?? provider.certificate_path)?.trim() ||
    (draft.certificate_key_path ?? provider.certificate_key_path)?.trim();
  return clientId && certificate ? OVH_CLIENT_ID_WITH_CERTIFICATE : undefined;
}

/** A key's load chain as the lists show it: the key, the provider
 * it loads through and that provider's bootstrap key, a Split key's
 * parts, and so on from each of those (the server's
 * `encryption_key_chain`). Every key on it must load for the key to
 * load. Rows the lists leave out (archived ones, keys and providers
 * the client does not list) end the walk there. */
export function keyLoadChain(
  key: Types.EncryptionKeyEntity | undefined,
  keys: Types.EncryptionKeyEntity[] | undefined,
  providers: Types.ProviderRecord[] | undefined,
): { keys: Set<string>; providers: Set<string> } {
  const chain = { keys: new Set<string>(), providers: new Set<string>() };
  // Breadth first: a Split key branches into its parts.
  const pending = key ? [key] : [];
  for (let at = 0; at < pending.length; at++) {
    const next = pending[at];
    // The server refuses loops; the sets stop a walk regardless.
    if (chain.keys.has(next.id)) continue;
    chain.keys.add(next.id);
    const edges = [...(next.parts ?? [])];
    const providerId = next.provider;
    if (providerId && !chain.providers.has(providerId)) {
      chain.providers.add(providerId);
      const bootstrap = providers?.find(
        (provider) => provider.id === providerId,
      )?.encryption_key;
      if (bootstrap) edges.push(bootstrap);
    }
    for (const id of edges) {
      const listed = keys?.find((key) => key.id === id);
      if (listed) pending.push(listed);
    }
  }
  return chain;
}

/** The app key's load chain as the lists show it ([keyLoadChain]).
 * Only an admin changes the connection or credential of a provider
 * on it (403 otherwise).
 *
 * The server guards more than the lists show: the chains of keys a
 * login provider's client secret still rests under, and archived
 * rows (left out of the lists). Those only show as its 403. */
export function appKeyLoadChain(
  keys: Types.EncryptionKeyEntity[] | undefined,
  providers: Types.ProviderRecord[] | undefined,
): {
  appKey?: Types.EncryptionKeyEntity;
  keys: Set<string>;
  providers: Set<string>;
} {
  const appKey = keys?.find((key) => key.app);
  return { appKey, ...keyLoadChain(appKey, keys, providers) };
}
