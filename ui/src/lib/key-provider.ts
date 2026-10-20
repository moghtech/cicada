import { Types } from "cicada_client";
import {
  endpointReentry,
  endpointUserinfoError,
  normalizeEndpoint,
  type EndpointReentry,
} from "@/lib/endpoint-reentry";
import { cicadaEndpointError } from "@/lib/cicada";
import {
  connectionError,
  credentialMove,
  dropIdentityCompanions,
  identityCompanionsMissing,
  planConnection,
  planIdentity,
  reentryError,
} from "@/lib/provider-save";
import type { AuthMode } from "@/lib/kind-modules";
import { vaultSettingsError } from "@/lib/vault";
import {
  OVH_CLIENT_ID_WITH_CERTIFICATE,
  OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID,
} from "@/lib/ovh-kms";

/** The warning for an OvhKms / Barbican / Vault key provider over
 * plain http (allowed, for in-cluster setups): what travels
 * unencrypted, the KMS credential and the key material (a Barbican
 * provider's Keystone auth endpoint: the credential). `null` when
 * neither endpoint is http. The Cicada kind has its own, per auth
 * mode ([httpEndpointWarning](./cicada.ts)). */
export function kmsHttpWarning(
  endpoint: string | null | undefined,
  authEndpoint?: string | null,
): string | null {
  const http = (url: string | null | undefined) =>
    !!url?.trim().toLowerCase().startsWith("http://");
  if (http(endpoint)) {
    return "Plain http: the KMS credential and the key material travel unencrypted, and responses can be forged. Use https.";
  }
  if (http(authEndpoint)) {
    return "Plain http auth endpoint: the KMS credential travels unencrypted, and responses can be forged. Use https.";
  }
  return null;
}

/** Why moving an External key onto another key provider is
 * disabled for anyone but a super admin (the server answers 403):
 * every load of the key goes through its provider, which is handed
 * the key's location on the KMS (or its wrapped material). */
export const PROVIDER_MOVE_SUPER_ADMIN =
  "Only a super admin can move a key to another provider: every load of the key goes through its provider, which is handed the key's location on the KMS (or its wrapped material).";

/** Why the connection and credential inputs of a key provider
 * encryption keys live on (archived ones included) are disabled
 * for anyone but a super admin (the server answers 403): every load
 * of those keys goes through its endpoint, which a plain admin could
 * otherwise point at a server capturing them. Renaming the provider
 * and moving its stored credential to another bootstrap key stay
 * any admin's. */
export const KEYS_LIVE_ON_SUPER_ADMIN =
  "Only a super admin can change it: encryption keys live on this provider (archived ones included), and every load of them goes through its endpoint.";

/** Whether encryption keys live on the provider, as the lists show
 * them: an active key on it (`active`: the provider filtered
 * listing), or an archived one (the archive listing). */
export function keysLiveOn(
  provider: Types.KeyProviderRecord,
  active: Types.EncryptionKeyEntity[] | undefined,
  archived: Types.EncryptionKeyEntity[] | undefined,
): boolean {
  return (
    !!active?.some((key) => key.provider === provider.id) ||
    !!archived?.some((key) => key.provider === provider.id)
  );
}

/** The key provider page's config draft: the record plus the
 * write-only inline credential inputs. */
export type ProviderConfig = Types.KeyProviderRecord & {
  /** A new inline credential to store (never returned by the API). */
  credential: string;
  /** OVH KMS only: a new mTLS access certificate PEM to store. */
  certificate: string;
  /** OVH KMS only: the private key PEM for `certificate`. */
  certificate_key: string;
  /** Page only: send the stored credential file paths again, which
   * an endpoint change needs (see [endpointReentry]). */
  resend_credential_files: boolean;
  /** Page only (Cicada): the auth mode, stored as whether
   * `credential_id` is set (see [planCicadaAuth]). */
  auth_mode: AuthMode;
};

/** What saving a key provider's config draft sends. */
export type KeyProviderSave = {
  /** Why the draft cannot be saved as is (nothing is sent). */
  error?: string;
  /** Whether an endpoint change needs the credential again, and
   * whether the draft carries it. */
  reentry: EndpointReentry;
  /** The UpdateKeyProvider request, when there is anything to
   * update. */
  update?: Types.UpdateKeyProvider;
  /** The bootstrap key to move the stored credential onto, when
   * only the key changed. */
  moveKey?: Types.UpdateKeyProviderEncryptionKey;
  /** What an endpoint change entering credential file paths still
   * leaves behind: the stored paths neither set nor cleared (see
   * [missingPathsMessage]). Only when there are any. */
  missingPaths?: KeyProviderPathField[];
};

/** Why a save mixing inline credential material with credential
 * file paths is refused. */
export const KEY_PROVIDER_CREDENTIAL_CONFLICT =
  "Set either a new inline credential or credential file paths, not both.";

/** The credential file paths of a key provider. */
const FILE_FIELDS = [
  "token_path",
  "certificate_path",
  "certificate_key_path",
] as const;

/** The paths on the Core host a key provider authenticates with:
 * its credential file paths, or its workload identity token file. */
const PATH_FIELDS = [...FILE_FIELDS, "jwt_path"] as const;

/** A key provider credential file path field. */
export type KeyProviderPathField = (typeof PATH_FIELDS)[number];

/** The page labels of the file path fields. The certificate paths
 * are OVH KMS only, and so is a file re-entry leaving a path
 * behind (another kind stores just `token_path`, which its
 * re-entry sets): the OVH KMS labels. */
const PATH_LABELS: Record<KeyProviderPathField, string> = {
  token_path: "Token File Path",
  certificate_path: "Certificate File Path",
  certificate_key_path: "Certificate Key File Path",
  jwt_path: "Workload Identity Token File Path",
};

/** Why an endpoint change entering credential file paths is
 * refused while it leaves stored paths behind (`missing`, see
 * [planKeyProviderSave]): the path fields to set or clear too,
 * with their stored values. */
export function missingPathsMessage(
  provider: Types.KeyProviderRecord,
  missing: KeyProviderPathField[],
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

/** Whether the provider holds something Core sends to its
 * endpoints: a credential, inline or in files on the Core host, or
 * its workload identity token (read from a file on the Core host). */
export function keyProviderHoldsCredential(
  provider: Types.KeyProviderRecord,
): boolean {
  return (
    provider.credential_set || PATH_FIELDS.some((field) => !!provider[field])
  );
}

/** Translate the config draft into the update requests: new inline
 * credential material (with its bootstrap key) or file paths, never
 * both. A file path blanked while the provider holds one is sent as
 * `""`, the api's clear; untouched paths are left out. A bootstrap
 * key change without new material moves the stored credential to
 * that key, its own request.
 *
 * Changing the endpoint (or a Barbican provider's Keystone auth
 * endpoint, an OVH KMS service account's token endpoint) of a
 * provider holding a credential needs it again (see
 * [endpointReentry]): a complete inline credential (OVH KMS: a
 * token and / or a certificate), or the token / certificate file
 * path, resent (`resend_credential_files`) or new. As on the
 * server, file paths count only when every stored path is set or
 * cleared too, none left behind for the new endpoint (else
 * `missingPaths` names them). The OVH KMS inline parts left empty
 * then go as `""`: the server would otherwise keep the stored part
 * next to the new one, and send it to the new endpoint.
 *
 * A workload identity (`jwt_path`, see [planIdentity]) replaces the
 * credential: a new token file path is exclusive with inline
 * material and file paths, a credential sent while the provider is
 * on one clears it along (`jwt_path: ""`), clearing it needs a
 * credential, and an endpoint change needs the path again (new, or
 * resent like a file path). Setting or changing it takes a super
 * admin (`superAdmin`). A Vault provider's identity needs its role,
 * a Barbican provider's its federation idp and project.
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
 * case for a token endpoint (cleared along with the client id). */
export function planKeyProviderSave(
  provider: Types.KeyProviderRecord,
  draft: Partial<ProviderConfig>,
  superAdmin = true,
): KeyProviderSave {
  const {
    credential,
    certificate,
    certificate_key,
    encryption_key,
    token_path,
    certificate_path,
    certificate_key_path,
    jwt_path,
    resend_credential_files,
    auth_mode,
    ...rest
  } = draft;
  const ovh = provider.kind === Types.KeyProviderKind.OvhKms;
  const vault = provider.kind === Types.KeyProviderKind.Vault;
  const barbican = provider.kind === Types.KeyProviderKind.Barbican;
  const holdsCredential = keyProviderHoldsCredential(provider);
  const storedFiles = FILE_FIELDS.some((field) => !!provider[field]);
  const { auth, credentialIdChanged, changed, resend } = planConnection({
    rest,
    stored: provider,
    cicada: provider.kind === Types.KeyProviderKind.Cicada,
    authMode: auth_mode,
    // The credential goes to a Barbican provider's Keystone endpoint,
    // and a service account's client secret to its token endpoint.
    authEndpoint: barbican || ovh,
    holdsCredential,
    resendFiles: resend_credential_files,
  });
  const inline = !!(credential || certificate || certificate_key);
  // A blank input clears (`""`, as the server trims it), when
  // there is a stored path to clear.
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
  // A complete credential by itself: a certificate key alone is
  // not one (the server refuses it without its certificate).
  const inlineComplete = ovh ? !!(credential || certificate) : !!credential;
  // Files enter the credential by a token or certificate path, and
  // only with every stored path set or cleared alongside: one left
  // out would still be read and sent to the new endpoint.
  const filesEntered = !!(filePaths.token_path || filePaths.certificate_path);
  const identity = planIdentity({
    stored: provider.jwt_path,
    draft: jwt_path,
    credentialSent: inline || files,
    resend,
    superAdmin,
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
      !!identity.jwt_path,
    credentialIdChanged,
  });
  if (inline && files) {
    return { error: KEY_PROVIDER_CREDENTIAL_CONFLICT, reentry };
  }
  if (identity.error) return { error: identity.error, reentry };
  // An empty endpoint is no change.
  const endpoint = normalizeEndpoint(rest.endpoint);
  const invalid = connectionError({
    fieldError:
      (auth && endpoint !== undefined && cicadaEndpointError(endpoint)) ||
      endpointUserinfoError(endpoint) ||
      endpointUserinfoError(rest.auth_endpoint) ||
      vaultSettingsError(rest) ||
      (ovh && ovhServiceAccountError(provider, rest, draft)) ||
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
    !inline && Object.values(filePaths).some((value) => value !== undefined);
  const identityUpdate =
    identity.jwt_path !== undefined ? { jwt_path: identity.jwt_path } : {};
  const serviceAccount = ovh
    ? ovhServiceAccountUpdate(provider, rest, {
        inline,
        certificate: !!certificate,
        pathUpdate,
      })
    : {};
  const moveKey = credentialMove(
    provider,
    encryption_key,
    inline || pathUpdate || identity.jwt_path !== undefined,
  );
  // Re-entered for a new endpoint: exactly what was entered.
  const cleared = (value: string | undefined) =>
    value || (reentry.required && ovh ? "" : undefined);
  const update =
    Object.keys(rest).length ||
    inline ||
    pathUpdate ||
    identity.jwt_path !== undefined ||
    Object.keys(serviceAccount).length
      ? ({
          id: provider.id,
          ...rest,
          ...(inline
            ? {
                credential: cleared(credential),
                certificate: cleared(certificate),
                certificate_key: certificate_key || undefined,
                encryption_key,
              }
            : {}),
          ...(pathUpdate ? filePaths : {}),
          ...identityUpdate,
          ...serviceAccount,
        } as Types.UpdateKeyProvider)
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
  provider: Types.KeyProviderRecord,
  rest: { credential_id?: string; auth_endpoint?: string },
  {
    inline,
    certificate,
    pathUpdate,
  }: { inline: boolean; certificate: boolean; pathUpdate: boolean },
): Pick<Types.UpdateKeyProvider, "certificate" | "auth_endpoint"> {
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

/** Why an OVH KMS draft's service account login cannot be saved:
 * a token endpoint set without a client id (stored or set), or a
 * client id next to an mTLS certificate (stored as files, or
 * entered), in Core's words. `undefined` when it can (a stored token
 * endpoint goes along with a cleared client id: see
 * [ovhServiceAccountUpdate]). */
function ovhServiceAccountError(
  provider: Types.KeyProviderRecord,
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

/** The app key's load chain as the lists show it: the app key, the
 * key provider it loads through, that provider's bootstrap key,
 * and so on (the server's `encryption_key_chain` from the app key).
 * Only a super admin changes the connection or credential of a
 * provider on it (403 otherwise).
 *
 * The server guards more than the lists show: the chains of keys a
 * login provider's client secret still rests under, and archived
 * rows (left out of the lists). Those only show as its 403. */
export function appKeyLoadChain(
  keys: Types.EncryptionKeyEntity[] | undefined,
  providers: Types.KeyProviderRecord[] | undefined,
): {
  appKey?: Types.EncryptionKeyEntity;
  keys: Set<string>;
  providers: Set<string>;
} {
  const chain = { keys: new Set<string>(), providers: new Set<string>() };
  const appKey = keys?.find((key) => key.app);
  let key = appKey;
  // The server refuses loops; the sets stop a walk regardless.
  while (key && !chain.keys.has(key.id)) {
    chain.keys.add(key.id);
    const providerId = key.provider;
    if (!providerId || chain.providers.has(providerId)) break;
    chain.providers.add(providerId);
    const bootstrap = providers?.find(
      (provider) => provider.id === providerId,
    )?.encryption_key;
    key = bootstrap ? keys?.find((key) => key.id === bootstrap) : undefined;
  }
  return { appKey, ...chain };
}
