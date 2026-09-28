import { Types } from "cicada_client";
import {
  ENDPOINT_REENTRY_ERROR,
  endpointChanged,
  endpointReentry,
  normalizeEndpoint,
  type EndpointReentry,
} from "@/lib/endpoint-reentry";
import {
  CREDENTIAL_ID_REENTRY_ERROR,
  cicadaCredentialError,
  cicadaEndpointError,
  planCicadaAuth,
} from "@/lib/cicada";
import type { AuthMode } from "@/lib/kind-modules";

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
const PATH_FIELDS = [
  "token_path",
  "certificate_path",
  "certificate_key_path",
] as const;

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

/** Whether the provider stores a credential Core sends to its
 * endpoints: inline, or files on the Core host. */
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
 * endpoint) of a provider holding a credential needs it again (see
 * [endpointReentry]): a complete inline credential (OVH KMS: a
 * token and / or a certificate), or the token / certificate file
 * path, resent (`resend_credential_files`) or new. As on the
 * server, file paths count only when every stored path is set or
 * cleared too, none left behind for the new endpoint (else
 * `missingPaths` names them). The OVH KMS inline parts left empty
 * then go as `""`: the server would otherwise keep the stored part
 * next to the new one, and send it to the new endpoint.
 *
 * A Cicada provider's auth follows the draft's `auth_mode` (see
 * [planCicadaAuth]): changing its `credential_id` (another remote
 * api key, or the auth mode) needs the credential again the same
 * way, an inline credential must match the mode, and the endpoint
 * is the remote Core's address (see [cicadaEndpointError]). */
export function planKeyProviderSave(
  provider: Types.KeyProviderRecord,
  draft: Partial<ProviderConfig>,
): KeyProviderSave {
  const {
    credential,
    certificate,
    certificate_key,
    encryption_key,
    token_path,
    certificate_path,
    certificate_key_path,
    resend_credential_files,
    auth_mode,
    ...rest
  } = draft;
  const ovh = provider.kind === Types.KeyProviderKind.OvhKms;
  const auth =
    provider.kind === Types.KeyProviderKind.Cicada
      ? planCicadaAuth(provider.credential_id, auth_mode, rest.credential_id)
      : undefined;
  if (auth) {
    // Only Barbican takes an auth endpoint; the api key is the
    // plan's (`""` switches to signing key auth).
    delete rest.auth_endpoint;
    delete rest.credential_id;
    if (auth.credential_id !== undefined) {
      rest.credential_id = auth.credential_id;
    }
  }
  const credentialIdChanged = !!auth?.changed;
  const changed =
    endpointChanged(rest.endpoint, provider.endpoint) ||
    (provider.kind === Types.KeyProviderKind.Barbican &&
      endpointChanged(rest.auth_endpoint, provider.auth_endpoint));
  const holdsCredential = keyProviderHoldsCredential(provider);
  // Only while the credential is needed again: the switch shows then.
  const resend =
    !!resend_credential_files &&
    ((changed && holdsCredential) || credentialIdChanged);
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
  const paths = {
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
    resend
  );
  // A complete credential by itself: a certificate key alone is
  // not one (the server refuses it without its certificate).
  const inlineComplete = ovh ? !!(credential || certificate) : !!credential;
  // Files enter the credential by a token or certificate path, and
  // only with every stored path set or cleared alongside: one left
  // out would still be read and sent to the new endpoint.
  const filesEntered = !!(paths.token_path || paths.certificate_path);
  const missing = filesEntered
    ? PATH_FIELDS.filter(
        (field) => !!provider[field] && paths[field] === undefined,
      )
    : [];
  const reentry = endpointReentry({
    changed,
    holdsCredential,
    resent: inlineComplete || (filesEntered && !missing.length),
    credentialIdChanged,
  });
  if (inline && files) {
    return { error: KEY_PROVIDER_CREDENTIAL_CONFLICT, reentry };
  }
  // The server refuses these too (400); caught here, the draft
  // survives to be fixed. An empty endpoint is no change.
  const endpoint = normalizeEndpoint(rest.endpoint);
  const invalid =
    (auth && endpoint !== undefined && cicadaEndpointError(endpoint)) ||
    auth?.error ||
    (auth && credential && cicadaCredentialError(credential, auth.mode));
  if (invalid) return { error: invalid, reentry };
  if (!reentry.satisfied) {
    return missing.length
      ? {
          error: missingPathsMessage(provider, missing),
          reentry,
          missingPaths: missing,
        }
      : {
          error: reentry.credentialIdChanged
            ? CREDENTIAL_ID_REENTRY_ERROR
            : ENDPOINT_REENTRY_ERROR,
          reentry,
        };
  }
  const pathUpdate =
    !inline && Object.values(paths).some((value) => value !== undefined);
  const moveKey =
    !inline &&
    !pathUpdate &&
    provider.credential_set &&
    encryption_key !== undefined
      ? { id: provider.id, encryption_key }
      : undefined;
  // Re-entered for a new endpoint: exactly what was entered.
  const cleared = (value: string | undefined) =>
    value || (reentry.required && ovh ? "" : undefined);
  const update =
    Object.keys(rest).length || inline || pathUpdate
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
          ...(pathUpdate ? paths : {}),
        } as Types.UpdateKeyProvider)
      : undefined;
  return { reentry, update, moveKey };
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
