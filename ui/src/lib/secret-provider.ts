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

/** The secret provider page's config draft: the record plus the
 * write-only fields UpdateSecretProvider takes. */
export type SecretProviderConfig = Types.SecretProviderRecord & {
  /** A new inline credential to store (never returned by the API). */
  credential: string;
  /** Page only: send the stored credential file path again, which
   * an endpoint change needs (see [endpointReentry]). */
  resend_credential_files: boolean;
  /** Page only (Cicada): the auth mode, stored as whether
   * `credential_id` is set (see [planCicadaAuth]). */
  auth_mode: AuthMode;
};

/** What saving a secret provider's config draft sends. */
export type SecretProviderSave = {
  /** Why the draft cannot be saved as is (nothing is sent). */
  error?: string;
  /** Whether an endpoint (or Cicada credential id) change needs
   * the credential again, and whether the draft carries it. */
  reentry: EndpointReentry;
  /** The UpdateSecretProvider request, when there is anything to
   * update. */
  update?: Types.UpdateSecretProvider;
  /** The encryption key to move the stored credential onto, when
   * only the key changed. */
  moveKey?: Types.UpdateSecretProviderEncryptionKey;
};

/** Whether the provider stores a credential Core sends to its
 * endpoints: inline, or a file on the Core host. */
export function secretProviderHoldsCredential(
  provider: Types.SecretProviderRecord,
): boolean {
  return provider.credential_set || !!provider.token_path;
}

/** Translate the config draft into the update requests: a new
 * credential (with its key) or a token path, never both. An
 * encryption key change without a new credential moves the stored
 * credential to that key, its own request. Changing the endpoint
 * (or a Barbican provider's Keystone auth endpoint) of a provider
 * holding a credential needs it again: a new credential, or the
 * token path, resent (`resend_credential_files`) or new.
 *
 * A Cicada provider's auth follows the draft's `auth_mode` (see
 * [planCicadaAuth]): changing its `credential_id` (another remote
 * api key, or the auth mode) needs the credential again the same
 * way, an inline credential must match the mode, and the endpoint
 * is the remote Core's address (see [cicadaEndpointError]). */
export function planSecretProviderSave(
  provider: Types.SecretProviderRecord,
  draft: Partial<SecretProviderConfig>,
): SecretProviderSave {
  const {
    credential,
    encryption_key,
    token_path: draftTokenPath,
    resend_credential_files,
    auth_mode,
    ...rest
  } = draft;
  const cicada = provider.kind === Types.SecretProviderKind.Cicada;
  const auth = cicada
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
    (provider.kind === Types.SecretProviderKind.Barbican &&
      endpointChanged(rest.auth_endpoint, provider.auth_endpoint));
  const holdsCredential = secretProviderHoldsCredential(provider);
  // Only while the credential is needed again: the switch shows then.
  const resend =
    !!resend_credential_files &&
    ((changed && holdsCredential) || credentialIdChanged);
  const token_path =
    draftTokenPath || (resend ? provider.token_path : undefined) || undefined;
  const reentry = endpointReentry({
    changed,
    holdsCredential,
    resent: !!credential || !!token_path,
    credentialIdChanged,
  });
  if (credential && token_path) {
    return {
      error: "Set either a new credential or a credential file path, not both.",
      reentry,
    };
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
    return {
      error: reentry.credentialIdChanged
        ? CREDENTIAL_ID_REENTRY_ERROR
        : ENDPOINT_REENTRY_ERROR,
      reentry,
    };
  }
  const moveKey =
    !credential &&
    !token_path &&
    provider.credential_set &&
    encryption_key !== undefined
      ? { id: provider.id, encryption_key }
      : undefined;
  const update =
    Object.keys(rest).length || credential || token_path
      ? ({
          id: provider.id,
          ...rest,
          ...(credential ? { credential, encryption_key } : {}),
          ...(token_path ? { token_path } : {}),
        } as Types.UpdateSecretProvider)
      : undefined;
  return { reentry, update, moveKey };
}
