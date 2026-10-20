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

/** Whether the provider holds something Core sends to its
 * endpoints: a credential, inline or in a file on the Core host, or
 * its workload identity token (read from a file on the Core host). */
export function secretProviderHoldsCredential(
  provider: Types.SecretProviderRecord,
): boolean {
  return (
    provider.credential_set || !!provider.token_path || !!provider.jwt_path
  );
}

/** Translate the config draft into the update requests: a new
 * credential (with its key) or a token path, never both. An
 * encryption key change without a new credential moves the stored
 * credential to that key, its own request. Changing the endpoint
 * (or a Barbican provider's Keystone auth endpoint) of a provider
 * holding a credential needs it again: a new credential, or the
 * token path, resent (`resend_credential_files`) or new.
 *
 * A workload identity (`jwt_path`, see [planIdentity]) replaces the
 * credential: a new token file path is exclusive with a credential
 * and a token path, a credential sent while the provider is on one
 * clears it along (`jwt_path: ""`), clearing it needs a credential,
 * and an endpoint change needs the path again (new, or resent like
 * the token path). Setting or changing it takes a super admin
 * (`superAdmin`). A Vault provider's identity needs its role, a
 * Barbican provider's its federation idp and project.
 *
 * A Cicada provider's auth follows the draft's `auth_mode` (see
 * [planCicadaAuth]): changing its `credential_id` (another remote
 * api key, or the auth mode) needs the credential again the same
 * way, an inline credential must match the mode, and the endpoint
 * is the remote Core's address (see [cicadaEndpointError]). */
export function planSecretProviderSave(
  provider: Types.SecretProviderRecord,
  draft: Partial<SecretProviderConfig>,
  superAdmin = true,
): SecretProviderSave {
  const {
    credential,
    encryption_key,
    token_path: draftTokenPath,
    jwt_path,
    resend_credential_files,
    auth_mode,
    ...rest
  } = draft;
  const vault = provider.kind === Types.SecretProviderKind.Vault;
  const barbican = provider.kind === Types.SecretProviderKind.Barbican;
  const holdsCredential = secretProviderHoldsCredential(provider);
  const { auth, credentialIdChanged, changed, resend } = planConnection({
    rest,
    stored: provider,
    cicada: provider.kind === Types.SecretProviderKind.Cicada,
    authMode: auth_mode,
    authEndpoint: barbican,
    holdsCredential,
    resendFiles: resend_credential_files,
  });
  const token_path =
    draftTokenPath || (resend ? provider.token_path : undefined) || undefined;
  const identity = planIdentity({
    stored: provider.jwt_path,
    draft: jwt_path,
    credentialSent: !!credential || !!token_path,
    resend,
    superAdmin,
  });
  const reentry = endpointReentry({
    changed,
    holdsCredential,
    resent: !!credential || !!token_path || !!identity.jwt_path,
    credentialIdChanged,
  });
  if (credential && token_path) {
    return {
      error: "Set either a new credential or a credential file path, not both.",
      reentry,
    };
  }
  if (identity.error) return { error: identity.error, reentry };
  // An empty endpoint is no change.
  const endpoint = normalizeEndpoint(rest.endpoint);
  const error =
    connectionError({
      fieldError:
        (auth && endpoint !== undefined && cicadaEndpointError(endpoint)) ||
        endpointUserinfoError(endpoint) ||
        endpointUserinfoError(rest.auth_endpoint) ||
        vaultSettingsError(rest) ||
        (identity.on &&
          identityCompanionsMissing(
            vault ? "Vault" : barbican ? "Barbican" : undefined,
            provider,
            rest,
          )),
      auth,
      credential,
    }) || reentryError(reentry);
  if (error) return { error, reentry };
  // Off the identity, its companions go nowhere (see
  // [dropIdentityCompanions]).
  if (!identity.on) dropIdentityCompanions(rest);
  const sends = !!credential || !!token_path || identity.jwt_path !== undefined;
  const moveKey = credentialMove(provider, encryption_key, sends);
  const update =
    Object.keys(rest).length || sends
      ? ({
          id: provider.id,
          ...rest,
          ...(credential ? { credential, encryption_key } : {}),
          ...(token_path ? { token_path } : {}),
          ...(identity.jwt_path !== undefined
            ? { jwt_path: identity.jwt_path }
            : {}),
        } as Types.UpdateSecretProvider)
      : undefined;
  return { reentry, update, moveKey };
}
