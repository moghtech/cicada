import { Types } from "cicada_client";
import {
  ENDPOINT_REENTRY_ERROR,
  endpointChanged,
  endpointReentry,
  type EndpointReentry,
} from "@/lib/endpoint-reentry";

/** The secret provider page's config draft: the record plus the
 * write-only fields UpdateSecretProvider takes. */
export type SecretProviderConfig = Types.SecretProviderRecord & {
  /** A new inline credential to store (never returned by the API). */
  credential: string;
  /** Page only: send the stored credential file path again, which
   * an endpoint change needs (see [endpointReentry]). */
  resend_credential_files: boolean;
};

/** What saving a secret provider's config draft sends. */
export type SecretProviderSave = {
  /** Why the draft cannot be saved as is (nothing is sent). */
  error?: string;
  /** Whether an endpoint change needs the credential again, and
   * whether the draft carries it. */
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
 * token path, resent (`resend_credential_files`) or new. */
export function planSecretProviderSave(
  provider: Types.SecretProviderRecord,
  draft: Partial<SecretProviderConfig>,
): SecretProviderSave {
  const {
    credential,
    encryption_key,
    token_path: draftTokenPath,
    resend_credential_files,
    ...rest
  } = draft;
  const changed =
    endpointChanged(rest.endpoint, provider.endpoint) ||
    (provider.kind === Types.SecretProviderKind.Barbican &&
      endpointChanged(rest.auth_endpoint, provider.auth_endpoint));
  const holdsCredential = secretProviderHoldsCredential(provider);
  // Only while an endpoint changes: the switch shows then.
  const resend = !!resend_credential_files && changed && holdsCredential;
  const token_path =
    draftTokenPath || (resend ? provider.token_path : undefined) || undefined;
  const reentry = endpointReentry({
    changed,
    holdsCredential,
    resent: !!credential || !!token_path,
  });
  if (credential && token_path) {
    return {
      error: "Set either a new credential or a credential file path, not both.",
      reentry,
    };
  }
  if (!reentry.satisfied) {
    return { error: ENDPOINT_REENTRY_ERROR, reentry };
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
