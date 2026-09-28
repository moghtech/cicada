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
  planCicadaAuth,
} from "@/lib/cicada";
import type { AuthMode } from "@/lib/kind-modules";
import { kindModule } from "@/kinds/filesystem-provider";

/** The largest filesystem provider poll interval the server takes,
 * in seconds (100 years): larger ones would put the poller's
 * interval arithmetic out of range. */
export const MAX_POLL_INTERVAL_SECS = 3_153_600_000;

/** The validation error of a poll interval input (a number, or
 * the NumberInput's string), `null` when it is fine. Empty falls
 * back to the server default. */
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

/** The filesystem provider page's config draft: the record plus
 * the write-only fields UpdateFilesystemProvider takes. */
export type FilesystemProviderConfig = Types.FilesystemProviderRecord & {
  /** A new inline credential to store (never returned by the API). */
  credential: string;
  /** Drop the credential entirely (git: public repositories). */
  clear_credential: boolean;
  /** Page only: send the stored token file path again, which an
   * endpoint change needs (see [endpointReentry]). */
  resend_credential_files: boolean;
  /** Page only (Cicada): the auth mode, stored as whether
   * `credential_id` is set (see [planCicadaAuth]). */
  auth_mode: AuthMode;
};

/** What saving a filesystem provider's config draft sends, in
 * order: `update`, `moveKey`. */
export type FilesystemProviderSave = {
  /** Why the draft cannot be saved as is (nothing is sent). */
  error?: string;
  /** Whether an endpoint (or Cicada credential id) change needs
   * the credential again, and whether the draft carries it. */
  reentry: EndpointReentry;
  /** The UpdateFilesystemProvider request, when there is anything
   * to update. */
  update?: Types.UpdateFilesystemProvider;
  /** The encryption key to move the stored token onto, when only
   * the key changed. */
  moveKey?: Types.UpdateFilesystemProviderEncryptionKey;
};

/** Whether the provider stores a credential Core sends to its
 * endpoint: an inline token, or a token file on the Core host. */
export function filesystemProviderHoldsCredential(
  provider: Types.FilesystemProviderRecord,
): boolean {
  return provider.credential_set || !!provider.token_path;
}

/** Translate the config draft into the update requests: a new
 * token (with its key), a token path, or clearing the credential,
 * only one of them. An encryption key change without a new token
 * moves the stored token to that key, its own request.
 *
 * Changing the endpoint of a provider holding a credential needs
 * it again (see [endpointReentry]): a new token, or the token path,
 * resent (`resend_credential_files`) or new. Clearing the
 * credential in the same request does too, as on the server:
 * nothing stored is left to reach the new endpoint, and the one
 * request applies (or is refused) as a whole. Local path endpoints
 * are a super admin's (`superAdmin`), on git providers only.
 *
 * A Cicada provider always holds a credential (no clearing), takes
 * an http(s) endpoint only (never a local path, see
 * [cicadaEndpointError]), and its auth follows the draft's
 * `auth_mode` (see [planCicadaAuth]): changing its `credential_id`
 * (another remote api key, or the auth mode) needs the credential
 * again like an endpoint change, and an inline credential must
 * match the mode. */
export function planFilesystemProviderSave(
  provider: Types.FilesystemProviderRecord,
  draft: Partial<FilesystemProviderConfig>,
  superAdmin: boolean,
): FilesystemProviderSave {
  const {
    credential,
    encryption_key,
    token_path: draftTokenPath,
    clear_credential,
    resend_credential_files,
    auth_mode,
    ...rest
  } = draft;
  const module = kindModule(provider.kind);
  const auth = module.auth
    ? planCicadaAuth(provider.credential_id, auth_mode, rest.credential_id)
    : undefined;
  if (auth) {
    // The api key is the plan's (`""` switches to signing key auth).
    delete rest.credential_id;
    if (auth.credential_id !== undefined) {
      rest.credential_id = auth.credential_id;
    }
  }
  const credentialIdChanged = !!auth?.changed;
  const changed = endpointChanged(rest.endpoint, provider.endpoint, true);
  const holdsCredential = filesystemProviderHoldsCredential(provider);
  // Only while the credential is needed again: the switch shows then.
  const resend =
    !!resend_credential_files &&
    ((changed && holdsCredential) || credentialIdChanged);
  const token_path =
    draftTokenPath || (resend ? provider.token_path : undefined) || undefined;
  const reentry = endpointReentry({
    changed,
    holdsCredential,
    resent: !!credential || !!token_path || !!clear_credential,
    credentialIdChanged,
  });
  if ([credential, token_path, clear_credential].filter(Boolean).length > 1) {
    return {
      error:
        "Set a new token, a token file path, or clear the credential, not more than one.",
      reentry,
    };
  }
  if (clear_credential && auth) {
    return {
      error:
        "A Cicada provider always needs a credential: set a new one instead of clearing it.",
      reentry,
    };
  }
  // The server refuses these too (400 / 403); caught here, the
  // draft survives to be fixed. An empty endpoint is no change.
  const endpoint = normalizeEndpoint(rest.endpoint, true);
  const invalid =
    (endpoint !== undefined && module.endpointError(endpoint, superAdmin)) ||
    (rest.poll_interval_secs !== undefined &&
      pollIntervalError(rest.poll_interval_secs)) ||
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
    !clear_credential &&
    provider.credential_set &&
    encryption_key !== undefined
      ? { id: provider.id, encryption_key }
      : undefined;
  const update =
    Object.keys(rest).length || credential || token_path || clear_credential
      ? ({
          id: provider.id,
          ...rest,
          ...(credential ? { credential, encryption_key } : {}),
          ...(token_path ? { token_path } : {}),
          ...(clear_credential ? { clear_credential } : {}),
        } as Types.UpdateFilesystemProvider)
      : undefined;
  return { reentry, update, moveKey };
}
