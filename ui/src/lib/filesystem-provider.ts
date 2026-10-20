import { Types } from "cicada_client";
import {
  endpointReentry,
  normalizeEndpoint,
  type EndpointReentry,
} from "@/lib/endpoint-reentry";
import {
  connectionError,
  credentialMove,
  dropIdentityCompanions,
  planConnection,
  planIdentity,
  reentryError,
} from "@/lib/provider-save";
import type { AuthMode, KindAuthModes } from "@/lib/kind-modules";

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

/** What the planner needs of the provider's kind module
 * (`kinds/filesystem-provider`, which the page hands over): its auth
 * modes (the Cicada kind), and its endpoint rule. */
export type FilesystemProviderKindRules = {
  auth?: KindAuthModes;
  endpointError: (endpoint: string, superAdmin: boolean) => string | null;
};

/** Whether the provider holds something Core sends to its endpoint:
 * an inline token, a token file on the Core host, or (Cicada) its
 * workload identity token (read from a file on the Core host). */
export function filesystemProviderHoldsCredential(
  provider: Types.FilesystemProviderRecord,
): boolean {
  return (
    provider.credential_set || !!provider.token_path || !!provider.jwt_path
  );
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
 * are a super admin's (`superAdmin`), on git providers only: the
 * kind's rules (`kind`) decide.
 *
 * A Cicada provider always holds a credential or a workload
 * identity (no clearing), takes an http(s) endpoint only (never a
 * local path, see [cicadaEndpointError]), and its auth follows the
 * draft's `auth_mode` (see [planCicadaAuth]): changing its
 * `credential_id` (another remote api key, or the auth mode) needs
 * the credential again like an endpoint change, and an inline
 * credential must match the mode. Its workload identity (`jwt_path`,
 * see [planIdentity]) replaces the credential: a new token file
 * path is exclusive with a credential and a token path, a
 * credential sent while the provider is on one clears it along,
 * clearing it needs a credential, and an endpoint change needs the
 * path again (new, or resent like the token path). Setting or
 * changing it takes a super admin. */
export function planFilesystemProviderSave(
  provider: Types.FilesystemProviderRecord,
  draft: Partial<FilesystemProviderConfig>,
  superAdmin: boolean,
  kind: FilesystemProviderKindRules,
): FilesystemProviderSave {
  const {
    credential,
    encryption_key,
    token_path: draftTokenPath,
    jwt_path,
    clear_credential,
    resend_credential_files,
    auth_mode,
    ...rest
  } = draft;
  const module = kind;
  const holdsCredential = filesystemProviderHoldsCredential(provider);
  const { auth, credentialIdChanged, changed, resend } = planConnection({
    rest,
    stored: provider,
    cicada: !!module.auth,
    authMode: auth_mode,
    trailingSlash: true,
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
    resent:
      !!credential || !!token_path || !!clear_credential || !!identity.jwt_path,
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
        "A Cicada provider always needs a credential or a workload identity: set a new one instead of clearing it.",
      reentry,
    };
  }
  if (identity.error) return { error: identity.error, reentry };
  // The server refuses a local endpoint from anyone but a super
  // admin with a 403. An empty endpoint is no change.
  const endpoint = normalizeEndpoint(rest.endpoint, true);
  const error =
    connectionError({
      fieldError:
        (endpoint !== undefined &&
          module.endpointError(endpoint, superAdmin)) ||
        (rest.poll_interval_secs !== undefined &&
          pollIntervalError(rest.poll_interval_secs)),
      auth,
      credential,
    }) || reentryError(reentry);
  if (error) return { error, reentry };
  // Off the identity, its companions (none on a filesystem provider
  // today) go nowhere (see [dropIdentityCompanions]).
  if (!identity.on) dropIdentityCompanions(rest);
  const sends =
    !!credential ||
    !!token_path ||
    !!clear_credential ||
    identity.jwt_path !== undefined;
  const moveKey = credentialMove(provider, encryption_key, sends);
  const update =
    Object.keys(rest).length || sends
      ? ({
          id: provider.id,
          ...rest,
          ...(credential ? { credential, encryption_key } : {}),
          ...(token_path ? { token_path } : {}),
          ...(clear_credential ? { clear_credential } : {}),
          ...(identity.jwt_path !== undefined
            ? { jwt_path: identity.jwt_path }
            : {}),
        } as Types.UpdateFilesystemProvider)
      : undefined;
  return { reentry, update, moveKey };
}
