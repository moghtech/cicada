import {
  ENDPOINT_REENTRY_ERROR,
  endpointChanged,
  type EndpointReentry,
} from "@/lib/endpoint-reentry";
import {
  CREDENTIAL_ID_REENTRY_ERROR,
  cicadaCredentialError,
  planCicadaAuth,
  type CicadaAuthPlan,
} from "@/lib/cicada";
import type { AuthMode } from "@/lib/kind-modules";

/*
 * What the key, secret and filesystem provider save planners share:
 * the connection a provider sends its credential over, and the rules
 * (mirrored from the server) for when that credential has to be
 * entered again (see [endpointReentry]). Each planner keeps its
 * kind's own parts: the credential parts and file paths, the update
 * it assembles.
 */

/** The connection fields of a provider config draft. */
type ConnectionDraft = {
  endpoint?: string;
  auth_endpoint?: string;
  credential_id?: string;
};

/** The connection a provider holds. */
type StoredConnection = {
  endpoint?: string | null;
  auth_endpoint?: string | null;
  credential_id?: string | null;
};

export type ConnectionPlan = {
  /** A Cicada provider's auth (see [planCicadaAuth]). */
  auth?: CicadaAuthPlan;
  /** The draft changes a Cicada provider's `credential_id`
   * (another remote api key, or the auth mode). */
  credentialIdChanged: boolean;
  /** The draft changes where the credential goes: the endpoint, or
   * a Barbican provider's Keystone auth endpoint. */
  changed: boolean;
  /** The stored credential file paths go again (the page's switch):
   * only while the credential is needed again, when the switch
   * shows. */
  resend: boolean;
};

/**
 * Plans the connection of a provider's save. A Cicada provider's auth
 * follows the draft's `authMode` (see [planCicadaAuth]): `rest` (the
 * draft without its credential parts) is rewritten in place to send
 * the plan's `credential_id` (`""` switches to signing key auth) and
 * no auth endpoint (Barbican's only).
 */
export function planConnection({
  rest,
  stored,
  cicada,
  authMode,
  authEndpoint = false,
  trailingSlash = false,
  holdsCredential,
  resendFiles,
}: {
  rest: ConnectionDraft;
  stored: StoredConnection;
  /** The provider is a Cicada one. */
  cicada: boolean;
  authMode: AuthMode | undefined;
  /** A change of the auth endpoint counts (Barbican). */
  authEndpoint?: boolean;
  /** Endpoints compare without trailing slashes (filesystem
   * providers), as the server stores them. */
  trailingSlash?: boolean;
  holdsCredential: boolean;
  resendFiles: boolean | undefined;
}): ConnectionPlan {
  const auth = cicada
    ? planCicadaAuth(stored.credential_id, authMode, rest.credential_id)
    : undefined;
  if (auth) {
    delete rest.auth_endpoint;
    delete rest.credential_id;
    if (auth.credential_id !== undefined) {
      rest.credential_id = auth.credential_id;
    }
  }
  const credentialIdChanged = !!auth?.changed;
  const changed =
    endpointChanged(rest.endpoint, stored.endpoint, trailingSlash) ||
    (authEndpoint && endpointChanged(rest.auth_endpoint, stored.auth_endpoint));
  const resend =
    !!resendFiles && ((changed && holdsCredential) || credentialIdChanged);
  return { auth, credentialIdChanged, changed, resend };
}

/** Why a save's connection can't go as drafted, `undefined` when it
 * can: the kind's own field errors (`fieldError`, checked first),
 * then a Cicada provider's auth, and an inline credential which
 * doesn't match its mode. The server refuses these too (400); caught
 * here, the draft survives to be fixed. */
export function connectionError({
  fieldError,
  auth,
  credential,
}: {
  fieldError?: string | null | false;
  auth?: CicadaAuthPlan;
  credential?: string;
}): string | undefined {
  return (
    fieldError ||
    auth?.error ||
    (auth && credential && cicadaCredentialError(credential, auth.mode)) ||
    undefined
  );
}

/** Why a save needs the credential again (see [endpointReentry]),
 * `undefined` when it has what it needs. */
export function reentryError(reentry: EndpointReentry): string | undefined {
  if (reentry.satisfied) return undefined;
  return reentry.credentialIdChanged
    ? CREDENTIAL_ID_REENTRY_ERROR
    : ENDPOINT_REENTRY_ERROR;
}

/** A bootstrap key change without a credential sent (`sends`): the
 * stored credential moves to that key, a request of its own. */
export function credentialMove<Id extends string>(
  provider: { id: Id; credential_set?: boolean },
  encryption_key: string | undefined,
  sends: boolean,
): { id: Id; encryption_key: string } | undefined {
  return !sends && provider.credential_set && encryption_key !== undefined
    ? { id: provider.id, encryption_key }
    : undefined;
}
