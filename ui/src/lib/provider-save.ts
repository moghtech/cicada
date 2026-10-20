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
import { HOST_PATH_SUPER_ADMIN } from "@/lib/host-paths";
import {
  IDENTITY_COMPANIONS,
  identityCompanionsError,
  type AuthMode,
  type IdentityCompanion,
} from "@/lib/kind-modules";

/*
 * What the key, secret and filesystem provider save planners share:
 * the connection a provider sends its credential over, the rules
 * (mirrored from the server) for when that credential has to be
 * entered again (see [endpointReentry]), and the workload identity
 * a provider may authenticate with instead of a credential (see
 * [planIdentity]). Each planner keeps its kind's own parts: the
 * credential parts and file paths, the update it assembles.
 */

/** Why a save setting a workload identity next to a credential is
 * refused: the provider holds one or the other. */
export const IDENTITY_CREDENTIAL_CONFLICT =
  "Set either a workload identity token file path or a credential (inline, or a credential file path), not both.";

/** Why a save clearing the workload identity without a credential
 * is refused: the server's rule (400), the provider must hold one
 * or the other. */
export const IDENTITY_CLEAR_NEEDS_CREDENTIAL =
  "Clearing the workload identity needs a credential in the same request: set a new credential, or as a super admin a credential file path.";

/** Where a draft leaves a provider's workload identity. */
export type IdentityPlan = {
  /** The draft leaves the provider on a workload identity: a new
   * token file path, or the stored one (neither cleared nor replaced
   * by a credential). */
  on: boolean;
  /** The `jwt_path` to send: a new path, the stored one again (the
   * resend of the host paths an endpoint change needs), or `""` (the
   * api's clear: the draft blanks it, or sends a credential, which
   * replaces the identity); undefined when nothing changes. */
  jwt_path?: string;
  /** Why the draft's identity cannot be saved as is. */
  error?: string;
};

/**
 * Plans a provider draft's workload identity against the stored one
 * (`stored`: the record's `jwt_path`): the draft's `jwt_path`
 * (undefined when untouched; blank clears), whether the draft
 * carries a credential or credential file path (`credentialSent`:
 * it replaces the identity, which is cleared along), and whether
 * the stored host paths go again (`resend`). As on the server, a
 * new path next to a credential is refused, so is clearing the
 * identity without one, and setting or changing the path takes a
 * super admin (`superAdmin`; any admin may clear it).
 */
export function planIdentity({
  stored,
  draft,
  credentialSent,
  resend,
  superAdmin,
}: {
  stored: string | null | undefined;
  draft: string | null | undefined;
  credentialSent: boolean;
  resend: boolean;
  superAdmin: boolean;
}): IdentityPlan {
  const storedPath = stored?.trim() || undefined;
  const newPath = draft?.trim() ? draft : undefined;
  if (newPath) {
    if (credentialSent) {
      return { on: true, error: IDENTITY_CREDENTIAL_CONFLICT };
    }
    if (!superAdmin && newPath.trim() !== storedPath) {
      return { on: true, error: HOST_PATH_SUPER_ADMIN };
    }
    return { on: true, jwt_path: newPath };
  }
  if (!storedPath) return { on: false };
  const cleared = draft !== undefined && draft !== null;
  if (cleared && !credentialSent) {
    return { on: false, error: IDENTITY_CLEAR_NEEDS_CREDENTIAL };
  }
  if (cleared || credentialSent) return { on: false, jwt_path: "" };
  return { on: true, jwt_path: resend ? storedPath : undefined };
}

/** Drops the workload identity's companions (`role`,
 * `federation_idp`, `federation_protocol`, `project_id`) from a draft
 * leaving the provider off the identity, in place: edited while the
 * identity was on and then abandoned for a credential, they would
 * reach Core next to `jwt_path: ""`, which refuses them ("'role'
 * applies to the JWT login"); Core only clears the companions a
 * request leaves alone. */
export function dropIdentityCompanions(rest: Record<string, unknown>) {
  for (const field of IDENTITY_COMPANIONS) delete rest[field];
}

/** The companions a kind's workload identity needs: Core refuses the
 * identity without them (400). */
const REQUIRED_COMPANIONS: Record<"Vault" | "Barbican", IdentityCompanion[]> = {
  Vault: ["role"],
  Barbican: ["federation_idp", "project_id"],
};

/** Why a draft leaving a provider on a workload identity cannot be
 * saved: a companion the kind needs is neither stored nor set (or
 * is cleared), in Core's words. `undefined` when the kind takes the
 * identity as drafted (any kind without companions included). */
export function identityCompanionsMissing(
  kind: "Vault" | "Barbican" | undefined,
  stored: Partial<Record<IdentityCompanion, string | null | undefined>>,
  draft: Partial<Record<IdentityCompanion, string | null | undefined>>,
): string | undefined {
  if (!kind) return undefined;
  const missing = REQUIRED_COMPANIONS[kind].some((field) => {
    const value = draft[field] ?? stored[field];
    return !value?.trim();
  });
  return missing ? identityCompanionsError(kind) : undefined;
}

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
