/** A provider's endpoints are where Core sends its credential: the
 * secret / key / filesystem provider endpoint, and a Barbican
 * provider's Keystone auth endpoint. Core never sends the stored
 * credential to a new one: an update changing an endpoint of a
 * provider which holds a credential (inline, or credential files
 * on the Core host) must carry the credential again in the same
 * request, else the server refuses it (400). An inline credential
 * does. From a super admin the credential file paths (even
 * unchanged) do too, with every stored path set or cleared (none
 * left behind for the new endpoint). On a filesystem provider,
 * clearing the credential does as well. A provider holding none (a
 * filesystem provider for public repositories) changes its
 * endpoint freely. A Cicada provider changing its `credential_id`
 * (another remote api key, or the auth mode) needs the credential
 * again the same way.
 *
 * The provider pages check the draft first, so it survives to be
 * completed. */

/** Why a save changing an endpoint was refused: the server's 400,
 * word for word. */
export const ENDPOINT_REENTRY_ERROR =
  "Changing the endpoint needs the credential again in the same request (the stored one is never sent to a new endpoint): send 'credential', or as a super admin the credential file path";

/** An endpoint input as the server stores it: trimmed, and for a
 * filesystem provider (`trailingSlash`) without trailing slashes.
 * `undefined` for an empty input, which the update leaves out
 * (the stored endpoint stays). */
export function normalizeEndpoint(
  value: string | null | undefined,
  trailingSlash = false,
): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed) return undefined;
  return trailingSlash ? trimmed.replace(/\/+$/, "") : trimmed;
}

/** Whether an endpoint carries url userinfo
 * (`scheme://user:password@host`), which Core refuses on every
 * provider: the credential has its own field. As Core checks it: an
 * `@` in the authority, or a user / password the url parses with. */
export function endpointHasUserinfo(
  endpoint: string | null | undefined,
): boolean {
  const value = endpoint?.trim() ?? "";
  const scheme = value.indexOf("://");
  if (scheme >= 0 && authority(value.slice(scheme + 3)).includes("@")) {
    return true;
  }
  try {
    const url = new URL(value);
    return !!url.username || !!url.password;
  } catch {
    return false;
  }
}

/** The validation error of an endpoint carrying url userinfo. */
export function endpointUserinfoError(
  endpoint: string | null | undefined,
): string | null {
  return endpointHasUserinfo(endpoint)
    ? "The address must not carry a user or password: the credential goes in its own field"
    : null;
}

/** An endpoint as a form persists its draft: without the userinfo,
 * so a credential pasted into the url (`https://user:token@host`)
 * never reaches localStorage. `""` when it can't be cut out. */
export function endpointWithoutUserinfo(endpoint: string): string {
  if (!endpointHasUserinfo(endpoint)) return endpoint;
  const scheme = endpoint.indexOf("://");
  if (scheme >= 0) {
    const rest = endpoint.slice(scheme + 3);
    const at = authority(rest).lastIndexOf("@");
    const cut = endpoint.slice(0, scheme + 3) + rest.slice(at + 1);
    if (!endpointHasUserinfo(cut)) return cut;
  }
  return "";
}

/** The authority of a url past its `scheme://`. */
function authority(rest: string): string {
  return rest.split(/[/?#]/, 1)[0];
}

/** Whether a draft endpoint changes the stored one, compared as the
 * server does (both normalized). An untouched or empty draft
 * changes nothing. */
export function endpointChanged(
  draft: string | null | undefined,
  stored: string | null | undefined,
  trailingSlash = false,
): boolean {
  const next = normalizeEndpoint(draft, trailingSlash);
  return (
    next !== undefined &&
    next !== (normalizeEndpoint(stored, trailingSlash) ?? "")
  );
}

/** Where a save stands on the rule above. */
export type EndpointReentry = {
  /** The draft changes an endpoint of a provider holding a
   * credential (or a Cicada provider's credential id): the request
   * must carry the credential again. */
  required: boolean;
  /** Nothing is missing: not required, or the draft carries the
   * credential (or drops it). */
  satisfied: boolean;
  /** Set when the credential is needed again because a Cicada
   * provider's `credential_id` changes (another remote api key, or
   * the auth mode) while no endpoint does: the stored credential
   * belongs to the old key or mode. */
  credentialIdChanged?: true;
};

/** The rule applied to a draft: `changed` (an endpoint differs
 * from the stored one), `holdsCredential` (the provider stores
 * one, inline or as file paths), `resent` (the request carries
 * one: a complete inline credential, or credential file paths).
 * The same holds for `credentialIdChanged` (a Cicada provider's
 * `credential_id` changes), whatever the provider stores. */
export function endpointReentry({
  changed,
  holdsCredential,
  resent,
  credentialIdChanged = false,
}: {
  changed: boolean;
  holdsCredential: boolean;
  resent: boolean;
  credentialIdChanged?: boolean;
}): EndpointReentry {
  const moved = changed && holdsCredential;
  const required = moved || credentialIdChanged;
  return {
    required,
    satisfied: !required || resent,
    ...(credentialIdChanged && !moved
      ? { credentialIdChanged: true as const }
      : {}),
  };
}
