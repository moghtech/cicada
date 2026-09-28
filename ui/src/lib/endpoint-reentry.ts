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
