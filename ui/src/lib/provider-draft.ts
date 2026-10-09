import { apiKeyIdError } from "@/lib/cicada";
import { endpointWithoutUserinfo } from "@/lib/endpoint-reentry";

/** The create form values every provider draft holds. */
type ProviderDraftValues = {
  kind: string;
  credential_id: string;
};

/**
 * What a provider create form (secret, key or filesystem provider)
 * keeps of its values in its draft, which persists in localStorage:
 * `empty`, with the fields `keep` lists taken from `values` and
 * nothing else. A field the form gains later (another credential
 * part, say) stays out of the draft until it is listed on purpose,
 * and the credentials are never listed.
 *
 * - `endpoints` are kept without the url userinfo a credential could
 *   be pasted into (`https://user:token@host`).
 * - `credential_id` is kept for the Cicada kind (`cicadaKind`) only,
 *   and only as an api key id (`K_…_K`): a secret mis-pasted into it
 *   is never stored. For every other kind (a Vault AppRole role id,
 *   a Barbican application credential id) it sits right above the
 *   credential and takes any text, so nothing tells an id from a
 *   token pasted one field too high: it is not kept at all (it is
 *   quick to enter again).
 */
export function providerDraft<V extends ProviderDraftValues>(
  values: V,
  empty: V,
  {
    keep,
    endpoints,
    cicadaKind,
  }: {
    keep: readonly (keyof V)[];
    endpoints: readonly (keyof V & string)[];
    cicadaKind: string;
  },
): V {
  const draft = { ...empty };
  for (const field of keep) draft[field] = values[field];
  for (const field of endpoints) {
    draft[field] = endpointWithoutUserinfo(
      values[field] as string,
    ) as V[typeof field];
  }
  if (values.kind === cicadaKind && !apiKeyIdError(values.credential_id)) {
    draft.credential_id = values.credential_id;
  }
  return draft;
}
