/** Where a credential lives: encrypted on the database, or files
 * on the Core host. Shared by the secret provider and encryption
 * key create forms. */
export type CredentialSource = "Database" | "File";

/** Create form descriptions of the credential sources, for the
 * providers whose inline credential is encrypted under any
 * encryption key (key providers word their own: they need a local
 * bootstrap key). */
export const CREDENTIAL_SOURCE_DESCRIPTIONS: Record<CredentialSource, string> =
  {
    Database:
      "The credential is stored on the database, encrypted under an encryption key.",
    File: "The credential is read from a file on the Core host.",
  };

/** Labels of a provider page's config inputs, shared by every
 * provider kind module: what the endpoint and credential actually
 * are depends on the kind. */
export interface ProviderKindLabels {
  endpoint: string;
  endpointPlaceholder: string;
  endpointDescription?: string;
  /** The auth endpoint input (Keystone identity endpoint,
   * Bitwarden identity server override). Absent for kinds
   * without one: the input is hidden. */
  authEndpoint?: {
    label: string;
    placeholder: string;
    description: string;
  };
  /** The credential id input (AppRole role id, application
   * credential id, API key client id). Absent for kinds without
   * one: the input is hidden. */
  credentialId?: {
    label: string;
    placeholder: string;
    description: string;
  };
  /** Inline credential input label, eg. "Vault Token". */
  credential: string;
  credentialPlaceholder: string;
  /** The second inline credential part (the Bitwarden master
   * password), stored encrypted together with `credential`.
   * Absent for single part kinds: the input is hidden and the
   * field is never sent. */
  password?: {
    label: string;
    placeholder: string;
  };
  /** Credential file path input label. */
  tokenPath: string;
  tokenPathPlaceholder: string;
}

type Validator<Values> = (value: string, values: Values) => string | null;

/** Merge per-kind module validators, gated on their kind being
 * selected. A field shared by multiple kinds runs its selected
 * kind's validator. */
export function mergeKindValidators<Values extends { kind: string }>(
  modules: Partial<
    Record<string, { validate: Record<string, Validator<Values>> }>
  >,
): Record<string, Validator<Values>> {
  const perField: Record<string, [string, Validator<Values>][]> = {};
  for (const [kind, module] of Object.entries(modules)) {
    if (!module) continue;
    for (const [field, validate] of Object.entries(module.validate)) {
      (perField[field] ??= []).push([kind, validate]);
    }
  }
  return Object.fromEntries(
    Object.entries(perField).map(([field, entries]) => [
      field,
      (value: string, values: Values) => {
        for (const [kind, validate] of entries) {
          if (values.kind === kind) return validate(value, values);
        }
        return null;
      },
    ]),
  );
}
