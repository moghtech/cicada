/** Where a credential lives: encrypted on the database, or files
 * on the Core host. Shared by the secret provider and encryption
 * key create forms. */
export type CredentialSource = "Database" | "File";

/** Where a provider's credential lives, as the create forms offer
 * it: a filesystem provider may also hold none (`None`: a git
 * host's public repositories). */
export type AnyCredentialSource = "None" | CredentialSource;

/** The create forms' Credential Storage option labels (File's is the
 * form's own: one file or several). */
export const CREDENTIAL_SOURCE_LABELS: Record<
  Exclude<AnyCredentialSource, "File">,
  string
> = {
  None: "None (Public Repository)",
  Database: "Encrypted on Database",
};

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
  /** The credential id input (AppRole role id, application
   * credential id). Absent for kinds without one: the input is
   * hidden. */
  credentialId?: {
    label: string;
    placeholder: string;
    description: string;
  };
  /** Inline credential input label, eg. "Vault Token". */
  credential: string;
  credentialPlaceholder: string;
  /** Credential file path input label. */
  tokenPath: string;
  tokenPathPlaceholder: string;
}

/** How a provider authenticates, for kinds with more than one way
 * (Cicada providers: as a user of the remote Core). Stored as the
 * provider's `credential_id`: set = an api key (the credential is
 * its secret), null = a signing key (the credential is its private
 * key). */
export type AuthMode = "ApiKey" | "SigningKey";

export const AUTH_MODE_LABELS: Record<AuthMode, string> = {
  ApiKey: "API Key",
  SigningKey: "Signing Key",
};

/** The stored auth mode of a provider. Only meaningful on admin
 * (unredacted) records: `credential_id` is null for anyone else. */
export function authModeOf(credentialId?: string | null): AuthMode {
  return credentialId?.trim() ? "ApiKey" : "SigningKey";
}

/** The credential input labels which follow the auth mode. */
export type CredentialLabels = Pick<
  ProviderKindLabels,
  | "credentialId"
  | "credential"
  | "credentialPlaceholder"
  | "tokenPath"
  | "tokenPathPlaceholder"
>;

/** A kind's auth modes: what the credential inputs are in each, and
 * the check of an inline credential against the mode. */
export interface KindAuthModes {
  /** One line per mode, shown under the Auth select. */
  descriptions: Record<AuthMode, string>;
  /** The credential input labels per mode (a mode without a
   * credential id leaves `credentialId` out: the input hides). */
  labels: Record<AuthMode, CredentialLabels>;
  /** The validation error of an inline credential in `mode`, `null`
   * when it can be sent. */
  credentialError: (value: string, mode: AuthMode) => string | null;
}

/** A kind module's labels, with the auth mode's credential labels
 * when the kind has auth modes. */
export function labelsFor(
  module: { labels: ProviderKindLabels; auth?: KindAuthModes },
  mode: AuthMode | undefined,
): ProviderKindLabels {
  if (!module.auth || !mode) return module.labels;
  return {
    ...module.labels,
    credentialId: undefined,
    ...module.auth.labels[mode],
  };
}

type Validator<Values> = (value: string, values: Values) => string | null;

/** The create form values the credential validators read. */
type CredentialValues = {
  credential_source: AnyCredentialSource;
  auth_mode?: AuthMode;
};

/**
 * The checks of a single value credential (secret and filesystem
 * providers, a Cicada key provider): inline (`Database`) it is
 * required, and for a kind with auth modes (`authOf` the values'
 * kind) it must have the selected mode's form; from a file
 * (`File`) the path is required. `None` takes neither.
 */
export function credentialValidators<Values extends CredentialValues>(
  authOf: (values: Values) => KindAuthModes | undefined,
): Record<"credential" | "token_path", Validator<Values>> {
  return {
    credential: (credential, values) =>
      values.credential_source !== "Database"
        ? null
        : !credential
          ? "Credential is required"
          : (authOf(values)?.credentialError(
              credential,
              values.auth_mode ?? "ApiKey",
            ) ?? null),
    token_path: (token_path, values) =>
      values.credential_source === "File" && !token_path?.trim()
        ? "Credential file path is required"
        : null,
  };
}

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
