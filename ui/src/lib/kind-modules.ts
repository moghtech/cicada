/** Where a provider's credential lives: encrypted on the database,
 * files on the Core host, or none at all with a workload identity
 * (`Identity`: a token file the platform issues and rotates on the
 * Core host, exchanged on use; nothing is stored). */
export type CredentialSource = "Database" | "File" | "Identity";

/** Where a provider's credential lives, as the create form offers
 * it: a Git provider may also hold none (`None`: a git host's public
 * repositories). */
export type AnyCredentialSource = "None" | CredentialSource;

/** The credential sources naming a file on the Core host (credential
 * files, a workload identity token file): a super admin's, like any
 * host path (see `lib/host-paths.ts`). */
export const HOST_SOURCES: readonly AnyCredentialSource[] = [
  "File",
  "Identity",
];

/** Whether a restored draft's credential source names a file on the
 * Core host the viewer may not set (anyone but a super admin): its
 * inputs stay hidden, and the form cannot be submitted. */
export function blockedHostSource(
  source: AnyCredentialSource,
  superAdmin: boolean,
): boolean {
  return !superAdmin && HOST_SOURCES.includes(source);
}

/** The create form's Credential Storage option labels (File's is the
 * kind's own: one file or several). */
export const CREDENTIAL_SOURCE_LABELS: Record<
  Exclude<AnyCredentialSource, "File">,
  string
> = {
  None: "None (Public Repository)",
  Database: "Encrypted on Database",
  Identity: "Workload Identity",
};

/** Create form descriptions of the credential sources: the inline
 * credential is encrypted under a bootstrap key of any kind. */
export const CREDENTIAL_SOURCE_DESCRIPTIONS: Record<CredentialSource, string> =
  {
    Database:
      "The credential is stored on the database, encrypted under a bootstrap key: the default key, or any other picked below. A Database key leaves a database breach enough to read it; an External key chains this provider behind another.",
    File: "The credential is read from a file on the Core host.",
    Identity:
      "The provider authenticates with a workload identity: a token file the platform issues and rotates on the Core host (a projected Kubernetes service account token), read on use. Nothing is stored.",
  };

/** The workload identity token file path input, the create form's
 * and the provider page's alike. */
export const IDENTITY_PATH_INPUT = {
  label: "Workload Identity Token File Path",
  placeholder: "/var/run/secrets/tokens/cicada",
  description:
    "A JWT the platform issues and rotates on the Core host (a projected Kubernetes service account token), read on use. The provider then holds no credential.",
};

/** The companion fields a workload identity may need, by request
 * field: a Vault provider's role, a Barbican provider's federation
 * identity provider, protocol and project. */
export const IDENTITY_COMPANIONS = [
  "role",
  "federation_idp",
  "federation_protocol",
  "project_id",
] as const;

export type IdentityCompanion = (typeof IDENTITY_COMPANIONS)[number];

/** A companion input of a kind's workload identity. */
export interface IdentityField {
  field: IdentityCompanion;
  label: string;
  placeholder: string;
  description: string;
  /** Required with a workload identity (Core refuses the identity
   * without it, 400). */
  required: boolean;
}

/** A kind's workload identity: where the token goes, and the
 * companion inputs shown next to the token file path. A kind
 * without one (OvhKms, Git) offers no identity source. */
export interface KindIdentity {
  /** Shown under the token file path input: what Core does with the
   * token on this kind. */
  description: string;
  fields: IdentityField[];
}

/** Labels of a provider page's config inputs, shared by every
 * provider kind module: what the endpoint and credential actually
 * are depends on the kind. */
export interface ProviderKindLabels {
  endpoint: string;
  endpointPlaceholder: string;
  endpointDescription?: string;
  /** The credential id input (AppRole role id, application
   * credential id, service account client id). Absent for kinds
   * without one: the input is hidden. */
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

/** How a provider's credential authenticates, for kinds with more
 * than one way (Cicada providers: as a user of the remote Core).
 * Stored as the provider's `credential_id`: set = an api key (the
 * credential is its secret), null = a signing key (the credential
 * is its private key). */
export type AuthMode = "ApiKey" | "SigningKey";

/** The auth modes a credential is entered in (the Auth select's
 * options). */
export const AUTH_MODES: readonly AuthMode[] = ["ApiKey", "SigningKey"];

/** How a provider of a kind with auth modes authenticates: with its
 * credential in an auth mode, or with a workload identity
 * (`jwt_path`: the token is exchanged at the remote, no credential
 * is held, and no auth mode applies). */
export type ProviderAuth = AuthMode | "Identity";

export const AUTH_MODE_LABELS: Record<ProviderAuth, string> = {
  ApiKey: "API Key",
  SigningKey: "Signing Key",
  Identity: "Workload Identity",
};

/** The auth mode of a provider's credential, by its `credential_id`
 * (set = api key auth, else signing key auth). Only meaningful on
 * admin (unredacted) records: `credential_id` is null for anyone
 * else. On a provider on a workload identity (see [authModeOf]) it
 * is the mode a credential replacing the identity is entered in:
 * signing key, as nothing is stored. */
export function credentialModeOf(credentialId?: string | null): AuthMode {
  return credentialId?.trim() ? "ApiKey" : "SigningKey";
}

/** How a provider of a kind with auth modes authenticates, as its
 * (admin, unredacted) record tells it: with its workload identity
 * while `jwt_path` is set (it then holds no credential, whatever
 * `credential_id` says), else with its credential in
 * [credentialModeOf] its `credential_id`. */
export function authModeOf(
  credentialId?: string | null,
  jwtPath?: string | null,
): ProviderAuth {
  return jwtPath?.trim() ? "Identity" : credentialModeOf(credentialId);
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
  /** The credential input labels while the provider is on a workload
   * identity: no auth mode applies until a credential is entered
   * (the Auth select shows then), so they read neutrally. */
  identityLabels: CredentialLabels;
  /** The validation error of an inline credential in `mode`, `null`
   * when it can be sent. */
  credentialError: (value: string, mode: AuthMode) => string | null;
}

/** A kind module's labels, with the auth mode's credential labels
 * when the kind has auth modes: `mode`'s, or the neutral ones while
 * the provider is on a workload identity (`identity`). */
export function labelsFor(
  module: { labels: ProviderKindLabels; auth?: KindAuthModes },
  mode: AuthMode | undefined,
  identity = false,
): ProviderKindLabels {
  if (!module.auth || !mode) return module.labels;
  return {
    ...module.labels,
    credentialId: undefined,
    ...(identity ? module.auth.identityLabels : module.auth.labels[mode]),
  };
}

/** The credential sources a provider kind offers: none at all for a
 * kind taking none (`anonymous`: a git host's public repositories),
 * the database and files on the Core host, and a workload identity
 * for a kind taking one (`identity`). */
export function credentialSourcesOf(module: {
  identity?: KindIdentity;
  anonymous?: boolean;
}): AnyCredentialSource[] {
  return [
    ...(module.anonymous ? (["None"] as const) : []),
    "Database",
    "File",
    ...(module.identity ? (["Identity"] as const) : []),
  ];
}

type Validator<Values> = (value: string, values: Values) => string | null;

/** The create form values the credential validators read. */
type CredentialValues = {
  credential_source: AnyCredentialSource;
  auth_mode?: AuthMode;
};

/**
 * The checks of a single value credential (every kind but OVH KMS,
 * whose credential has parts): inline (`Database`) it is required,
 * and for a kind with auth modes (`authOf` the values' kind) it must
 * have the selected mode's form; from a file (`File`) the path is
 * required. `None` and `Identity` take neither (the identity's own
 * checks are [identityValidators]).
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

/** Core's refusal of a workload identity missing a companion the
 * kind needs, word for word. */
export function identityCompanionsError(kind: "Vault" | "Barbican"): string {
  return kind === "Vault"
    ? "'jwt_path' on a Vault provider needs 'role'"
    : "'jwt_path' on a Barbican provider needs 'federation_idp' and 'project_id'";
}

/**
 * The checks of a workload identity (`Identity` source) on a kind
 * taking one: the token file path is required, and so is each of
 * the kind's required companions. Nothing for any other source.
 */
export function identityValidators<Values extends CredentialValues>(
  identity: KindIdentity,
): Record<string, Validator<Values>> {
  const validators: Record<string, Validator<Values>> = {
    jwt_path: (jwt_path, values) =>
      values.credential_source === "Identity" && !jwt_path?.trim()
        ? "Workload identity token file path is required"
        : null,
  };
  for (const field of identity.fields) {
    if (!field.required) continue;
    validators[field.field] = (value, values) =>
      values.credential_source === "Identity" && !value?.trim()
        ? `${field.label} is required with a workload identity`
        : null;
  }
  return validators;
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
