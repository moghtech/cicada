import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { Barbican } from "./barbican";
import { Cicada } from "./cicada";
import { OvhKms } from "./ovh";
import { Vault } from "./vault";

/** The create form's values: strings, except the selected kind and
 * cipher and a Split key's parts. The provider kind modules' fields
 * ([kindInitialValues]) are among them. */
export type CreateEncryptionKeyValues = {
  name: string;
  kind: Types.EncryptionKeyKind;
  cipher: Types.EncryptionKeyCipher;
  /** A pre-existing key, never kept in the draft. */
  key: string;
  /** A Disk key's file, or a Vault key's KV location. */
  path: string;
  /** An External key's provider. */
  provider: string;
  /** The remote key of a key on an OvhKms or Cicada provider. */
  key_id?: string;
  /** A Split key's parts, in order. */
  parts: string[];
};

/** What a module's validators know of the selected provider beyond
 * its kind: a Vault provider's KV mount, under which the key's `path`
 * is the location. */
export type ProviderSettings = Pick<Types.ProviderRecord, "kv_mount">;

/** A provider kind specific field's validator. */
type KindValidator = (
  value: string,
  values: CreateEncryptionKeyValues,
  provider?: ProviderSettings,
) => string | null;

/** Everything the frontend needs to support External keys on one
 * provider kind beyond the shared name / kind / key / provider
 * fields. The KMS connection and credential live on the provider;
 * the module covers the key's own location on it. New provider kinds
 * serving encryption keys implement this in their own file and
 * register in [PROVIDER_MODULES]. */
export interface EncryptionKeyKindModule {
  /** One line explanation of keys on the provider kind, shown on
   * the key's page. */
  description: string;
  /** Provider kind specific request fields, with empty initial
   * values: exactly these are sent along with the shared ones.
   * The key's location is the shared `path` request field for
   * the kinds that have one (Vault's KV location), listed here
   * like any other. */
  initialValues: Record<string, string>;
  /** Validators for the provider kind specific fields, given the
   * selected provider's settings. Only run while an External key on
   * this provider kind is being created. */
  validate: Record<string, KindValidator>;
  /** Inputs rendered below the provider selector while selected. */
  Fields?: (props: {
    form: UseFormReturnType<CreateEncryptionKeyValues>;
  }) => ReactNode;
  /** Whether the create response shows the raw key once, for backup. */
  showCreatedKey?: boolean;
  /** Whether to hide the pre-existing key input for this provider kind. */
  hideKeyInput?: boolean;
  /** Provider kind specific config summary, rendered on the key's page. */
  Info?: (props: { encryptionKey: Types.EncryptionKeyEntity }) => ReactNode;
}

/** The provider kinds serving encryption keys (every kind but Git,
 * a git host). */
export type KmsProviderKind = Exclude<
  Types.ProviderKind,
  Types.ProviderKind.Git
>;

/** The External key module of every provider kind serving encryption
 * keys. */
export const PROVIDER_MODULES: Record<
  KmsProviderKind,
  EncryptionKeyKindModule
> = {
  [Types.ProviderKind.OvhKms]: OvhKms,
  [Types.ProviderKind.Barbican]: Barbican,
  [Types.ProviderKind.Vault]: Vault,
  [Types.ProviderKind.Cicada]: Cicada,
};

/** The module of the provider kind an External key lives on;
 * undefined while the provider kind is unknown (not yet loaded, or
 * no provider selected), or for a kind serving no encryption keys
 * (Git). */
export function providerModule(
  providerKind: Types.ProviderKind | undefined,
): EncryptionKeyKindModule | undefined {
  return providerKind
    ? (
        PROVIDER_MODULES as Partial<
          Record<Types.ProviderKind, EncryptionKeyKindModule>
        >
      )[providerKind]
    : undefined;
}

/** The cipher choices, with display labels. */
export const CIPHER_OPTIONS: {
  value: Types.EncryptionKeyCipher;
  label: string;
}[] = [
  {
    value: Types.EncryptionKeyCipher.XChaCha20Poly1305,
    label: "XChaCha20-Poly1305",
  },
  { value: Types.EncryptionKeyCipher.Aes256Gcm, label: "AES-256-GCM" },
];

/** Provider kind specific config summary on the encryption key
 * page (External keys, once their provider is loaded). */
export function EncryptionKeyKindInfo({
  encryptionKey,
  providerKind,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  providerKind: Types.ProviderKind | undefined;
}) {
  const Info = providerModule(providerKind)?.Info;
  return Info ? <Info encryptionKey={encryptionKey} /> : null;
}

const BUILT_IN_DESCRIPTIONS: Record<Types.EncryptionKeyKind, string> = {
  [Types.EncryptionKeyKind.Memory]:
    "Held in memory: submitted again after every restart.",
  [Types.EncryptionKeyKind.Disk]:
    "Loaded automatically from a key file on the local disk.",
  [Types.EncryptionKeyKind.Database]:
    "Stored on the database row. For development only.",
  // Refined by the provider module once the key's provider is
  // known.
  [Types.EncryptionKeyKind.External]:
    "Held in an external KMS, reached through a provider.",
  [Types.EncryptionKeyKind.Split]:
    "Split across other keys: loads when every part does.",
};

/** Whether the kind supports Initialize / Uninitialize: Memory
 * keys, plus External and Split keys (for which Initialize is a
 * manual override: the backed up key, a Split key's combined key). */
export function kindInitializable(kind: Types.EncryptionKeyKind): boolean {
  return (
    kind === Types.EncryptionKeyKind.Memory ||
    kind === Types.EncryptionKeyKind.External ||
    kind === Types.EncryptionKeyKind.Split
  );
}

/** How many parts a Split key takes, as Core bounds them. */
export const MIN_PARTS = 2;
export const MAX_PARTS = 8;

/** Why a Split key's `parts` cannot be sent, as Core would refuse
 * them; `null` when they can. */
export function partsError(parts: string[]): string | null {
  return parts.length < MIN_PARTS || parts.length > MAX_PARTS
    ? `Pick ${MIN_PARTS} to ${MAX_PARTS} parts.`
    : null;
}

/** Said of Split key parts sharing a custodian ([partsShareCustodian]). */
export const SHARED_CUSTODIAN =
  "Some parts share a custodian, so they add less protection.";

/** Whether some of a Split key's parts share a custodian, so whoever
 * holds one holds the other too: two parts on one provider, two Disk
 * parts (one host's files), or a Database part (the database holds
 * it beside the shares). */
export function partsShareCustodian(
  parts: Pick<Types.EncryptionKeyEntity, "kind" | "provider">[],
): boolean {
  const providers = parts.flatMap((part) =>
    part.provider ? [part.provider] : [],
  );
  const disk = parts.filter(
    (part) => part.kind === Types.EncryptionKeyKind.Disk,
  ).length;
  return (
    new Set(providers).size < providers.length ||
    disk > 1 ||
    parts.some((part) => part.kind === Types.EncryptionKeyKind.Database)
  );
}

/** One line explanation of the kind, shown on the key's page: the
 * provider module's once an External key's provider kind is
 * known (only External keys have a provider). */
export function kindDescription(
  kind: Types.EncryptionKeyKind,
  providerKind?: Types.ProviderKind,
): string {
  return (
    providerModule(providerKind)?.description ?? BUILT_IN_DESCRIPTIONS[kind]
  );
}

/** The provider kind specific fields of every registered module,
 * with empty initial values. */
export function kindInitialValues(): Record<string, string> {
  return Object.assign(
    {},
    ...Object.values(PROVIDER_MODULES).map((module) => module.initialValues),
  );
}

/** The validators of the selected provider kind's module, given the
 * selected `provider`'s settings; none while no External key on a
 * known provider kind is being created. */
export function kindValidators(
  providerKind: Types.ProviderKind | undefined,
  provider?: ProviderSettings,
): Record<
  string,
  (value: string, values: CreateEncryptionKeyValues) => string | null
> {
  const validate = providerModule(providerKind)?.validate ?? {};
  return Object.fromEntries(
    Object.entries(validate).map(([field, check]) => [
      field,
      (value: string, values: CreateEncryptionKeyValues) =>
        check(value, values, provider),
    ]),
  );
}
