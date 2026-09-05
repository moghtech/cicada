import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { Barbican } from "./barbican";
import { OvhKms } from "./ovh";
import { Vault } from "./vault";

import { mergeKindValidators } from "@/lib/kind-modules";

/** All create form values are strings, except the selected kind. */
export type CreateEncryptionKeyValues = Record<string, string> & {
  name: string;
  kind: Types.EncryptionKeyKind;
};

/** Everything the frontend needs to support a remote encryption
 * key kind beyond the shared name / kind / key / provider fields.
 * The KMS connection and credential live on the key provider; the
 * module covers the key's own location on it. New encryption key
 * kinds implement this in their own file and register in
 * [KIND_MODULES]. */
export interface EncryptionKeyKindModule {
  /** One line explanation of the kind, shown on the key's page. */
  description: string;
  /** The key provider kind the key is created on. */
  providerKind: Types.KeyProviderKind;
  /** Kind specific request fields, with empty initial values. */
  initialValues: Record<string, string>;
  /** Validators for the kind specific fields.
   * Only run while the kind is selected. */
  validate: Record<
    string,
    (value: string, values: CreateEncryptionKeyValues) => string | null
  >;
  /** Inputs rendered below the provider selector while selected. */
  Fields?: (props: {
    form: UseFormReturnType<CreateEncryptionKeyValues>;
  }) => ReactNode;
  /** Whether the create response shows the raw key once, for backup. */
  showCreatedKey?: boolean;
  /** Whether to hide the pre-existing key input for this kind. */
  hideKeyInput?: boolean;
  /** Whether the kind supports Initialize / Uninitialize, with
   * Initialize as a manual override using the backed up key. */
  initializable?: boolean;
  /** Kind specific config summary, rendered on the key's page. */
  Info?: (props: { encryptionKey: Types.EncryptionKeyEntity }) => ReactNode;
}

export const KIND_MODULES: Partial<
  Record<Types.EncryptionKeyKind, EncryptionKeyKindModule>
> = {
  [Types.EncryptionKeyKind.OvhKms]: OvhKms,
  [Types.EncryptionKeyKind.Barbican]: Barbican,
  [Types.EncryptionKeyKind.Vault]: Vault,
};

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

/** Display label for a cipher. */
export function cipherLabel(cipher: Types.EncryptionKeyCipher): string {
  return CIPHER_OPTIONS.find((o) => o.value === cipher)?.label ?? cipher;
}

/** Kind specific config summary on the encryption key page. */
export function EncryptionKeyKindInfo({
  encryptionKey,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
}) {
  const Info = KIND_MODULES[encryptionKey.kind]?.Info;
  return Info ? <Info encryptionKey={encryptionKey} /> : null;
}

const BUILT_IN_DESCRIPTIONS: Partial<Record<Types.EncryptionKeyKind, string>> =
  {
    [Types.EncryptionKeyKind.Memory]:
      "Held only in Core's memory: the key material must be submitted again after every Core restart.",
    [Types.EncryptionKeyKind.Disk]:
      "Loaded automatically from a key file on the Core host's local disk.",
    [Types.EncryptionKeyKind.Database]:
      "Stored on the database row itself. Unsafe development option, not for production.",
  };

/** Whether the kind supports Initialize / Uninitialize:
 * Memory keys, plus remote kinds that opt in (for which
 * Initialize is a manual override using the backed up key). */
export function kindInitializable(kind: Types.EncryptionKeyKind): boolean {
  return (
    kind === Types.EncryptionKeyKind.Memory ||
    !!KIND_MODULES[kind]?.initializable
  );
}

/** The key provider kind a remote key kind is created on;
 * undefined for the local kinds. */
export function kindProviderKind(
  kind: Types.EncryptionKeyKind,
): Types.KeyProviderKind | undefined {
  return KIND_MODULES[kind]?.providerKind;
}

/** The remote key kind created on a key provider kind: the
 * inverse of [kindProviderKind]. */
export function kindForProviderKind(
  providerKind: Types.KeyProviderKind,
): Types.EncryptionKeyKind | undefined {
  return (
    Object.entries(KIND_MODULES) as [
      Types.EncryptionKeyKind,
      EncryptionKeyKindModule,
    ][]
  ).find(([, module]) => module.providerKind === providerKind)?.[0];
}

/** One line explanation of the kind, shown on the key's page. */
export function kindDescription(
  kind: Types.EncryptionKeyKind,
): string | undefined {
  return KIND_MODULES[kind]?.description ?? BUILT_IN_DESCRIPTIONS[kind];
}

/** The kind specific fields of every registered module,
 * with empty initial values. */
export function kindInitialValues(): Record<string, string> {
  return Object.assign(
    {},
    ...Object.values(KIND_MODULES).map((module) => module.initialValues),
  );
}

/** Merge the module validators, gated on their kind being selected. */
export function kindValidators() {
  return mergeKindValidators<CreateEncryptionKeyValues>(KIND_MODULES);
}
