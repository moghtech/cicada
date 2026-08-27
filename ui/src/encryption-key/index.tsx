import { Group, Text } from "@mantine/core";
import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { Barbican } from "./barbican";
import { OvhKms } from "./ovh";
import { Vault } from "./vault";

/** Where a remote kind's KMS credential lives: encrypted on the
 * database under a local bootstrap key, or files on the Core
 * host. */
export type KeyCredentialSource = "Database" | "File";

export const KEY_CREDENTIAL_SOURCE_DESCRIPTIONS: Record<
  KeyCredentialSource,
  string
> = {
  Database:
    "The KMS credential is stored on the database, encrypted under a local Disk or Memory bootstrap key.",
  File: "The KMS credential is read from files on the Core host, so it can be rotated externally.",
};

/** All create form values are strings, except the selected kind. */
export type CreateEncryptionKeyValues = Record<string, string> & {
  name: string;
  kind: Types.EncryptionKeyKind;
};

/** Everything the frontend needs to support an encryption key kind
 * beyond the shared name / kind / key fields. New provider kinds
 * implement this in their own file and register in [KIND_MODULES]. */
export interface EncryptionKeyKindModule {
  /** One line explanation of the kind, shown on the key's page. */
  description: string;
  /** Kind specific request fields, with empty initial values. */
  initialValues: Record<string, string>;
  /** Validators for the kind specific fields.
   * Only run while the kind is selected. */
  validate: Record<
    string,
    (value: string, values: CreateEncryptionKeyValues) => string | null
  >;
  /** Inputs rendered below the kind selector while selected. The
   * credential inputs switch on the selected credential source. */
  Fields: (props: {
    form: UseFormReturnType<CreateEncryptionKeyValues>;
    credentialSource: KeyCredentialSource;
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

/** Kind specific config summary on the encryption key page. */
export function EncryptionKeyKindInfo({
  encryptionKey,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
}) {
  const Info = KIND_MODULES[encryptionKey.kind]?.Info;
  return Info ? <Info encryptionKey={encryptionKey} /> : null;
}

const BUILT_IN_DESCRIPTIONS: Partial<
  Record<Types.EncryptionKeyKind, string>
> = {
  [Types.EncryptionKeyKind.Memory]:
    "Held only in Core's memory: the key material must be submitted again after every Core restart.",
  [Types.EncryptionKeyKind.Disk]:
    "Loaded automatically from a key file on the Core host's local disk.",
  [Types.EncryptionKeyKind.Database]:
    "Stored on the database row itself. Unsafe development option, not for production.",
};

/** Whether the kind supports Initialize / Uninitialize:
 * Memory keys, plus provider kinds that opt in (for which
 * Initialize is a manual override using the backed up key). */
export function kindInitializable(
  kind: Types.EncryptionKeyKind,
): boolean {
  return (
    kind === Types.EncryptionKeyKind.Memory ||
    !!KIND_MODULES[kind]?.initializable
  );
}

/** One line explanation of the kind, shown on the key's page. */
export function kindDescription(
  kind: Types.EncryptionKeyKind,
): string | undefined {
  return KIND_MODULES[kind]?.description ?? BUILT_IN_DESCRIPTIONS[kind];
}

/** One label / value row of the encryption key details. */
export function InfoRow({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <Group gap="md" wrap="nowrap" align="baseline">
      <Text c="dimmed" size="sm" w="10rem" style={{ flexShrink: 0 }}>
        {label}
      </Text>
      {typeof children === "string" ? <Text>{children}</Text> : children}
    </Group>
  );
}

/** The kind specific fields of every registered module,
 * with empty initial values. */
export function kindInitialValues(): Record<string, string> {
  return Object.assign(
    {},
    ...Object.values(KIND_MODULES).map((module) => module.initialValues),
  );
}

/** Merge the module validators, gated on their kind being selected.
 * A field shared by multiple kinds runs its selected kind's validator. */
export function kindValidators() {
  const perField: Record<
    string,
    [string, EncryptionKeyKindModule["validate"][string]][]
  > = {};
  for (const [kind, module] of Object.entries(KIND_MODULES)) {
    for (const [field, validate] of Object.entries(module.validate)) {
      (perField[field] ??= []).push([kind, validate]);
    }
  }
  return Object.fromEntries(
    Object.entries(perField).map(([field, entries]) => [
      field,
      (value: string, values: CreateEncryptionKeyValues) => {
        for (const [kind, validate] of entries) {
          if (values.kind === kind) return validate(value, values);
        }
        return null;
      },
    ]),
  );
}
