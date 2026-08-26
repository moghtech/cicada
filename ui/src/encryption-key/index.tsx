import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { OvhKms } from "./ovh";

/** All create form values are strings, except the selected kind. */
export type CreateEncryptionKeyValues = Record<string, string> & {
  name: string;
  kind: Types.EncryptionKeyKind;
};

/** Everything the frontend needs to support an encryption key kind
 * beyond the shared name / kind / key fields. New provider kinds
 * implement this in their own file and register in [KIND_MODULES]. */
export interface EncryptionKeyKindModule {
  /** Kind specific request fields, with empty initial values. */
  initialValues: Record<string, string>;
  /** Validators for the kind specific fields.
   * Only run while the kind is selected. */
  validate: Record<
    string,
    (value: string, values: CreateEncryptionKeyValues) => string | null
  >;
  /** Inputs rendered below the kind selector while selected. */
  Fields: (props: {
    form: UseFormReturnType<CreateEncryptionKeyValues>;
  }) => ReactNode;
  /** Whether the create response shows the raw key once, for backup. */
  showCreatedKey?: boolean;
  /** Whether to hide the pre-existing key input for this kind. */
  hideKeyInput?: boolean;
  /** Kind specific config summary, rendered on the key's page. */
  Info?: (props: { encryptionKey: Types.EncryptionKeyEntity }) => ReactNode;
}

export const KIND_MODULES: Partial<
  Record<Types.EncryptionKeyKind, EncryptionKeyKindModule>
> = {
  [Types.EncryptionKeyKind.OvhKms]: OvhKms,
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
