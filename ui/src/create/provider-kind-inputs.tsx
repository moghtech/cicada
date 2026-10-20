import AuthModeSelect from "@/components/auth-mode-select";
import { apiKeyIdError } from "@/lib/cicada";
import {
  hostFileOption,
  hostPathDescription,
  hostSourceOption,
} from "@/lib/host-paths";
import {
  CREDENTIAL_SOURCE_LABELS,
  type AnyCredentialSource,
  type AuthMode,
  type KindAuthModes,
  type ProviderKindLabels,
} from "@/lib/kind-modules";
import { Alert, Select, TextInput } from "@mantine/core";
import { type UseFormReturnType } from "@mantine/form";
import { type ReactNode } from "react";

/** The create form values the shared inputs read and set. */
type ProviderFormValues = {
  kind: string;
  endpoint: string;
  credential_id: string;
  credential: string;
  auth_mode: AuthMode;
  credential_source: AnyCredentialSource;
};

/** The fields whose rules follow the kind. */
const CHECKED_ON_KIND_CHANGE = [
  "credential",
  "credential_id",
  "endpoint",
] as const;

/** The credential sources of the secret and key providers. */
const DATABASE_OR_FILE = ["Database", "File"] as const;

/**
 * The inputs the provider create forms (secret, key and filesystem
 * providers) share after the name: the kind (a switch revalidates the
 * fields whose rules follow it, clears anything but an api key id left
 * in the Cicada api key field, and moves off a credential source the
 * new kind doesn't offer), the kind's connection inputs, the auth mode
 * and api key id of a kind with auth modes (neither with a workload
 * identity, which takes no credential), the plain http warning and
 * the credential storage. The forms add their credential inputs
 * below.
 */
export function ProviderKindInputs<
  V extends ProviderFormValues,
  K extends string,
  S extends AnyCredentialSource,
>({
  form,
  kinds,
  kindLabel,
  kindDescription,
  cicadaKind,
  module,
  labels,
  setKind,
  authMode,
  setAuthMode,
  httpWarning,
  credentialSources = () => [...DATABASE_OR_FILE] as S[],
  credentialSource,
  setCredentialSource,
  sourceDescriptions,
  fileOptionLabel,
  superAdmin,
}: {
  form: UseFormReturnType<V>;
  kinds: K[];
  kindLabel: (kind: K) => string;
  /** Shown under the Kind select: the selected kind's description. */
  kindDescription?: string;
  /** The Cicada kind: its api key field takes api key ids only. */
  cicadaKind: K;
  /** The selected kind's module. Its `Fields` are the connection
   * inputs (the endpoint at least), told the credential source (a
   * workload identity takes no credential id). */
  module: {
    auth?: KindAuthModes;
    Fields: (props: {
      form: UseFormReturnType<V>;
      superAdmin: boolean;
      credentialSource: S;
    }) => ReactNode;
  };
  /** The selected kind's labels for the selected auth mode. */
  labels: ProviderKindLabels;
  setKind: (kind: K) => void;
  authMode: AuthMode;
  setAuthMode: (mode: AuthMode) => void;
  httpWarning: string | null;
  /** The credential sources a kind offers. Default: Database and
   * File, whatever the kind. */
  credentialSources?: (kind: K) => S[];
  /** The selected credential source. A workload identity hides the
   * Auth select and the api key id of a kind with auth modes: the
   * token is exchanged at the remote, no credential goes with it. */
  credentialSource: S;
  setCredentialSource: (source: S) => void;
  sourceDescriptions: Record<S, string>;
  /** The file credential source's option label. */
  fileOptionLabel: string;
  /** Credential files on the Core host take a super admin. */
  superAdmin: boolean;
}) {
  // The shared fields, through the values every form holds.
  const values = form as unknown as UseFormReturnType<ProviderFormValues>;
  const Fields = module.Fields;
  const setSource = (source: S) => {
    values.setFieldValue("credential_source", source);
    setCredentialSource(source);
  };
  return (
    <>
      <Select
        {...form.getInputProps("kind")}
        onChange={(value) => {
          if (!value) return;
          const next = value as K;
          const current = values.getValues();
          // Anything but an api key id in the Cicada API key field (a
          // mis-pasted secret, say) is cleared before it can follow
          // into another kind's field and its draft.
          if (
            current.kind === cicadaKind &&
            next !== current.kind &&
            apiKeyIdError(current.credential_id)
          ) {
            values.setFieldValue("credential_id", "");
          }
          values.setFieldValue("kind", next);
          setKind(next);
          // A kind without the selected credential source (a Cicada
          // filesystem provider has no None) moves to the database.
          const offered = credentialSources(next);
          if (!offered.includes(current.credential_source as S)) {
            setSource(
              offered.includes("Database" as S)
                ? ("Database" as S)
                : offered[0],
            );
          }
          // The fields' rules follow the kind: a filled one shows its
          // error under the new rule, an empty one none yet.
          for (const field of CHECKED_ON_KIND_CHANGE) {
            if (values.getValues()[field]) values.validateField(field);
            else values.clearFieldError(field);
          }
        }}
        label="Kind"
        description={kindDescription}
        placeholder="Choose provider kind"
        key={form.key("kind")}
        data={kinds.map((value) => ({
          value,
          label: kindLabel(value),
        }))}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      <Fields
        form={form}
        superAdmin={superAdmin}
        credentialSource={credentialSource}
      />
      {module.auth && credentialSource !== "Identity" && (
        <AuthModeSelect
          auth={module.auth}
          value={authMode}
          onChange={(mode) => {
            values.setFieldValue("auth_mode", mode);
            setAuthMode(mode);
            // The credential's form follows the mode.
            if (values.getValues().credential) {
              values.validateField("credential");
            }
          }}
          comboboxProps={{ withinPortal: false }}
        />
      )}
      {module.auth &&
        labels.credentialId &&
        credentialSource !== "Identity" && (
          <TextInput
            {...form.getInputProps("credential_id")}
            withAsterisk
            label={labels.credentialId.label}
            placeholder={labels.credentialId.placeholder}
            description={labels.credentialId.description}
            key={form.key("credential_id")}
          />
        )}
      {httpWarning && (
        <Alert color="yellow" title="Unencrypted endpoint">
          {httpWarning}
        </Alert>
      )}
      <Select
        {...form.getInputProps("credential_source")}
        onChange={(value) => value && setSource(value as S)}
        label="Credential Storage"
        description={hostPathDescription(
          sourceDescriptions[credentialSource],
          superAdmin,
        )}
        key={form.key("credential_source")}
        data={credentialSources(values.getValues().kind as K).map(
          (source: AnyCredentialSource) =>
            source === "File"
              ? hostFileOption(fileOptionLabel, superAdmin)
              : source === "Identity"
                ? hostSourceOption(
                    "Identity",
                    CREDENTIAL_SOURCE_LABELS.Identity,
                    superAdmin,
                  )
                : { value: source, label: CREDENTIAL_SOURCE_LABELS[source] },
        )}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
    </>
  );
}
