import { ProviderKindInputs } from "./provider-kind-inputs";
import { IdentityFields } from "./identity-fields";
import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import {
  CREDENTIAL_SOURCE_DESCRIPTIONS,
  CreateKeyProviderValues,
  CredentialSource,
  KIND_MODULES,
  kindLabel,
  kindValidators,
} from "@/kinds/key-provider";
import ResourceSelector from "@/components/resource-selector";
import { Button, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Plus } from "lucide-react";
import { useState } from "react";
import {
  blockedHostSource,
  credentialSourcesOf,
  labelsFor,
  type AuthMode,
} from "@/lib/kind-modules";
import { httpEndpointWarning } from "@/lib/cicada";
import { kmsHttpWarning } from "@/lib/key-provider";
import { providerDraft } from "@/lib/provider-draft";
import { plainNameError } from "@/lib/names";
import { VAULT_SETTING_FIELDS, vaultSettings } from "@/lib/vault";

const EMPTY_DRAFT: CreateKeyProviderValues = {
  name: "",
  kind: Types.KeyProviderKind.Vault,
  endpoint: "",
  auth_endpoint: "",
  kms_id: "",
  credential_id: "",
  namespace: "",
  kv_mount: "",
  auth_mount: "",
  auth_mode: "ApiKey",
  credential_source: "Database",
  credential: "",
  certificate: "",
  certificate_key: "",
  encryption_key: "",
  token_path: "",
  certificate_path: "",
  certificate_key_path: "",
  jwt_path: "",
  role: "",
  federation_idp: "",
  federation_protocol: "",
  project_id: "",
};

/** What the draft keeps (see [providerDraft]): never a credential
 * part (token, certificate, certificate key), nor a credential id but
 * a Cicada api key id. The credential file paths are kept, and so is
 * the workload identity (its token file path and companions hold no
 * secret). */
const DRAFT_FIELDS = {
  keep: [
    "name",
    "kind",
    "kms_id",
    "namespace",
    "kv_mount",
    "auth_mount",
    "auth_mode",
    "credential_source",
    "encryption_key",
    "token_path",
    "certificate_path",
    "certificate_key_path",
    "jwt_path",
    "role",
    "federation_idp",
    "federation_protocol",
    "project_id",
  ],
  endpoints: ["endpoint", "auth_endpoint"],
  cicadaKind: Types.KeyProviderKind.Cicada,
} as const;

export default function CreateKeyProvider() {
  // The credential itself is never persisted (see the form).
  return (
    <CreateDraftPopover
      label="Create Provider"
      draftKey="create-key-provider-draft-v1"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreateKeyProviderForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreateKeyProviderForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: CreateKeyProviderValues;
  setDraft: (draft: CreateKeyProviderValues) => void;
}) {
  const inv = useInvalidate();
  // Credential files (and a workload identity token file) on the
  // Core host take a super admin.
  const superAdmin = useUser().data?.super_admin ?? false;
  const { mutate: createKeyProvider, isPending } = useWrite(
    "CreateKeyProvider",
    {
      onSuccess: () => {
        notifications.show({
          message: "Created key provider.",
          color: "green",
        });
        inv(["ListKeyProviders"]);
        setDraft(EMPTY_DRAFT);
        close();
      },
    },
  );
  const [kind, setKind] = useState(draft.kind);
  const [authMode, setAuthMode] = useState<AuthMode>(
    draft.auth_mode ?? "ApiKey",
  );
  const [credentialSource, setCredentialSource] = useState<CredentialSource>(
    draft.credential_source ?? "Database",
  );
  const form = useForm<CreateKeyProviderValues>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: plainNameError,
      kind: (kind: string) =>
        Object.values(Types.KeyProviderKind).includes(
          kind as Types.KeyProviderKind,
        )
          ? null
          : "Invalid key provider kind",
      encryption_key: (encryption_key, values) =>
        values.credential_source === "Database" && !encryption_key
          ? "Database-stored credentials need a bootstrap key"
          : null,
      ...kindValidators(),
    },
    // Shown as typed: the Cicada endpoint / key / credential checks,
    // the OVH KMS token endpoint and the Vault settings otherwise
    // only grey out the submit.
    validateInputOnChange: [
      "endpoint",
      "auth_endpoint",
      "credential_id",
      "credential",
      ...VAULT_SETTING_FIELDS,
    ],
    onValuesChange: (values) =>
      setDraft(providerDraft(values, EMPTY_DRAFT, DRAFT_FIELDS)),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setKind(EMPTY_DRAFT.kind);
    setAuthMode(EMPTY_DRAFT.auth_mode);
    setCredentialSource(EMPTY_DRAFT.credential_source);
  };

  const KindModule = KIND_MODULES[kind];
  const labels = labelsFor(KindModule, authMode);
  const identity = credentialSource === "Identity";
  // Plain http: allowed, but what travels unencrypted is spelled
  // out (for Cicada, per auth mode or with the identity token).
  const httpWarning = KindModule.auth
    ? httpEndpointWarning(
        form.getValues().endpoint,
        identity ? "Identity" : authMode,
        "key",
      )
    : kmsHttpWarning(
        form.getValues().endpoint,
        kind === Types.KeyProviderKind.Barbican ||
          kind === Types.KeyProviderKind.OvhKms
          ? form.getValues().auth_endpoint
          : null,
      );
  // A restored draft may still pick a host source (files, a
  // workload identity token file): its inputs stay hidden, and the
  // form cannot be submitted.
  const fileBlocked = blockedHostSource(credentialSource, superAdmin);

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) => {
            const inline = values.credential_source === "Database";
            const files = values.credential_source === "File";
            const identity = values.credential_source === "Identity";
            const or = (value: string) => value || undefined;
            const ovh = values.kind === Types.KeyProviderKind.OvhKms;
            const vault = values.kind === Types.KeyProviderKind.Vault;
            const barbican = values.kind === Types.KeyProviderKind.Barbican;
            // An OVH KMS service account: its client id, whose
            // credential is the client secret (no certificate).
            const clientId = ovh ? or(values.credential_id.trim()) : undefined;
            const certificate = ovh && !clientId;
            createKeyProvider({
              name: values.name,
              kind: values.kind,
              endpoint: values.endpoint,
              // Only Barbican authenticates at a separate endpoint,
              // and an OVH KMS service account at its token endpoint;
              // only OVH KMS names a domain and takes an mTLS
              // certificate: a leftover from another kind's draft is
              // never sent.
              auth_endpoint:
                barbican || clientId ? or(values.auth_endpoint) : undefined,
              kms_id: ovh ? or(values.kms_id) : undefined,
              // A Cicada provider's api key selects api key auth;
              // signing key auth sends none, and nor does a workload
              // identity (on any kind). OVH KMS: the client id.
              credential_id: ovh
                ? clientId
                : identity ||
                    (KIND_MODULES[values.kind].auth &&
                      values.auth_mode === "SigningKey")
                  ? undefined
                  : or(values.credential_id.trim()),
              // Vault only (Core refuses them on any other kind, an
              // empty one included); empty is unset.
              ...vaultSettings(vault, values),
              credential: inline ? or(values.credential) : undefined,
              certificate:
                inline && certificate ? or(values.certificate) : undefined,
              certificate_key:
                inline && certificate ? or(values.certificate_key) : undefined,
              encryption_key: inline ? or(values.encryption_key) : undefined,
              token_path: files ? or(values.token_path) : undefined,
              certificate_path:
                files && certificate ? or(values.certificate_path) : undefined,
              certificate_key_path:
                files && certificate
                  ? or(values.certificate_key_path)
                  : undefined,
              // The workload identity, with its kind's companions.
              jwt_path: identity ? or(values.jwt_path.trim()) : undefined,
              role: identity && vault ? or(values.role.trim()) : undefined,
              federation_idp:
                identity && barbican
                  ? or(values.federation_idp.trim())
                  : undefined,
              federation_protocol:
                identity && barbican
                  ? or(values.federation_protocol.trim())
                  : undefined,
              project_id:
                identity && barbican ? or(values.project_id.trim()) : undefined,
            });
          })}
        />
      )}
    >
      <DraftFormHeader title="New Key Provider" onClear={clear} />
      <TextInput
        {...form.getInputProps("name")}
        withAsterisk
        autoFocus
        label="Name"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <ProviderKindInputs
        form={form}
        kinds={Object.values(Types.KeyProviderKind)}
        kindLabel={kindLabel}
        cicadaKind={Types.KeyProviderKind.Cicada}
        module={KindModule}
        labels={labels}
        setKind={setKind}
        authMode={authMode}
        setAuthMode={setAuthMode}
        httpWarning={httpWarning}
        credentialSources={(kind) => credentialSourcesOf(KIND_MODULES[kind])}
        credentialSource={credentialSource}
        setCredentialSource={setCredentialSource}
        sourceDescriptions={CREDENTIAL_SOURCE_DESCRIPTIONS}
        fileOptionLabel="Files on Core Host"
        superAdmin={superAdmin}
      />
      {credentialSource === "Database" && (
        <ResourceSelector
          type="EncryptionKey"
          label="Bootstrap Key"
          selected={form.getValues().encryption_key || undefined}
          onSelect={(id) => form.setFieldValue("encryption_key", id)}
          placeholder="Key to encrypt the credential"
          withinPortal={false}
        />
      )}
      {!fileBlocked &&
        (credentialSource === "Identity" ? (
          KindModule.identity && (
            <IdentityFields
              form={form}
              identity={KindModule.identity}
              superAdmin={superAdmin}
            />
          )
        ) : (
          <KindModule.CredentialFields
            form={form}
            credentialSource={credentialSource}
            authMode={authMode}
          />
        ))}
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid() || fileBlocked}
      >
        Create Key Provider
      </Button>
    </Stack>
  );
}
