import { ProviderKindInputs } from "./provider-kind-inputs";
import { IdentityFields } from "./identity-fields";
import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import { providerDraft } from "@/lib/provider-draft";
import {
  CreateSecretProviderValues,
  CredentialSource,
  KIND_MODULES,
  kindLabel,
  kindValidators,
} from "@/kinds/secret-provider";
import ResourceSelector from "@/components/resource-selector";
import {
  Button,
  NumberInput,
  PasswordInput,
  Stack,
  TextInput,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Plus } from "lucide-react";
import { useState } from "react";
import {
  CREDENTIAL_SOURCE_DESCRIPTIONS,
  blockedHostSource,
  credentialSourcesOf,
  credentialValidators,
  labelsFor,
  type AuthMode,
} from "@/lib/kind-modules";
import { httpEndpointWarning } from "@/lib/cicada";
import { plainNameError } from "@/lib/names";
import { VAULT_SETTING_FIELDS, vaultSettings } from "@/lib/vault";

const EMPTY_DRAFT: CreateSecretProviderValues = {
  name: "",
  kind: Types.SecretProviderKind.Vault,
  cache_ttl_secs: "120",
  endpoint: "",
  auth_endpoint: "",
  credential_id: "",
  namespace: "",
  kv_mount: "",
  auth_mount: "",
  auth_mode: "ApiKey",
  credential_source: "Database",
  credential: "",
  encryption_key: "",
  token_path: "",
  jwt_path: "",
  role: "",
  federation_idp: "",
  federation_protocol: "",
  project_id: "",
};

/** What the draft keeps (see [providerDraft]): never the credential,
 * nor a credential id but a Cicada api key id. The credential file
 * path is kept, and so is the workload identity (its token file path
 * and companions hold no secret). */
const DRAFT_FIELDS = {
  keep: [
    "name",
    "kind",
    "cache_ttl_secs",
    "namespace",
    "kv_mount",
    "auth_mount",
    "auth_mode",
    "credential_source",
    "encryption_key",
    "token_path",
    "jwt_path",
    "role",
    "federation_idp",
    "federation_protocol",
    "project_id",
  ],
  endpoints: ["endpoint", "auth_endpoint"],
  cicadaKind: Types.SecretProviderKind.Cicada,
} as const;

export default function CreateSecretProvider() {
  // The credential itself is never persisted (see the form).
  return (
    <CreateDraftPopover
      label="Create Provider"
      draftKey="create-secret-provider-draft-v3"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreateSecretProviderForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreateSecretProviderForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: CreateSecretProviderValues;
  setDraft: (draft: CreateSecretProviderValues) => void;
}) {
  const inv = useInvalidate();
  // A credential file (or a workload identity token file) on the
  // Core host takes a super admin.
  const superAdmin = useUser().data?.super_admin ?? false;
  const { mutate: createSecretProvider, isPending } = useWrite(
    "CreateSecretProvider",
    {
      onSuccess: () => {
        notifications.show({
          message: "Created secret provider.",
          color: "green",
        });
        inv(["ListSecretProviders"]);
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
  const form = useForm<CreateSecretProviderValues>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: plainNameError,
      kind: (kind: string) =>
        Object.values(Types.SecretProviderKind).includes(
          kind as Types.SecretProviderKind,
        )
          ? null
          : "Invalid secret provider kind",
      ...credentialValidators<CreateSecretProviderValues>(
        (values) => KIND_MODULES[values.kind]?.auth,
      ),
      ...kindValidators(),
    },
    // Shown as typed: the Cicada endpoint / key / credential checks
    // and the Vault settings otherwise only grey out the submit.
    validateInputOnChange: [
      "endpoint",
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
  const cicada = kind === Types.SecretProviderKind.Cicada;
  const httpWarning = cicada
    ? httpEndpointWarning(
        form.getValues().endpoint,
        credentialSource === "Identity" ? "Identity" : authMode,
        "secret",
      )
    : null;
  // A restored draft may still pick a host source (a credential
  // file, a workload identity token file): its inputs stay hidden,
  // and the form cannot be submitted.
  const fileBlocked = blockedHostSource(credentialSource, superAdmin);

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) => {
            const identity = values.credential_source === "Identity";
            const vault = values.kind === Types.SecretProviderKind.Vault;
            const barbican = values.kind === Types.SecretProviderKind.Barbican;
            const or = (value: string) => value.trim() || undefined;
            createSecretProvider({
              name: values.name,
              kind: values.kind,
              endpoint: values.endpoint,
              // Only Barbican authenticates at a separate endpoint:
              // a leftover from a Barbican draft is never sent.
              auth_endpoint: barbican
                ? values.auth_endpoint || undefined
                : undefined,
              // A Cicada provider's api key selects api key auth;
              // signing key auth sends none, and nor does a workload
              // identity (on any kind).
              credential_id:
                identity ||
                (values.kind === Types.SecretProviderKind.Cicada &&
                  values.auth_mode === "SigningKey")
                  ? undefined
                  : values.credential_id.trim() || undefined,
              // Vault only (Core refuses them on any other kind, an
              // empty one included); empty is unset.
              ...vaultSettings(vault, values),
              credential:
                values.credential_source === "Database"
                  ? values.credential
                  : undefined,
              encryption_key:
                values.credential_source === "Database"
                  ? values.encryption_key || undefined
                  : undefined,
              token_path:
                values.credential_source === "File"
                  ? values.token_path
                  : undefined,
              // The workload identity, with its kind's companions.
              jwt_path: identity ? or(values.jwt_path) : undefined,
              role: identity && vault ? or(values.role) : undefined,
              federation_idp:
                identity && barbican ? or(values.federation_idp) : undefined,
              federation_protocol:
                identity && barbican
                  ? or(values.federation_protocol)
                  : undefined,
              project_id:
                identity && barbican ? or(values.project_id) : undefined,
              // `0` (cache off) is meaningful: only an empty
              // input falls back to the server default.
              cache_ttl_secs:
                values.cache_ttl_secs === ""
                  ? undefined
                  : Number(values.cache_ttl_secs),
            });
          })}
        />
      )}
    >
      <DraftFormHeader title="New Secret Provider" onClear={clear} />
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
        kinds={Object.values(Types.SecretProviderKind)}
        kindLabel={kindLabel}
        cicadaKind={Types.SecretProviderKind.Cicada}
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
        fileOptionLabel="File on Core Host"
        superAdmin={superAdmin}
      />
      {credentialSource === "Database" && (
        <>
          <PasswordInput
            {...form.getInputProps("credential")}
            withAsterisk
            label={labels.credential}
            placeholder={labels.credentialPlaceholder}
            key={form.key("credential")}
          />
          <ResourceSelector
            type="EncryptionKey"
            label="Credential Encryption Key"
            selected={form.getValues().encryption_key || undefined}
            onSelect={(id) => form.setFieldValue("encryption_key", id)}
            autoSelect="default"
            withinPortal={false}
          />
        </>
      )}
      {credentialSource === "File" && !fileBlocked && (
        <TextInput
          {...form.getInputProps("token_path")}
          withAsterisk
          label={labels.tokenPath}
          placeholder={labels.tokenPathPlaceholder}
          key={form.key("token_path")}
        />
      )}
      {credentialSource === "Identity" &&
        !fileBlocked &&
        KindModule.identity && (
          <IdentityFields
            form={form}
            identity={KindModule.identity}
            superAdmin={superAdmin}
          />
        )}
      <NumberInput
        {...form.getInputProps("cache_ttl_secs")}
        label="Cache TTL (seconds)"
        description="How long values fetched by the provider's mappings are served from the Core memory cache"
        min={0}
        max={Number.MAX_SAFE_INTEGER}
        key={form.key("cache_ttl_secs")}
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid() || fileBlocked}
      >
        Create Secret Provider
      </Button>
    </Stack>
  );
}
