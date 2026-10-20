import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import {
  MAX_POLL_INTERVAL_SECS,
  pollIntervalError,
} from "@/lib/filesystem-provider";
import {
  blockedHostSource,
  credentialValidators,
  labelsFor,
} from "@/lib/kind-modules";
import { httpEndpointWarning } from "@/lib/cicada";
import { providerDraft } from "@/lib/provider-draft";
import {
  type CreateFilesystemProviderValues,
  EndpointField,
  FS_CREDENTIAL_SOURCE_DESCRIPTIONS,
  type FsCredentialSource,
  KIND_MODULES,
  kindLabel,
  kindModule,
  kindValidators,
} from "@/kinds/filesystem-provider";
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
import { ProviderKindInputs } from "./provider-kind-inputs";
import { IdentityFields } from "./identity-fields";
import { plainNameError } from "@/lib/names";

// The draft key stays: a draft from before kinds merges onto these
// (a git provider).
const EMPTY_DRAFT: CreateFilesystemProviderValues = {
  name: "",
  kind: Types.FilesystemProviderKind.Git,
  endpoint: "",
  auth_mode: "ApiKey",
  credential_id: "",
  poll_interval_secs: "300",
  credential_source: "None",
  credential: "",
  encryption_key: "",
  token_path: "",
  jwt_path: "",
};

/** What the draft keeps (see [providerDraft]): never the credential,
 * nor an api key field holding anything but an api key id. The
 * credential file path and the workload identity token file path
 * are kept. */
const DRAFT_FIELDS = {
  keep: [
    "name",
    "kind",
    "auth_mode",
    "poll_interval_secs",
    "credential_source",
    "encryption_key",
    "token_path",
    "jwt_path",
  ],
  endpoints: ["endpoint"],
  cicadaKind: Types.FilesystemProviderKind.Cicada,
} as const;

export default function CreateFilesystemProvider() {
  // The credential itself is never persisted (see the form).
  return (
    <CreateDraftPopover
      label="Create Provider"
      width={600}
      draftKey="create-filesystem-provider-draft-v2"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreateFilesystemProviderForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreateFilesystemProviderForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: CreateFilesystemProviderValues;
  setDraft: (draft: CreateFilesystemProviderValues) => void;
}) {
  const inv = useInvalidate();
  // A token file, a workload identity token file or a local path
  // endpoint (all on the Core host) take a super admin.
  const superAdmin = useUser().data?.super_admin ?? false;
  const { mutate: createFilesystemProvider, isPending } = useWrite(
    "CreateFilesystemProvider",
    {
      onSuccess: () => {
        notifications.show({
          message: "Created filesystem provider.",
          color: "green",
        });
        inv(["ListFilesystemProviders"]);
        setDraft(EMPTY_DRAFT);
        close();
      },
    },
  );
  const [kind, setKind] = useState<Types.FilesystemProviderKind>(
    draft.kind ?? EMPTY_DRAFT.kind,
  );
  const [authMode, setAuthMode] = useState(draft.auth_mode ?? "ApiKey");
  const [credentialSource, setCredentialSource] = useState<FsCredentialSource>(
    draft.credential_source ?? "None",
  );
  const form = useForm<CreateFilesystemProviderValues>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: plainNameError,
      // Dispatched by kind: git takes a super admin's local path,
      // Cicada an http(s) url only.
      endpoint: (endpoint, values) =>
        endpoint.trim().length
          ? kindModule(values.kind).endpointError(endpoint, superAdmin)
          : "Endpoint cannot be empty",
      poll_interval_secs: (poll_interval_secs) =>
        pollIntervalError(poll_interval_secs),
      credential_source: (credential_source, values) =>
        kindModule(values.kind).credentialSources.includes(
          credential_source as FsCredentialSource,
        )
          ? null
          : "A Cicada provider always needs a credential or a workload identity",
      ...credentialValidators<CreateFilesystemProviderValues>(
        (values) => KIND_MODULES[values.kind]?.auth,
      ),
      ...kindValidators(),
    },
    // Shown as typed: a local path endpoint (super admin only), an
    // out of range interval or a malformed Cicada key otherwise only
    // greys out the submit.
    validateInputOnChange: [
      "endpoint",
      "poll_interval_secs",
      "credential_id",
      "credential",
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
  const KindModule = kindModule(kind);
  const labels = labelsFor(KindModule, authMode);
  // Cicada over plain http: allowed, but what travels unencrypted
  // (per auth mode, or with the identity token) is spelled out.
  const httpWarning = KindModule.auth
    ? httpEndpointWarning(
        form.getValues().endpoint,
        credentialSource === "Identity" ? "Identity" : authMode,
        "filesystem",
      )
    : null;
  // A restored draft may still pick a host source (a token file, a
  // workload identity token file): its input stays hidden, and the
  // form cannot be submitted.
  const fileBlocked = blockedHostSource(credentialSource, superAdmin);

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) =>
            createFilesystemProvider({
              name: values.name,
              kind: values.kind,
              endpoint: values.endpoint.trim(),
              // A Cicada provider's api key selects api key auth;
              // signing key auth, a workload identity (and git) send
              // none.
              credential_id:
                KIND_MODULES[values.kind]?.auth &&
                values.auth_mode !== "SigningKey" &&
                values.credential_source !== "Identity"
                  ? values.credential_id.trim() || undefined
                  : undefined,
              // `0` (manual Refresh only) is meaningful: only an
              // empty input falls back to the server default.
              poll_interval_secs:
                values.poll_interval_secs === ""
                  ? undefined
                  : Number(values.poll_interval_secs),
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
              // Cicada only: the kind offers the source.
              jwt_path:
                values.credential_source === "Identity"
                  ? values.jwt_path.trim() || undefined
                  : undefined,
            }),
          )}
        />
      )}
    >
      <DraftFormHeader title="New Filesystem Provider" onClear={clear} />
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
        kinds={Object.values(Types.FilesystemProviderKind)}
        kindLabel={kindLabel}
        kindDescription={KindModule.description}
        cicadaKind={Types.FilesystemProviderKind.Cicada}
        module={{ auth: KindModule.auth, Fields: EndpointField }}
        labels={labels}
        setKind={setKind}
        authMode={authMode}
        setAuthMode={setAuthMode}
        httpWarning={httpWarning}
        credentialSources={(kind) => kindModule(kind).credentialSources}
        credentialSource={credentialSource}
        setCredentialSource={setCredentialSource}
        sourceDescriptions={FS_CREDENTIAL_SOURCE_DESCRIPTIONS}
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
        {...form.getInputProps("poll_interval_secs")}
        label="Poll Interval (seconds)"
        description="How often the sourced filesystems sync from their sources. 0 syncs only on manual Refresh. At most 3153600000 (100 years)."
        min={0}
        max={MAX_POLL_INTERVAL_SECS}
        allowDecimal={false}
        key={form.key("poll_interval_secs")}
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid() || fileBlocked}
      >
        Create Filesystem Provider
      </Button>
    </Stack>
  );
}
