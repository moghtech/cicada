import { useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import {
  CreateSecretProviderValues,
  CredentialSource,
  KIND_MODULES,
  kindLabel,
  kindValidators,
} from "@/kinds/secret-provider";
import ResourceSelector from "@/components/resource-selector";
import {
  ActionIcon,
  Alert,
  Button,
  Group,
  NumberInput,
  PasswordInput,
  Popover,
  Select,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure, useLocalStorage } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Plus, X } from "lucide-react";
import { useState } from "react";
import {
  CREDENTIAL_SOURCE_DESCRIPTIONS,
  labelsFor,
  type AuthMode,
} from "@/lib/kind-modules";
import { hostFileOption, hostPathDescription } from "@/lib/host-paths";
import {
  apiKeyIdError,
  httpEndpointWarning,
  looksLikeSecret,
} from "@/lib/cicada";
import AuthModeSelect from "@/components/auth-mode-select";

/** The fields whose rules follow the kind. */
const CHECKED_ON_KIND_CHANGE = [
  "credential",
  "credential_id",
  "endpoint",
] as const;

const EMPTY_DRAFT: CreateSecretProviderValues = {
  name: "",
  kind: Types.SecretProviderKind.Vault,
  cache_ttl_secs: "120",
  endpoint: "",
  auth_endpoint: "",
  credential_id: "",
  auth_mode: "ApiKey",
  credential_source: "Database",
  credential: "",
  encryption_key: "",
  token_path: "",
};

export default function CreateSecretProvider() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  // The dropdown unmounts on close, so the in-progress provider
  // lives here (persisted) and is restored when reopened. The
  // credential itself is never persisted.
  const [draft, setDraft] = useLocalStorage<CreateSecretProviderValues>({
    key: "create-secret-provider-draft-v3",
    defaultValue: EMPTY_DRAFT,
    getInitialValueInEffect: false,
  });
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width="500"
      onChange={toggle}
      trapFocus
    >
      <Popover.Target>
        <Button onClick={toggle} leftSection={<Plus size="1rem" />}>
          Create Provider
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={{ overflowY: "auto" }}
      >
        <CreateSecretProviderForm
          close={close}
          draft={draft}
          setDraft={setDraft}
        />
      </Popover.Dropdown>
    </Popover>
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
  // A credential file on the Core host takes a super admin.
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
      name: (name) => (name.length ? null : "Name cannot be empty"),
      kind: (kind: string) =>
        Object.values(Types.SecretProviderKind).includes(
          kind as Types.SecretProviderKind,
        )
          ? null
          : "Invalid secret provider kind",
      // Required, then (kinds with auth modes) the credential's form
      // for the selected mode. The kind is read from the values: the
      // validators are fixed at the first render.
      credential: (credential, values) =>
        values.credential_source !== "Database"
          ? null
          : !credential
            ? "Credential is required"
            : (KIND_MODULES[values.kind]?.auth?.credentialError(
                credential,
                values.auth_mode ?? "ApiKey",
              ) ?? null),
      token_path: (token_path, values) =>
        values.credential_source === "File" && !token_path?.trim()
          ? "Credential file path is required"
          : null,
      ...kindValidators(),
    },
    // Shown as typed: the Cicada endpoint / key / credential checks
    // otherwise only grey out the submit.
    validateInputOnChange: ["endpoint", "credential_id", "credential"],
    // The plaintext credential never reaches localStorage, nor does
    // a secret mis-pasted as the credential id (whatever the kind),
    // nor anything but an api key id as the Cicada API key.
    onValuesChange: (values) =>
      setDraft({
        ...values,
        credential: "",
        credential_id:
          looksLikeSecret(values.credential_id) ||
          (values.kind === Types.SecretProviderKind.Cicada &&
            apiKeyIdError(values.credential_id))
            ? ""
            : values.credential_id,
      }),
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
    ? httpEndpointWarning(form.getValues().endpoint, authMode, "secret")
    : null;
  // A restored draft may still pick the file source: its input
  // stays hidden, and the form cannot be submitted.
  const fileBlocked = credentialSource === "File" && !superAdmin;

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) =>
            createSecretProvider({
              name: values.name,
              kind: values.kind,
              endpoint: values.endpoint,
              // Only Barbican authenticates at a separate endpoint:
              // a leftover from a Barbican draft is never sent.
              auth_endpoint:
                values.kind === Types.SecretProviderKind.Barbican
                  ? values.auth_endpoint || undefined
                  : undefined,
              // A Cicada provider's api key selects api key auth;
              // signing key auth sends none.
              credential_id:
                values.kind !== Types.SecretProviderKind.Cicada ||
                values.auth_mode !== "SigningKey"
                  ? values.credential_id.trim() || undefined
                  : undefined,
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
              // `0` (cache off) is meaningful: only an empty
              // input falls back to the server default.
              cache_ttl_secs:
                values.cache_ttl_secs === ""
                  ? undefined
                  : Number(values.cache_ttl_secs),
            }),
          )}
        />
      )}
    >
      <Group justify="space-between">
        <Text fw="bold">New Secret Provider</Text>
        <Tooltip label="Clear draft">
          <ActionIcon
            variant="subtle"
            color="gray"
            onClick={clear}
            aria-label="Clear draft"
          >
            <X size="1rem" />
          </ActionIcon>
        </Tooltip>
      </Group>
      <TextInput
        {...form.getInputProps("name")}
        withAsterisk
        autoFocus
        label="Name"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <Select
        {...form.getInputProps("kind")}
        onChange={(value) => {
          if (!value) return;
          const next = value as Types.SecretProviderKind;
          const values = form.getValues();
          // Anything but an api key id in the Cicada API key field (a
          // mis-pasted secret, say) is cleared before it can follow
          // into another kind's field and its draft.
          if (
            values.kind === Types.SecretProviderKind.Cicada &&
            next !== values.kind &&
            apiKeyIdError(values.credential_id)
          ) {
            form.setFieldValue("credential_id", "");
          }
          form.setFieldValue("kind", next);
          setKind(next);
          // The fields' rules follow the kind: a filled one shows its
          // error under the new rule, an empty one none yet.
          for (const field of CHECKED_ON_KIND_CHANGE) {
            if (form.getValues()[field]) form.validateField(field);
            else form.clearFieldError(field);
          }
        }}
        label="Kind"
        placeholder="Choose provider kind"
        key={form.key("kind")}
        data={Object.values(Types.SecretProviderKind).map((value) => ({
          value,
          label: kindLabel(value),
        }))}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      <KindModule.Fields form={form} />
      {KindModule.auth && (
        <AuthModeSelect
          auth={KindModule.auth}
          value={authMode}
          onChange={(mode) => {
            form.setFieldValue("auth_mode", mode);
            setAuthMode(mode);
            // The credential's form follows the mode.
            if (form.getValues().credential) form.validateField("credential");
          }}
          comboboxProps={{ withinPortal: false }}
        />
      )}
      {KindModule.auth && labels.credentialId && (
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
        onChange={(value) => {
          if (value) {
            form.setFieldValue("credential_source", value as CredentialSource);
            setCredentialSource(value as CredentialSource);
          }
        }}
        label="Credential Storage"
        description={hostPathDescription(
          CREDENTIAL_SOURCE_DESCRIPTIONS[credentialSource],
          superAdmin,
        )}
        key={form.key("credential_source")}
        data={[
          { value: "Database", label: "Encrypted on Database" },
          hostFileOption("File on Core Host", superAdmin),
        ]}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      {credentialSource === "Database" ? (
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
      ) : (
        !fileBlocked && (
          <TextInput
            {...form.getInputProps("token_path")}
            withAsterisk
            label={labels.tokenPath}
            placeholder={labels.tokenPathPlaceholder}
            key={form.key("token_path")}
          />
        )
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
