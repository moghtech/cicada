import { fmtUpperCamelcase, useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  CreateSecretProviderValues,
  CredentialSource,
  KIND_MODULES,
  MODE_DESCRIPTIONS,
  kindValidators,
} from "@/secret-provider";
import { EnvironmentMultiSelector } from "@/components/environment-selector";
import EncryptionKeySelector from "@/components/encryption-key-selector";
import {
  ActionIcon,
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
import { CREDENTIAL_SOURCE_DESCRIPTIONS } from "@/encryption-key";

const EMPTY_DRAFT: CreateSecretProviderValues = {
  name: "",
  kind: Types.SecretProviderKind.Vault,
  mode: Types.SecretProviderMode.Map,
  environments: [],
  cache_ttl_secs: "120",
  endpoint: "",
  auth_endpoint: "",
  credential_id: "",
  credential_source: "Database",
  credential: "",
  encryption_key: "",
  token_path: "",
  path: "",
  field: "",
};

export default function CreateSecretProvider() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  // The dropdown unmounts on close, so the in-progress provider
  // lives here (persisted) and is restored when reopened. The
  // credential itself is never persisted.
  const [draft, setDraft] = useLocalStorage<CreateSecretProviderValues>({
    key: "create-secret-provider-draft-v2",
    defaultValue: EMPTY_DRAFT,
    getInitialValueInEffect: false,
  });
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width="640"
      onChange={toggle}
      trapFocus
    >
      <Popover.Target>
        <Button onClick={toggle} rightSection={<Plus size="1rem" />}>
          Create Provider
        </Button>
      </Popover.Target>
      <Popover.Dropdown p="1rem">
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
  const { mutate: createSecretProvider, isPending } = useWrite(
    "CreateSecretProvider",
    {
      onSuccess: () => {
        notifications.show({
          message: "Created secret provider.",
          color: "green",
        });
        inv(["ListSecretProviders"], ["ListEnvironments"]);
        setDraft(EMPTY_DRAFT);
        close();
      },
    },
  );
  const [kind, setKind] = useState(draft.kind);
  const [mode, setMode] = useState(draft.mode);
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
      credential: (credential, values) =>
        values.credential_source === "Database" && !credential
          ? "Credential is required"
          : null,
      token_path: (token_path, values) =>
        values.credential_source === "File" && !token_path?.trim()
          ? "Credential file path is required"
          : null,
      ...kindValidators(),
    },
    // The plaintext credential never reaches localStorage.
    onValuesChange: (values) => setDraft({ ...values, credential: "" }),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setKind(EMPTY_DRAFT.kind);
    setMode(EMPTY_DRAFT.mode);
    setCredentialSource(EMPTY_DRAFT.credential_source);
  };

  const KindModule = KIND_MODULES[kind];

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      mah="calc(100vh - 300px)"
      pr="8px"
      style={{ overflowY: "auto" }}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) =>
            createSecretProvider({
              name: values.name,
              kind: values.kind,
              mode: values.mode,
              environments: values.environments,
              endpoint: values.endpoint,
              auth_endpoint: values.auth_endpoint || undefined,
              credential_id: values.credential_id || undefined,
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
              path: values.path || undefined,
              field: values.field || undefined,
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
          if (value) {
            form.setFieldValue("kind", value as Types.SecretProviderKind);
            setKind(value as Types.SecretProviderKind);
          }
        }}
        label="Kind"
        placeholder="Choose provider kind"
        key={form.key("kind")}
        data={Object.values(Types.SecretProviderKind).map((value) => ({
          value,
          label:
            value === Types.SecretProviderKind.Vault
              ? "Vault / OpenBao"
              : fmtUpperCamelcase(value),
        }))}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      <Select
        {...form.getInputProps("mode")}
        onChange={(value) => {
          if (value) {
            form.setFieldValue("mode", value as Types.SecretProviderMode);
            setMode(value as Types.SecretProviderMode);
          }
        }}
        label="Mode"
        description={MODE_DESCRIPTIONS[mode]}
        key={form.key("mode")}
        data={Object.values(Types.SecretProviderMode).map((value) => ({
          value,
          label: fmtUpperCamelcase(value),
        }))}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      <EnvironmentMultiSelector
        {...form.getInputProps("environments")}
        label="Environments"
        description="The secret environments the provider serves. An environment can only be served by one provider."
        key={form.key("environments")}
        comboboxProps={{ withinPortal: false }}
      />
      {KindModule && <KindModule.Fields form={form} mode={mode} />}
      <Select
        {...form.getInputProps("credential_source")}
        onChange={(value) => {
          if (value) {
            form.setFieldValue("credential_source", value as CredentialSource);
            setCredentialSource(value as CredentialSource);
          }
        }}
        label="Credential Storage"
        description={CREDENTIAL_SOURCE_DESCRIPTIONS[credentialSource]}
        key={form.key("credential_source")}
        data={[
          { value: "Database", label: "Encrypted on Database" },
          { value: "File", label: "File on Core Host" },
        ]}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      {credentialSource === "Database" ? (
        <>
          <PasswordInput
            {...form.getInputProps("credential")}
            withAsterisk
            label={KindModule?.credential.inline}
            placeholder={KindModule?.credential.inlinePlaceholder}
            key={form.key("credential")}
          />
          <EncryptionKeySelector
            label="Credential Encryption Key"
            selected={form.getValues().encryption_key || undefined}
            onSelect={(id) => form.setFieldValue("encryption_key", id)}
            autoSelectDefault
            withinPortal={false}
          />
        </>
      ) : (
        <TextInput
          {...form.getInputProps("token_path")}
          withAsterisk
          label={KindModule?.credential.file}
          placeholder={KindModule?.credential.filePlaceholder}
          key={form.key("token_path")}
        />
      )}
      <NumberInput
        {...form.getInputProps("cache_ttl_secs")}
        label="Cache TTL (seconds)"
        description="How long fetched values are served from the Core memory cache"
        min={0}
        key={form.key("cache_ttl_secs")}
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Secret Provider
      </Button>
    </Stack>
  );
}
