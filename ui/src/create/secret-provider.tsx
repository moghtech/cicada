import { useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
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
import { CREDENTIAL_SOURCE_DESCRIPTIONS } from "@/lib/kind-modules";

const EMPTY_DRAFT: CreateSecretProviderValues = {
  name: "",
  kind: Types.SecretProviderKind.Vault,
  cache_ttl_secs: "120",
  endpoint: "",
  auth_endpoint: "",
  credential_id: "",
  credential_source: "Database",
  credential: "",
  password: "",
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
    key: "create-secret-provider-draft-v4",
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
    // The plaintext credential parts never reach localStorage.
    onValuesChange: (values) =>
      setDraft({ ...values, credential: "", password: "" }),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setKind(EMPTY_DRAFT.kind);
    setCredentialSource(EMPTY_DRAFT.credential_source);
  };

  const KindModule = KIND_MODULES[kind];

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
              auth_endpoint: values.auth_endpoint || undefined,
              credential_id: values.credential_id || undefined,
              credential:
                values.credential_source === "Database"
                  ? values.credential
                  : undefined,
              // The second credential part of two-part kinds (the
              // Bitwarden master password), stored with `credential`.
              password:
                values.credential_source === "Database" &&
                KIND_MODULES[values.kind].labels.password
                  ? values.password || undefined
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
          label: kindLabel(value),
        }))}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      <KindModule.Fields form={form} />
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
          {KindModule.CredentialFields ? (
            <KindModule.CredentialFields form={form} />
          ) : (
            <PasswordInput
              {...form.getInputProps("credential")}
              withAsterisk
              label={KindModule.labels.credential}
              placeholder={KindModule.labels.credentialPlaceholder}
              key={form.key("credential")}
            />
          )}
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
        <TextInput
          {...form.getInputProps("token_path")}
          withAsterisk
          label={KindModule.labels.tokenPath}
          placeholder={KindModule.labels.tokenPathPlaceholder}
          key={form.key("token_path")}
        />
      )}
      <NumberInput
        {...form.getInputProps("cache_ttl_secs")}
        label="Cache TTL (seconds)"
        description="How long values fetched by the provider's mappings are served from the Core memory cache"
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
