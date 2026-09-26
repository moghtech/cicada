import { useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import { hostFileOption, hostPathDescription } from "@/lib/host-paths";
import {
  CREDENTIAL_SOURCE_DESCRIPTIONS,
  CreateKeyProviderValues,
  CredentialSource,
  KIND_MODULES,
  kindLabel,
  kindSecretFields,
  kindValidators,
} from "@/kinds/key-provider";
import ResourceSelector from "@/components/resource-selector";
import {
  ActionIcon,
  Button,
  Group,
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

const EMPTY_DRAFT: CreateKeyProviderValues = {
  name: "",
  kind: Types.KeyProviderKind.Vault,
  endpoint: "",
  auth_endpoint: "",
  kms_id: "",
  credential_id: "",
  credential_source: "Database",
  credential: "",
  certificate: "",
  certificate_key: "",
  encryption_key: "",
  token_path: "",
  certificate_path: "",
  certificate_key_path: "",
};

export default function CreateKeyProvider() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  // The dropdown unmounts on close, so the in-progress provider
  // lives here (persisted) and is restored when reopened. The
  // credential itself is never persisted.
  const [draft, setDraft] = useLocalStorage<CreateKeyProviderValues>({
    key: "create-key-provider-draft-v1",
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
        <CreateKeyProviderForm
          close={close}
          draft={draft}
          setDraft={setDraft}
        />
      </Popover.Dropdown>
    </Popover>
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
  // Credential files on the Core host take a super admin.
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
  const [credentialSource, setCredentialSource] = useState<CredentialSource>(
    draft.credential_source ?? "Database",
  );
  const form = useForm<CreateKeyProviderValues>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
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
    // The plaintext credential parts never reach localStorage.
    onValuesChange: (values) =>
      setDraft({
        ...values,
        ...(Object.fromEntries(
          kindSecretFields().map((field) => [field, ""]),
        ) as Partial<CreateKeyProviderValues>),
      }),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setKind(EMPTY_DRAFT.kind);
    setCredentialSource(EMPTY_DRAFT.credential_source);
  };

  const KindModule = KIND_MODULES[kind];
  // A restored draft may still pick the file source: its inputs
  // stay hidden, and the form cannot be submitted.
  const fileBlocked = credentialSource === "File" && !superAdmin;

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) => {
            const inline = values.credential_source === "Database";
            const or = (value: string) => value || undefined;
            createKeyProvider({
              name: values.name,
              kind: values.kind,
              endpoint: values.endpoint,
              auth_endpoint: or(values.auth_endpoint),
              kms_id: or(values.kms_id),
              credential_id: or(values.credential_id),
              credential: inline ? or(values.credential) : undefined,
              certificate: inline ? or(values.certificate) : undefined,
              certificate_key: inline ? or(values.certificate_key) : undefined,
              encryption_key: inline ? or(values.encryption_key) : undefined,
              token_path: inline ? undefined : or(values.token_path),
              certificate_path: inline
                ? undefined
                : or(values.certificate_path),
              certificate_key_path: inline
                ? undefined
                : or(values.certificate_key_path),
            });
          })}
        />
      )}
    >
      <Group justify="space-between">
        <Text fw="bold">New Key Provider</Text>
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
            form.setFieldValue("kind", value as Types.KeyProviderKind);
            setKind(value as Types.KeyProviderKind);
          }
        }}
        label="Kind"
        placeholder="Choose provider kind"
        key={form.key("kind")}
        data={Object.values(Types.KeyProviderKind).map((value) => ({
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
        description={hostPathDescription(
          CREDENTIAL_SOURCE_DESCRIPTIONS[credentialSource],
          superAdmin,
        )}
        key={form.key("credential_source")}
        data={[
          { value: "Database", label: "Encrypted on Database" },
          hostFileOption("Files on Core Host", superAdmin),
        ]}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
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
      {!fileBlocked && (
        <KindModule.CredentialFields
          form={form}
          credentialSource={credentialSource}
        />
      )}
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
