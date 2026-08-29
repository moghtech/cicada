import { CopyButton, fmtUpperCamelcase, useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  CreateEncryptionKeyValues,
  KIND_MODULES,
  KeyCredentialSource,
  kindInitialValues,
  kindSecretFields,
  kindValidators,
} from "@/encryption-key";
import EncryptionKeySelector from "@/components/encryption-key-selector";
import {
  ActionIcon,
  Button,
  Flex,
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
import { CircleCheckBig, Plus, X } from "lucide-react";
import { useState } from "react";
import { CREDENTIAL_SOURCE_DESCRIPTIONS } from "@/encryption-key";

const EMPTY_DRAFT: CreateEncryptionKeyValues = {
  name: "",
  kind: Types.EncryptionKeyKind.Memory,
  key: "",
  path: "",
  credential_source: "Database",
  credential_encryption_key: "",
  ...kindInitialValues(),
};

export default function CreateEncryptionKey() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  // The dropdown unmounts on close, so the in-progress key
  // lives here (persisted) and is restored when reopened.
  const [draft, setDraft] = useLocalStorage<CreateEncryptionKeyValues>({
    key: "create-encryption-key-draft-v2",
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
        <Button onClick={toggle} rightSection={<Plus size="1rem" />}>
          Create Encryption Key
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={{ overflowY: "auto" }}
      >
        <CreateEncryptionKeyForm
          close={close}
          draft={draft}
          setDraft={setDraft}
        />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreateEncryptionKeyForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: CreateEncryptionKeyValues;
  setDraft: (draft: CreateEncryptionKeyValues) => void;
}) {
  const inv = useInvalidate();
  const [created, setCreated] = useState<Types.EncryptionKeyRecord | null>(
    null,
  );
  const { mutate: createEncryptionKey, isPending } = useWrite(
    "CreateEncryptionKey",
    {
      onSuccess: (key) => {
        notifications.show({
          message: "Created encryption key.",
          color: "green",
        });
        inv(["ListEncryptionKeys"]);
        setDraft(EMPTY_DRAFT);
        if (
          key &&
          (key.kind === Types.EncryptionKeyKind.Memory ||
            KIND_MODULES[key.kind]?.showCreatedKey)
        ) {
          setCreated(key);
        } else {
          close();
        }
      },
    },
  );
  const [kind, setKind] = useState(draft.kind);
  const [credentialSource, setCredentialSource] = useState<KeyCredentialSource>(
    (draft.credential_source as KeyCredentialSource) ?? "Database",
  );
  const moduleValidators = kindValidators();
  const form = useForm<CreateEncryptionKeyValues>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      kind: (kind: string) =>
        Object.values(Types.EncryptionKeyKind).includes(
          kind as Types.EncryptionKeyKind,
        )
          ? null
          : "Invalid encryption key kind",
      ...moduleValidators,
      // `path` is shared between the built-in Disk kind and kind
      // modules (Vault's KV location), so the checks are combined
      // by hand rather than through the spread.
      path: (path, values) =>
        values.kind === Types.EncryptionKeyKind.Disk && !path.trim()
          ? "Path is required for Disk keys"
          : (moduleValidators.path?.(path, values) ?? null),
      credential_encryption_key: (credential_encryption_key, values) =>
        KIND_MODULES[values.kind] &&
        values.credential_source === "Database" &&
        !credential_encryption_key
          ? "Database-stored credentials need a bootstrap key"
          : null,
    },
    // Pre-existing `key` is master key material, and the modules'
    // secretFields are credentials: none of them may ever sit in
    // localStorage, so they are stripped from the draft.
    onValuesChange: (values) =>
      setDraft({
        ...values,
        key: "",
        ...Object.fromEntries(kindSecretFields().map((field) => [field, ""])),
      }),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setKind(EMPTY_DRAFT.kind);
    setCredentialSource(EMPTY_DRAFT.credential_source as KeyCredentialSource);
  };

  if (created?.key) {
    return (
      <Flex direction="column" gap="1rem">
        <Text>
          Save the encryption key. It cannot be retrieved again later.
        </Text>
        <Flex gap="md" align="center" w="100%">
          <TextInput value={created.key} w="100%" disabled />
          <CopyButton content={created.key} />
        </Flex>
        <Button
          leftSection={<CircleCheckBig size="1rem" />}
          onClick={() => close()}
        >
          Done
        </Button>
      </Flex>
    );
  }

  const KindModule = KIND_MODULES[kind];

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) => {
            // Only the selected kind's fields are sent: values
            // typed under other kinds (or the unselected
            // credential source) survive in the form and would
            // fail the server's cross-field validation. Empty
            // strings mean "not set" and are stripped so optional
            // typed fields (ids) deserialize as null.
            const module = KIND_MODULES[values.kind];
            const fields = new Set(["name", "kind"]);
            if (!module?.hideKeyInput) fields.add("key");
            if (
              values.kind === Types.EncryptionKeyKind.Disk ||
              values.kind === Types.EncryptionKeyKind.Vault
            ) {
              fields.add("path");
            }
            for (const field of Object.keys(module?.initialValues ?? {})) {
              fields.add(field);
            }
            if (module) {
              if (values.credential_source === "Database") {
                for (const field of [
                  "token_path",
                  "certificate_path",
                  "certificate_key_path",
                ]) {
                  fields.delete(field);
                }
                fields.add("credential_encryption_key");
              } else {
                for (const field of kindSecretFields()) {
                  fields.delete(field);
                }
              }
            }
            createEncryptionKey(
              Object.fromEntries(
                Object.entries(values).filter(
                  ([field, value]) => fields.has(field) && value !== "",
                ),
              ) as CreateEncryptionKeyValues,
            );
          })}
        />
      )}
    >
      <Group justify="space-between">
        <Text fw="bold">New Encryption Key</Text>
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
            form.setFieldValue("kind", value as Types.EncryptionKeyKind);
            setKind(value as Types.EncryptionKeyKind);
          }
        }}
        label="Kind"
        placeholder="Choose key kind"
        key={form.key("kind")}
        data={Object.values(Types.EncryptionKeyKind).map((value) => ({
          value,
          label: fmtUpperCamelcase(value),
        }))}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      {kind === Types.EncryptionKeyKind.Disk && (
        <TextInput
          {...form.getInputProps("path")}
          withAsterisk
          label="Key File Path"
          placeholder="Path to key file on the Core host"
          key={form.key("path")}
        />
      )}
      {KindModule && (
        <KindModule.Fields
          form={form}
          credentialSource={credentialSource}
          credentialSelect={
            <>
              <Select
                {...form.getInputProps("credential_source")}
                onChange={(value) => {
                  if (value) {
                    form.setFieldValue("credential_source", value);
                    setCredentialSource(value as KeyCredentialSource);
                  }
                }}
                label="Credential Storage"
                description={CREDENTIAL_SOURCE_DESCRIPTIONS[credentialSource]}
                key={form.key("credential_source")}
                data={[
                  { value: "Database", label: "Encrypted on Database" },
                  { value: "File", label: "Files on Core Host" },
                ]}
                allowDeselect={false}
                comboboxProps={{ withinPortal: false }}
              />
              {credentialSource === "Database" && (
                <EncryptionKeySelector
                  label="Credential Encryption Key"
                  selected={
                    form.getValues().credential_encryption_key || undefined
                  }
                  onSelect={(id) =>
                    form.setFieldValue("credential_encryption_key", id)
                  }
                  kinds={[
                    Types.EncryptionKeyKind.Disk,
                    Types.EncryptionKeyKind.Memory,
                  ]}
                  placeholder="Local key to encrypt the credential"
                  withinPortal={false}
                />
              )}
            </>
          }
        />
      )}
      {!KindModule?.hideKeyInput && (
        <TextInput
          {...form.getInputProps("key")}
          label="Pre-existing Key (Optional)"
          placeholder="Enter encryption key"
          key={form.key("key")}
        />
      )}
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Encryption Key
      </Button>
    </Stack>
  );
}
