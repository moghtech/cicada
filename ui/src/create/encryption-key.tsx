import { CopyButton, fmtUpperCamelcase, useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  CIPHER_OPTIONS,
  CreateEncryptionKeyValues,
  KIND_MODULES,
  kindForProviderKind,
  kindInitialValues,
  kindValidators,
} from "@/kinds/encryption-key";
import ResourceSelector from "@/components/resource-selector";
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

const EMPTY_DRAFT: CreateEncryptionKeyValues = {
  name: "",
  kind: Types.EncryptionKeyKind.Memory,
  cipher: Types.EncryptionKeyCipher.XChaCha20Poly1305,
  key: "",
  path: "",
  provider: "",
  ...kindInitialValues(),
};

/** The kind and provider a key is locked to when created from a
 * key provider's page. */
type ProviderLock = {
  kind: Types.EncryptionKeyKind;
  provider: string;
};

export default function CreateEncryptionKey({
  provider,
}: {
  /** Lock the key to this provider (the provider page's keys
   * list): the kind follows the provider's, and neither input
   * is shown. */
  provider?: Types.KeyProviderRecord;
}) {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  const lock: ProviderLock | undefined = provider && {
    kind: kindForProviderKind(provider.kind)!,
    provider: provider.id,
  };
  // The dropdown unmounts on close, so the in-progress key
  // lives here (persisted) and is restored when reopened. A
  // provider page's draft is its own, so it never carries another
  // provider's kind specific fields.
  const [draft, setDraft] = useLocalStorage<CreateEncryptionKeyValues>({
    key: provider
      ? `create-encryption-key-draft-v3-${provider.id}`
      : "create-encryption-key-draft-v3",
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
          Create Key
        </Button>
      </Popover.Target>
      <Popover.Dropdown p="1rem" mah="calc(100vh - 300px)">
        <CreateEncryptionKeyForm
          close={close}
          draft={draft}
          setDraft={setDraft}
          lock={lock}
        />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreateEncryptionKeyForm({
  close,
  draft,
  setDraft,
  lock,
}: {
  close: () => void;
  draft: CreateEncryptionKeyValues;
  setDraft: (draft: CreateEncryptionKeyValues) => void;
  lock?: ProviderLock;
}) {
  // The locked kind / provider override whatever the draft holds.
  const empty: CreateEncryptionKeyValues = { ...EMPTY_DRAFT, ...lock };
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
        setDraft(empty);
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
  const [kind, setKind] = useState(lock?.kind ?? draft.kind);
  const moduleValidators = kindValidators();
  const form = useForm<CreateEncryptionKeyValues>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft, ...lock },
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
      provider: (provider, values) =>
        KIND_MODULES[values.kind] && !provider
          ? "Remote keys need a key provider"
          : null,
    },
    // Pre-existing `key` is master key material: it may never sit
    // in localStorage, so it is stripped from the draft.
    onValuesChange: (values) => setDraft({ ...values, key: "" }),
  });
  const clear = () => {
    form.setValues(empty);
    form.resetDirty(empty);
    setDraft(empty);
    setKind(empty.kind);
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
            // typed under other kinds survive in the form and
            // would fail the server's cross-field validation.
            // Empty strings mean "not set" and are stripped so
            // optional typed fields (ids) deserialize as null.
            const module = KIND_MODULES[values.kind];
            const fields = new Set(["name", "kind", "cipher"]);
            if (!module?.hideKeyInput) fields.add("key");
            if (
              values.kind === Types.EncryptionKeyKind.Disk ||
              values.kind === Types.EncryptionKeyKind.Vault
            ) {
              fields.add("path");
            }
            if (module) fields.add("provider");
            for (const field of Object.keys(module?.initialValues ?? {})) {
              fields.add(field);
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
      {!lock && (
        <Select
          {...form.getInputProps("kind")}
          onChange={(value) => {
            if (value) {
              form.setFieldValue("kind", value as Types.EncryptionKeyKind);
              setKind(value as Types.EncryptionKeyKind);
              // Providers are kind specific: a provider picked under
              // the previous kind would fail the server's kind check.
              form.setFieldValue("provider", "");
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
      )}
      <Select
        {...form.getInputProps("cipher")}
        label="Cipher"
        description="The AEAD cipher data under the key is encrypted with. Changeable later; each ciphertext records its own."
        key={form.key("cipher")}
        data={CIPHER_OPTIONS}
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
        <>
          {!lock && (
            <ResourceSelector
              type="KeyProvider"
              label="Key Provider"
              kind={KindModule.providerKind}
              selected={form.getValues().provider || undefined}
              onSelect={(id) => form.setFieldValue("provider", id)}
              autoSelect="first"
              placeholder={`Select ${KindModule.providerKind} provider`}
              emptyText={`No ${KindModule.providerKind} providers.`}
              withinPortal={false}
            />
          )}
          {KindModule.Fields && <KindModule.Fields form={form} />}
        </>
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
