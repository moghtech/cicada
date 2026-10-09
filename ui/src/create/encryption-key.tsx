import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { fmtUpperCamelcase, RevealOnce } from "mogh_ui";
import { useInvalidate, useRead, useUser, useWrite } from "@/lib/hooks";
import { DISK_PATH_SUPER_ADMIN } from "@/lib/host-paths";
import {
  CIPHER_OPTIONS,
  CreateEncryptionKeyValues,
  kindInitialValues,
  kindValidators,
  providerModule,
  type KeyProviderSettings,
} from "@/kinds/encryption-key";
import ResourceSelector from "@/components/resource-selector";
import { Button, PasswordInput, Select, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Plus } from "lucide-react";
import { useState } from "react";
import { plainNameError } from "@/lib/names";

const EMPTY_DRAFT: CreateEncryptionKeyValues = {
  name: "",
  kind: Types.EncryptionKeyKind.Memory,
  cipher: Types.EncryptionKeyCipher.XChaCha20Poly1305,
  key: "",
  path: "",
  provider: "",
  ...kindInitialValues(),
};

/** The provider a key is locked to when created from a key
 * provider's page: always an External key on that provider. Its
 * kind is known up front, so it never has to be read. */
type ProviderLock = {
  provider: string;
  providerKind: Types.KeyProviderKind;
  /** The settings its kind's validators read (a Vault KV mount). */
  settings: KeyProviderSettings;
};

/** The form values a lock pins. */
function lockedValues(lock: ProviderLock | undefined) {
  return (
    lock && { kind: Types.EncryptionKeyKind.External, provider: lock.provider }
  );
}

export default function CreateEncryptionKey({
  provider,
}: {
  /** Lock the key to this provider (the provider page's keys
   * list): the kind is External, and neither input is shown. */
  provider?: Types.KeyProviderRecord;
}) {
  const lock: ProviderLock | undefined = provider && {
    provider: provider.id,
    providerKind: provider.kind,
    settings: { kv_mount: provider.kv_mount },
  };
  // A provider page's draft is its own, so it never carries another
  // provider's kind specific fields. v4: the remote kinds collapsed
  // into External, so older drafts may hold kinds that no longer
  // exist.
  return (
    <CreateDraftPopover
      label="Create Key"
      draftKey={
        provider
          ? `create-encryption-key-draft-v4-${provider.id}`
          : "create-encryption-key-draft-v4"
      }
      emptyDraft={EMPTY_DRAFT}
      scroll={false}
    >
      {(props) => <CreateEncryptionKeyForm {...props} lock={lock} />}
    </CreateDraftPopover>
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
  const empty: CreateEncryptionKeyValues = {
    ...EMPTY_DRAFT,
    ...lockedValues(lock),
  };
  const inv = useInvalidate();
  // A Disk key's file is a path on the Core host: only a super admin
  // creates one.
  const superAdmin = useUser().data?.super_admin ?? false;
  const [created, setCreated] = useState<Types.EncryptionKeyRecord | null>(
    null,
  );
  const [kind, setKind] = useState(lock ? empty.kind : draft.kind);
  const [provider, setProvider] = useState(lock?.provider ?? draft.provider);
  const external = kind === Types.EncryptionKeyKind.External;
  // A restored draft may still pick Disk: its path input stays
  // hidden, and the form cannot be submitted.
  const diskBlocked = kind === Types.EncryptionKeyKind.Disk && !superAdmin;
  // The selected provider's kind picks the module (fields,
  // validators, what is sent). The selector issues the same read
  // for its label, so this is served from the query cache; a lock
  // knows the kind up front.
  const providerRead = useRead(
    "GetKeyProvider",
    { id: provider },
    { enabled: !lock && !!provider },
  ).data;
  const providerKind = lock?.providerKind ?? providerRead?.kind;
  // Only External keys have module fields: a provider picked
  // before switching to a local kind must not gate the form.
  const moduleKind = external ? providerKind : undefined;
  const KindModule = providerModule(moduleKind);
  const moduleValidators = kindValidators(
    moduleKind,
    lock?.settings ?? { kv_mount: providerRead?.kv_mount },
  );
  const form = useForm<CreateEncryptionKeyValues>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft, ...lockedValues(lock) },
    validate: {
      name: plainNameError,
      kind: (kind: string) =>
        Object.values(Types.EncryptionKeyKind).includes(
          kind as Types.EncryptionKeyKind,
        )
          ? null
          : "Invalid encryption key kind",
      ...moduleValidators,
      // `path` is shared between the built-in Disk kind and the
      // provider modules (Vault's KV location), so the checks are
      // combined by hand rather than through the spread.
      path: (path, values) =>
        values.kind === Types.EncryptionKeyKind.Disk && !path.trim()
          ? "Path is required for Disk keys"
          : (moduleValidators.path?.(path, values) ?? null),
      // Until the provider's kind is loaded the module fields are
      // unknown, so the key cannot be submitted yet either.
      provider: (provider, values) =>
        values.kind === Types.EncryptionKeyKind.External &&
        (!provider || !KindModule)
          ? "External keys need a key provider"
          : null,
    },
    // Pre-existing `key` is master key material: it may never sit
    // in localStorage, so it is stripped from the draft.
    onValuesChange: (values) => setDraft({ ...values, key: "" }),
  });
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
            KindModule?.showCreatedKey)
        ) {
          setCreated(key);
        } else {
          close();
        }
      },
    },
  );
  const clear = () => {
    form.setValues(empty);
    form.resetDirty(empty);
    setDraft(empty);
    setKind(empty.kind);
    setProvider(empty.provider);
  };

  if (created?.key) {
    return (
      <RevealOnce
        confirmSaved
        message="Save the encryption key. It cannot be retrieved again later."
        values={[{ label: "Key", value: created.key, monospace: true }]}
        onDone={close}
      />
    );
  }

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
            const fields = new Set(["name", "kind", "cipher"]);
            if (!KindModule?.hideKeyInput) fields.add("key");
            if (values.kind === Types.EncryptionKeyKind.Disk) {
              fields.add("path");
            }
            if (values.kind === Types.EncryptionKeyKind.External) {
              fields.add("provider");
            }
            for (const field of Object.keys(KindModule?.initialValues ?? {})) {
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
      <DraftFormHeader title="New Encryption Key" onClear={clear} />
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
            }
          }}
          label="Kind"
          description={superAdmin ? undefined : DISK_PATH_SUPER_ADMIN}
          placeholder="Choose key kind"
          key={form.key("kind")}
          data={Object.values(Types.EncryptionKeyKind).map((value) => {
            const disk = value === Types.EncryptionKeyKind.Disk;
            return {
              value,
              label:
                disk && !superAdmin
                  ? `${fmtUpperCamelcase(value)} (super admin only)`
                  : fmtUpperCamelcase(value),
              disabled: disk && !superAdmin,
            };
          })}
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
      {kind === Types.EncryptionKeyKind.Disk && !diskBlocked && (
        <TextInput
          {...form.getInputProps("path")}
          withAsterisk
          label="Key File Path"
          placeholder="Path to key file on the Core host"
          key={form.key("path")}
        />
      )}
      {external && !lock && (
        <ResourceSelector
          type="KeyProvider"
          label="Key Provider"
          description="The provider's kind decides which KMS holds the key."
          selected={provider || undefined}
          onSelect={(id) => {
            setProvider(id);
            form.setFieldValue("provider", id);
          }}
          autoSelect="first"
          placeholder="Select key provider"
          emptyText="No key providers."
          withinPortal={false}
        />
      )}
      {KindModule?.Fields && <KindModule.Fields form={form} />}
      {!KindModule?.hideKeyInput && (
        // Master key material: masked as typed, like the onboarding
        // key's and InitializeEncryptionKey's.
        <PasswordInput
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
        disabled={!form.isValid() || diskBlocked}
      >
        Create Encryption Key
      </Button>
    </Stack>
  );
}
