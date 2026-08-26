import { CopyButton, fmtUpperCamelcase, useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  ActionIcon,
  Button,
  Flex,
  Group,
  Popover,
  Select,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { useForm, UseFormReturnType } from "@mantine/form";
import { useDisclosure, useLocalStorage } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { CircleCheckBig, Plus, X } from "lucide-react";
import { ReactNode, useState } from "react";
import { OvhKms } from "./ovh";

/** All create form values are strings, except the selected kind. */
export type CreateEncryptionKeyValues = Record<string, string> & {
  name: string;
  kind: Types.EncryptionKeyKind;
};

/** Everything the frontend needs to support an encryption key kind
 * beyond the shared name / kind / key fields. New provider kinds
 * implement this in their own file and register in [KIND_MODULES]. */
export interface EncryptionKeyKindModule {
  /** Kind specific request fields, with empty initial values. */
  initialValues: Record<string, string>;
  /** Validators for the kind specific fields.
   * Only run while the kind is selected. */
  validate: Record<
    string,
    (value: string, values: CreateEncryptionKeyValues) => string | null
  >;
  /** Inputs rendered below the kind selector while selected. */
  Fields: (props: {
    form: UseFormReturnType<CreateEncryptionKeyValues>;
  }) => ReactNode;
  /** Whether the create response shows the raw key once, for backup. */
  showCreatedKey?: boolean;
  /** Whether to hide the pre-existing key input for this kind. */
  hideKeyInput?: boolean;
  /** Kind specific config summary, rendered on the key's page. */
  Info?: (props: { encryptionKey: Types.EncryptionKeyEntity }) => ReactNode;
}

const KIND_MODULES: Partial<
  Record<Types.EncryptionKeyKind, EncryptionKeyKindModule>
> = {
  [Types.EncryptionKeyKind.OvhKms]: OvhKms,
};

/** Kind specific config summary on the encryption key page. */
export function EncryptionKeyKindInfo({
  encryptionKey,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
}) {
  const Info = KIND_MODULES[encryptionKey.kind]?.Info;
  return Info ? <Info encryptionKey={encryptionKey} /> : null;
}

const EMPTY_DRAFT: CreateEncryptionKeyValues = {
  name: "",
  kind: Types.EncryptionKeyKind.Memory,
  key: "",
  path: "",
  ...Object.assign(
    {},
    ...Object.values(KIND_MODULES).map((module) => module.initialValues),
  ),
};

/** Merge the module validators, gated on their kind being selected.
 * A field shared by multiple kinds runs its selected kind's validator. */
function kindValidators() {
  const perField: Record<
    string,
    [string, EncryptionKeyKindModule["validate"][string]][]
  > = {};
  for (const [kind, module] of Object.entries(KIND_MODULES)) {
    for (const [field, validate] of Object.entries(module.validate)) {
      (perField[field] ??= []).push([kind, validate]);
    }
  }
  return Object.fromEntries(
    Object.entries(perField).map(([field, entries]) => [
      field,
      (value: string, values: CreateEncryptionKeyValues) => {
        for (const [kind, validate] of entries) {
          if (values.kind === kind) return validate(value, values);
        }
        return null;
      },
    ]),
  );
}

export default function CreateEncryptionKey() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  // The dropdown unmounts on close, so the in-progress key
  // lives here (persisted) and is restored when reopened.
  const [draft, setDraft] = useLocalStorage<CreateEncryptionKeyValues>({
    key: "create-encryption-key-draft-v1",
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
      <Popover.Dropdown p="1rem">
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
  const { mutate: createEncryptionKey, isPending } = useWrite("CreateEncryptionKey", {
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
  });
  const [kind, setKind] = useState(draft.kind);
  const form = useForm<CreateEncryptionKeyValues>({
    mode: "uncontrolled",
    initialValues: draft,
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      kind: (kind: string) =>
        Object.values(Types.EncryptionKeyKind).includes(
          kind as Types.EncryptionKeyKind,
        )
          ? null
          : "Invalid encryption key kind",
      path: (path, values) =>
        values.kind === Types.EncryptionKeyKind.Disk && !path.trim()
          ? "Path is required for Disk keys"
          : null,
      ...kindValidators(),
    },
    // Pre-existing `key` is master key material and must never
    // sit in localStorage, so it is stripped from the draft.
    onValuesChange: (values) => setDraft({ ...values, key: "" }),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setKind(EMPTY_DRAFT.kind);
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
    <form
      onSubmit={form.onSubmit((form) => createEncryptionKey(form))}
      style={{ display: "flex", flexDirection: "column", gap: "1rem" }}
      onClick={(e) => e.stopPropagation()}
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
      {KindModule && <KindModule.Fields form={form} />}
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
    </form>
  );
}
