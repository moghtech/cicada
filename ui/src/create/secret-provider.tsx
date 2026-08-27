import { fmtUpperCamelcase, useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  CreateSecretProviderValues,
  KIND_MODULES,
  MODE_DESCRIPTIONS,
  kindValidators,
} from "@/secret-provider";
import { EnvironmentMultiSelector } from "@/components/environment-selector";
import {
  ActionIcon,
  Button,
  Group,
  NumberInput,
  Popover,
  Select,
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

const EMPTY_DRAFT: CreateSecretProviderValues = {
  name: "",
  kind: Types.SecretProviderKind.Vault,
  mode: Types.SecretProviderMode.Map,
  environments: [],
  cache_ttl_secs: "120",
  endpoint: "",
  auth_endpoint: "",
  credential_id: "",
  token_path: "",
  path: "",
  field: "",
};

export default function CreateSecretProvider() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  // The dropdown unmounts on close, so the in-progress provider
  // lives here (persisted) and is restored when reopened.
  const [draft, setDraft] = useLocalStorage<CreateSecretProviderValues>({
    key: "create-secret-provider-draft-v1",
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
  const form = useForm<CreateSecretProviderValues>({
    mode: "uncontrolled",
    initialValues: draft,
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      kind: (kind: string) =>
        Object.values(Types.SecretProviderKind).includes(
          kind as Types.SecretProviderKind,
        )
          ? null
          : "Invalid secret provider kind",
      ...kindValidators(),
    },
    onValuesChange: (values) => setDraft(values),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setKind(EMPTY_DRAFT.kind);
    setMode(EMPTY_DRAFT.mode);
  };

  const KindModule = KIND_MODULES[kind];

  return (
    <form
      onSubmit={form.onSubmit((values) =>
        createSecretProvider({
          name: values.name,
          kind: values.kind,
          mode: values.mode,
          environments: values.environments,
          endpoint: values.endpoint,
          auth_endpoint: values.auth_endpoint || undefined,
          credential_id: values.credential_id || undefined,
          token_path: values.token_path,
          path: values.path || undefined,
          field: values.field || undefined,
          cache_ttl_secs: values.cache_ttl_secs
            ? Number(values.cache_ttl_secs)
            : undefined,
        }),
      )}
      style={{ display: "flex", flexDirection: "column", gap: "1rem" }}
      onClick={(e) => e.stopPropagation()}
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
    </form>
  );
}
