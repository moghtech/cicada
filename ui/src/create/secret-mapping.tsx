import { fmtUpperCamelcase, useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
import {
  allowedModes,
  mappingPathInput,
  modeDescription,
  takesField,
  validateMappingPath,
} from "@/kinds/secret-provider";
import ResourceSelector from "@/components/resource-selector";
import {
  ActionIcon,
  Button,
  Group,
  NumberInput,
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
import { useEffect, useState } from "react";

type CreateSecretMappingValues = {
  name: string;
  environment: string;
  provider: string;
  position: number;
  mode: Types.SecretMappingMode;
  path: string;
  field: string;
};

const EMPTY_DRAFT: CreateSecretMappingValues = {
  name: "",
  environment: "",
  provider: "",
  position: 0,
  mode: Types.SecretMappingMode.Map,
  path: "",
  field: "",
};

export default function CreateSecretMapping({
  environment,
  disableKeyboardShortcut,
}: {
  /** Lock the mapping to this environment (the environment page's
   * mappings list): the selector is fixed and disabled. */
  environment?: string;
  /** Skip the Shift+N shortcut, on a page where another create
   * button holds it. */
  disableKeyboardShortcut?: boolean;
}) {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => !disableKeyboardShortcut && open());
  // The dropdown unmounts on close, so the in-progress mapping
  // lives here (persisted) and is restored when reopened.
  const [draft, setDraft] = useLocalStorage<CreateSecretMappingValues>({
    key: "create-secret-mapping-draft-v2",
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
        <Button onClick={toggle} leftSection={<Plus size="1rem" />}>
          Create Mapping
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={{ overflowY: "auto" }}
      >
        <CreateSecretMappingForm
          close={close}
          draft={draft}
          setDraft={setDraft}
          lockedEnvironment={environment}
        />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreateSecretMappingForm({
  close,
  draft,
  setDraft,
  lockedEnvironment,
}: {
  close: () => void;
  draft: CreateSecretMappingValues;
  setDraft: (draft: CreateSecretMappingValues) => void;
  lockedEnvironment?: string;
}) {
  const inv = useInvalidate();
  const { mutate: createSecretMapping, isPending } = useWrite(
    "CreateSecretMapping",
    {
      onSuccess: () => {
        notifications.show({
          message: "Created secret mapping.",
          color: "green",
        });
        inv(["ListSecretMappings"]);
        setDraft(EMPTY_DRAFT);
        close();
      },
    },
  );
  const [provider, setProvider] = useState(draft.provider);
  const [mode, setMode] = useState(draft.mode);
  // The selected provider record: its kind drives the path / field
  // labels (Vault KV paths vs Barbican secret names vs remote
  // environments) and the modes on offer.
  const kind = useRead(
    "GetSecretProvider",
    { id: provider },
    { enabled: !!provider },
  ).data?.kind;
  const form = useForm<CreateSecretMappingValues>({
    mode: "uncontrolled",
    initialValues: {
      ...EMPTY_DRAFT,
      ...draft,
      ...(lockedEnvironment ? { environment: lockedEnvironment } : {}),
    },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      environment: (environment) =>
        environment ? null : "Environment is required",
      provider: (provider) => (provider ? null : "Provider is required"),
      path: (path, values) => validateMappingPath(path, kind, values.mode),
    },
    onValuesChange: setDraft,
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setProvider(EMPTY_DRAFT.provider);
    setMode(EMPTY_DRAFT.mode);
  };

  // A kind without the selected mode (Cicada: Map only) switches
  // the draft to the first it has.
  const modes = allowedModes(kind);
  useEffect(() => {
    if (!modes.includes(mode)) {
      form.setFieldValue("mode", modes[0]);
      setMode(modes[0]);
    }
    // `modes` follows `kind`.
  }, [kind, mode]);

  const pathInput = mappingPathInput(kind, mode);
  // Field only applies to Vault Path mode. Without a selected
  // provider the kind is unknown, so keep it visible with a note.
  const showField = mode === Types.SecretMappingMode.Path && takesField(kind);

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) =>
            createSecretMapping({
              name: values.name,
              environment: values.environment,
              provider: values.provider,
              position: values.position,
              mode: values.mode,
              path: values.path.trim() || undefined,
              // Vault only: one left from a Vault draft (hidden
              // since) would be refused on another kind.
              field: takesField(kind)
                ? values.field.trim() || undefined
                : undefined,
            }),
          )}
        />
      )}
    >
      <Group justify="space-between">
        <Text fw="bold">New Secret Mapping</Text>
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
      {!lockedEnvironment && (
        <ResourceSelector
          type="Environment"
          label="Environment"
          description="The environment the mapping serves. Names no local secret resolves fall through the environment's mappings in position order."
          selected={form.getValues().environment || undefined}
          onSelect={(environment) =>
            form.setFieldValue("environment", environment)
          }
          withinPortal={false}
          targetProps={{ variant: "default", w: "100%" }}
        />
      )}
      <NumberInput
        {...form.getInputProps("position")}
        label="Position"
        description="The mapping's place in the environment's fallback chain: lower positions resolve first."
        min={0}
        max={Number.MAX_SAFE_INTEGER}
        key={form.key("position")}
      />
      <ResourceSelector
        type="SecretProvider"
        label="Provider"
        selected={provider || undefined}
        onSelect={(id) => {
          form.setFieldValue("provider", id);
          setProvider(id);
        }}
        withinPortal={false}
        targetProps={{ variant: "default", w: "100%" }}
      />
      <Select
        {...form.getInputProps("mode")}
        onChange={(value) => {
          if (value) {
            form.setFieldValue("mode", value as Types.SecretMappingMode);
            setMode(value as Types.SecretMappingMode);
          }
        }}
        label="Mode"
        description={modeDescription(kind, mode)}
        key={form.key("mode")}
        data={modes.map((value) => ({
          value,
          label: fmtUpperCamelcase(value),
        }))}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      <TextInput
        {...form.getInputProps("path")}
        withAsterisk={pathInput.required}
        label={pathInput.label}
        placeholder={pathInput.placeholder}
        description={pathInput.description}
        key={form.key("path")}
      />
      {showField && (
        <TextInput
          {...form.getInputProps("field")}
          label="Field (Optional)"
          placeholder="value"
          description={
            kind
              ? "The key within each fetched KV secret holding the value"
              : "Vault providers only: the key within each fetched KV secret holding the value"
          }
          key={form.key("field")}
        />
      )}
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Secret Mapping
      </Button>
    </Stack>
  );
}
