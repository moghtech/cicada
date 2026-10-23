import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { fmtUpperCamelcase } from "mogh_ui";
import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
import { allows, useMyAccess } from "@/lib/access";
import {
  allowedModes,
  mappingPathInput,
  modeDescription,
  takesField,
  validateMappingPath,
} from "@/kinds/provider";
import ResourceSelector from "@/components/resource-selector";
import { Button, NumberInput, Select, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Plus } from "lucide-react";
import { useEffect, useState } from "react";
import { labelError } from "@/lib/names";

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
  return (
    <CreateDraftPopover
      label="Create Mapping"
      width={640}
      draftKey="create-secret-mapping-draft-v2"
      emptyDraft={EMPTY_DRAFT}
      shortcut={!disableKeyboardShortcut}
    >
      {(props) => (
        <CreateSecretMappingForm {...props} lockedEnvironment={environment} />
      )}
    </CreateDraftPopover>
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
  const access = useMyAccess();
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
  const providerRecord = useRead(
    "GetProvider",
    { id: provider },
    { enabled: !!provider },
  ).data;
  const kind = providerRecord?.kind;
  // A Vault provider's KV mount: the path is the location under it.
  const kvMount = providerRecord?.kv_mount;
  const form = useForm<CreateSecretMappingValues>({
    mode: "uncontrolled",
    initialValues: {
      ...EMPTY_DRAFT,
      ...draft,
      ...(lockedEnvironment ? { environment: lockedEnvironment } : {}),
    },
    validate: {
      // Core trims the name and refuses an empty one.
      name: labelError,
      environment: (environment) =>
        environment ? null : "Environment is required",
      provider: (provider) => (provider ? null : "Provider is required"),
      path: (path, values) =>
        validateMappingPath(path, kind, values.mode, kvMount),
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

  const pathInput = mappingPathInput(kind, mode, kvMount);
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
              // A cleared input holds "": the server default (0)
              // applies, where "" would fail the whole body.
              position:
                typeof values.position === "number"
                  ? values.position
                  : undefined,
              mode: values.mode,
              path: values.path.trim() || undefined,
              // Vault Path mode only: one left from such a draft
              // (hidden since) would be refused on another kind, or
              // stored unused on a Map mapping.
              field:
                takesField(kind) && values.mode === Types.SecretMappingMode.Path
                  ? values.field.trim() || undefined
                  : undefined,
            }),
          )}
        />
      )}
    >
      <DraftFormHeader title="New Secret Mapping" onClear={clear} />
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
          // Only where the client may create mappings.
          filter={(option) => allows(access, "mapping:create", option.id)}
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
        type="Provider"
        serves={Types.ProviderResource.Secrets}
        label="Provider"
        description="A provider serving secrets: the mapping resolves through it."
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
