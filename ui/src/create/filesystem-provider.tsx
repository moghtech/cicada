import { useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import { hostFileOption, hostPathDescription } from "@/lib/host-paths";
import {
  MAX_POLL_INTERVAL_SECS,
  pollIntervalError,
} from "@/lib/filesystem-provider";
import { labelsFor } from "@/lib/kind-modules";
import { apiKeyIdError, httpEndpointWarning } from "@/lib/cicada";
import {
  type CreateFilesystemProviderValues,
  endpointDescription,
  FS_CREDENTIAL_SOURCE_DESCRIPTIONS,
  type FsCredentialSource,
  KIND_MODULES,
  kindLabel,
  kindValidators,
} from "@/kinds/filesystem-provider";
import AuthModeSelect from "@/components/auth-mode-select";
import ResourceSelector from "@/components/resource-selector";
import {
  ActionIcon,
  Alert,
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

const CREDENTIAL_SOURCE_LABELS: Record<FsCredentialSource, string> = {
  None: "None (Public Repository)",
  Database: "Encrypted on Database",
  File: "File on Core Host",
};

/** The fields whose rules follow the kind. */
const CHECKED_ON_KIND_CHANGE = [
  "credential",
  "credential_id",
  "endpoint",
] as const;

// The draft key stays: a draft from before kinds merges onto these
// (a git provider).
const EMPTY_DRAFT: CreateFilesystemProviderValues = {
  name: "",
  kind: Types.FilesystemProviderKind.Git,
  endpoint: "",
  auth_mode: "ApiKey",
  credential_id: "",
  poll_interval_secs: "300",
  credential_source: "None",
  credential: "",
  encryption_key: "",
  token_path: "",
};

export default function CreateFilesystemProvider() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  // The dropdown unmounts on close, so the in-progress provider
  // lives here (persisted) and is restored when reopened. The
  // credential itself is never persisted.
  const [draft, setDraft] = useLocalStorage<CreateFilesystemProviderValues>({
    key: "create-filesystem-provider-draft-v2",
    defaultValue: EMPTY_DRAFT,
    getInitialValueInEffect: false,
  });
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width="600"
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
        <CreateFilesystemProviderForm
          close={close}
          draft={draft}
          setDraft={setDraft}
        />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreateFilesystemProviderForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: CreateFilesystemProviderValues;
  setDraft: (draft: CreateFilesystemProviderValues) => void;
}) {
  const inv = useInvalidate();
  // A token file or a local path endpoint (both on the Core host)
  // take a super admin.
  const superAdmin = useUser().data?.super_admin ?? false;
  const { mutate: createFilesystemProvider, isPending } = useWrite(
    "CreateFilesystemProvider",
    {
      onSuccess: () => {
        notifications.show({
          message: "Created filesystem provider.",
          color: "green",
        });
        inv(["ListFilesystemProviders"]);
        setDraft(EMPTY_DRAFT);
        close();
      },
    },
  );
  const [kind, setKind] = useState<Types.FilesystemProviderKind>(
    draft.kind ?? EMPTY_DRAFT.kind,
  );
  const [authMode, setAuthMode] = useState(draft.auth_mode ?? "ApiKey");
  const [credentialSource, setCredentialSource] = useState<FsCredentialSource>(
    draft.credential_source ?? "None",
  );
  const form = useForm<CreateFilesystemProviderValues>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      // Dispatched by kind: git takes a super admin's local path,
      // Cicada an http(s) url only. The kind is read from the values:
      // the validators are fixed at the first render.
      endpoint: (endpoint, values) =>
        endpoint.trim().length
          ? (KIND_MODULES[values.kind] ?? KIND_MODULES.Git).endpointError(
              endpoint,
              superAdmin,
            )
          : "Endpoint cannot be empty",
      poll_interval_secs: (poll_interval_secs) =>
        pollIntervalError(poll_interval_secs),
      credential_source: (credential_source, values) =>
        (
          KIND_MODULES[values.kind] ?? KIND_MODULES.Git
        ).credentialSources.includes(credential_source as FsCredentialSource)
          ? null
          : "A Cicada provider always needs a credential",
      // Required, then (kinds with auth modes) the credential's form
      // for the selected mode.
      credential: (credential, values) =>
        values.credential_source !== "Database"
          ? null
          : !credential
            ? "Credential is required"
            : (KIND_MODULES[values.kind]?.auth?.credentialError(
                credential,
                values.auth_mode ?? "ApiKey",
              ) ?? null),
      token_path: (token_path, values) =>
        values.credential_source === "File" && !token_path?.trim()
          ? "Credential file path is required"
          : null,
      ...kindValidators(),
    },
    // Shown as typed: a local path endpoint (super admin only), an
    // out of range interval or a malformed Cicada key otherwise only
    // greys out the submit.
    validateInputOnChange: [
      "endpoint",
      "poll_interval_secs",
      "credential_id",
      "credential",
    ],
    // The plaintext credential never reaches localStorage, nor does
    // a secret mis-pasted as the Cicada API key.
    onValuesChange: (values) =>
      setDraft({
        ...values,
        credential: "",
        credential_id: apiKeyIdError(values.credential_id)
          ? ""
          : values.credential_id,
      }),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setKind(EMPTY_DRAFT.kind);
    setAuthMode(EMPTY_DRAFT.auth_mode);
    setCredentialSource(EMPTY_DRAFT.credential_source);
  };
  const KindModule = KIND_MODULES[kind] ?? KIND_MODULES.Git;
  const labels = labelsFor(KindModule, authMode);
  // Cicada over plain http: allowed, but what travels unencrypted
  // (per auth mode) is spelled out.
  const httpWarning = KindModule.auth
    ? httpEndpointWarning(form.getValues().endpoint, authMode, "filesystem")
    : null;
  const setSource = (source: FsCredentialSource) => {
    form.setFieldValue("credential_source", source);
    setCredentialSource(source);
  };
  // A restored draft may still pick the file source: its input
  // stays hidden, and the form cannot be submitted.
  const fileBlocked = credentialSource === "File" && !superAdmin;

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) =>
            createFilesystemProvider({
              name: values.name,
              kind: values.kind,
              endpoint: values.endpoint.trim(),
              // A Cicada provider's api key selects api key auth;
              // signing key auth (and git) sends none.
              credential_id:
                KIND_MODULES[values.kind]?.auth &&
                values.auth_mode !== "SigningKey"
                  ? values.credential_id.trim() || undefined
                  : undefined,
              // `0` (manual Refresh only) is meaningful: only an
              // empty input falls back to the server default.
              poll_interval_secs:
                values.poll_interval_secs === ""
                  ? undefined
                  : Number(values.poll_interval_secs),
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
            }),
          )}
        />
      )}
    >
      <Group justify="space-between">
        <Text fw="bold">New Filesystem Provider</Text>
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
          if (!value) return;
          const kind = value as Types.FilesystemProviderKind;
          const values = form.getValues();
          // Anything but an api key id in the Cicada API key field (a
          // mis-pasted secret, say) is cleared before it can follow
          // into another kind's field and its draft.
          if (
            values.kind === Types.FilesystemProviderKind.Cicada &&
            kind !== values.kind &&
            apiKeyIdError(values.credential_id)
          ) {
            form.setFieldValue("credential_id", "");
          }
          form.setFieldValue("kind", kind);
          setKind(kind);
          // A kind without the selected credential source (Cicada:
          // no None) moves to the database.
          if (
            !KIND_MODULES[kind].credentialSources.includes(credentialSource)
          ) {
            setSource("Database");
          }
          // The fields' rules follow the kind: a filled one shows its
          // error under the new rule, an empty one none yet.
          for (const field of CHECKED_ON_KIND_CHANGE) {
            if (form.getValues()[field]) form.validateField(field);
            else form.clearFieldError(field);
          }
        }}
        label="Kind"
        description={KindModule.description}
        key={form.key("kind")}
        data={Object.values(Types.FilesystemProviderKind).map((value) => ({
          value,
          label: kindLabel(value),
        }))}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      <TextInput
        {...form.getInputProps("endpoint")}
        withAsterisk
        label={labels.endpoint}
        description={endpointDescription(kind, superAdmin)}
        placeholder={labels.endpointPlaceholder}
        key={form.key("endpoint")}
      />
      {KindModule.auth && (
        <AuthModeSelect
          auth={KindModule.auth}
          value={authMode}
          onChange={(mode) => {
            form.setFieldValue("auth_mode", mode);
            setAuthMode(mode);
            // The credential's form follows the mode.
            if (form.getValues().credential) form.validateField("credential");
          }}
          comboboxProps={{ withinPortal: false }}
        />
      )}
      {KindModule.auth && labels.credentialId && (
        <TextInput
          {...form.getInputProps("credential_id")}
          withAsterisk
          label={labels.credentialId.label}
          placeholder={labels.credentialId.placeholder}
          description={labels.credentialId.description}
          key={form.key("credential_id")}
        />
      )}
      {httpWarning && (
        <Alert color="yellow" title="Unencrypted endpoint">
          {httpWarning}
        </Alert>
      )}
      <NumberInput
        {...form.getInputProps("poll_interval_secs")}
        label="Poll Interval (seconds)"
        description="How often the sourced filesystems sync from their sources. 0 syncs only on manual Refresh. At most 3153600000 (100 years)."
        min={0}
        max={MAX_POLL_INTERVAL_SECS}
        allowDecimal={false}
        key={form.key("poll_interval_secs")}
      />
      <Select
        {...form.getInputProps("credential_source")}
        onChange={(value) => value && setSource(value as FsCredentialSource)}
        label="Credential Storage"
        description={hostPathDescription(
          FS_CREDENTIAL_SOURCE_DESCRIPTIONS[credentialSource],
          superAdmin,
        )}
        key={form.key("credential_source")}
        data={KindModule.credentialSources.map((source) =>
          source === "File"
            ? hostFileOption(CREDENTIAL_SOURCE_LABELS.File, superAdmin)
            : { value: source, label: CREDENTIAL_SOURCE_LABELS[source] },
        )}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      {credentialSource === "Database" && (
        <>
          <PasswordInput
            {...form.getInputProps("credential")}
            withAsterisk
            label={labels.credential}
            placeholder={labels.credentialPlaceholder}
            key={form.key("credential")}
          />
          <ResourceSelector
            type="EncryptionKey"
            label="Credential Encryption Key"
            selected={form.getValues().encryption_key || undefined}
            onSelect={(id) => form.setFieldValue("encryption_key", id)}
            autoSelect="default"
            withinPortal={false}
          />
        </>
      )}
      {credentialSource === "File" && !fileBlocked && (
        <TextInput
          {...form.getInputProps("token_path")}
          withAsterisk
          label={labels.tokenPath}
          placeholder={labels.tokenPathPlaceholder}
          key={form.key("token_path")}
        />
      )}
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid() || fileBlocked}
      >
        Create Filesystem Provider
      </Button>
    </Stack>
  );
}
