import { useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { CREDENTIAL_SOURCE_DESCRIPTIONS } from "@/lib/kind-modules";
import type { CredentialSource } from "@/lib/kind-modules";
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
import { Plus, X } from "lucide-react";
import { useState } from "react";

/** No credential at all is valid: a public repository. */
type FsCredentialSource = "None" | CredentialSource;

const FS_CREDENTIAL_SOURCE_DESCRIPTIONS: Record<FsCredentialSource, string> = {
  None: "The repository is public: no credential is needed to clone it.",
  ...CREDENTIAL_SOURCE_DESCRIPTIONS,
};

type CreateFilesystemProviderValues = {
  name: string;
  endpoint: string;
  poll_interval_secs: string | number;
  credential_source: FsCredentialSource;
  credential: string;
  encryption_key: string;
  token_path: string;
};

const EMPTY_DRAFT: CreateFilesystemProviderValues = {
  name: "",
  endpoint: "",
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
  const [credentialSource, setCredentialSource] = useState<FsCredentialSource>(
    draft.credential_source ?? "None",
  );
  const form = useForm<CreateFilesystemProviderValues>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      endpoint: (endpoint) =>
        endpoint.trim().length ? null : "Endpoint cannot be empty",
      credential: (credential, values) =>
        values.credential_source === "Database" && !credential
          ? "Credential is required"
          : null,
      token_path: (token_path, values) =>
        values.credential_source === "File" && !token_path?.trim()
          ? "Credential file path is required"
          : null,
    },
    // The plaintext credential never reaches localStorage.
    onValuesChange: (values) => setDraft({ ...values, credential: "" }),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setCredentialSource(EMPTY_DRAFT.credential_source);
  };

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
              endpoint: values.endpoint.trim(),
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
      <TextInput
        {...form.getInputProps("endpoint")}
        withAsterisk
        label="Endpoint"
        description="The base https URL of the git host. Filesystems name their repository (appended to this URL) on their own page."
        placeholder="https://github.com"
        key={form.key("endpoint")}
      />
      <NumberInput
        {...form.getInputProps("poll_interval_secs")}
        label="Poll Interval (seconds)"
        description="How often the sourced filesystems sync from their repositories. 0 syncs only on manual Refresh."
        min={0}
        key={form.key("poll_interval_secs")}
      />
      <Select
        {...form.getInputProps("credential_source")}
        onChange={(value) => {
          if (value) {
            form.setFieldValue(
              "credential_source",
              value as FsCredentialSource,
            );
            setCredentialSource(value as FsCredentialSource);
          }
        }}
        label="Credential Storage"
        description={FS_CREDENTIAL_SOURCE_DESCRIPTIONS[credentialSource]}
        key={form.key("credential_source")}
        data={[
          { value: "None", label: "None (Public Repository)" },
          { value: "Database", label: "Encrypted on Database" },
          { value: "File", label: "File on Core Host" },
        ]}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      {credentialSource === "Database" && (
        <>
          <PasswordInput
            {...form.getInputProps("credential")}
            withAsterisk
            label="Https Token"
            placeholder="github_pat_..."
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
      {credentialSource === "File" && (
        <TextInput
          {...form.getInputProps("token_path")}
          withAsterisk
          label="Token File Path"
          placeholder="/path/to/token"
          key={form.key("token_path")}
        />
      )}
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Filesystem Provider
      </Button>
    </Stack>
  );
}
