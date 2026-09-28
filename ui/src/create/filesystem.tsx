import ResourceSelector from "@/components/resource-selector";
import RemoteEnvironmentsInput from "@/components/remote-environments-input";
import { kindModule } from "@/kinds/filesystem-provider";
import {
  CONTENT_MODE_DESCRIPTIONS,
  type ContentMode,
  RENDERED_SECRETS_WARNING,
  validateRemoteEnvironments,
} from "@/lib/filesystem";
import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
import {
  ActionIcon,
  Alert,
  Button,
  Group,
  Input,
  Popover,
  SegmentedControl,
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
import { useShiftKeyListener } from "mogh_ui";
import { useRef, useState } from "react";

/** Where the filesystem's files come from: hand-managed through
 * the API, or populated from a filesystem provider (a git
 * repository, or a filesystem on another Cicada Core), which
 * becomes the source of truth. */
type SourceMode = "None" | "Provider";

const SOURCE_MODE_DESCRIPTIONS: Record<SourceMode, string> = {
  None: "Files are created and edited through the UI / API.",
  Provider:
    "Files sync from a filesystem provider: a git repository, or a filesystem on another Cicada Core. The tree is read-only here: it changes at the source.",
};

const EMPTY_DRAFT = {
  name: "",
  encryption_key: "",
  source_mode: "None" as SourceMode,
  provider: "",
  repo: "",
  git_ref: "",
  subpath: "",
  content_mode: "Raw" as ContentMode,
  source_environments: [] as string[],
};

type FilesystemDraft = typeof EMPTY_DRAFT;

/** The characters Core refuses in a filesystem name: they separate
 * mount specs (`;`), their parameters (`|`), hook selectors and list
 * values (`,`), and start the query of a `cicada://` path (`?`).
 * Core refuses line breaks too, which a text input cannot hold. */
export const FILESYSTEM_NAME_RESERVED = [",", "|", ";", "?"];

/**
 * Core's filesystem name rule, the mount directory's single path
 * component: trimmed, not empty, not `.` / `..`, without `/`, NUL or
 * a {@link FILESYSTEM_NAME_RESERVED} separator. Returns the error
 * message to show, or null when the name is valid.
 */
export function validateFilesystemName(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return "Name cannot be empty";
  if (trimmed === "." || trimmed === "..") {
    return "Name cannot be '.' or '..'";
  }
  if (trimmed.includes("/")) return "Name cannot contain '/'";
  if (trimmed.includes("\0")) return "Name cannot contain NUL characters";
  const reserved = FILESYSTEM_NAME_RESERVED.find((c) => trimmed.includes(c));
  if (reserved) {
    return `Name cannot contain '${reserved}' (${FILESYSTEM_NAME_RESERVED.join(" ")} separate mount specs)`;
  }
  return null;
}

export default function CreateFilesystem() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  // The dropdown unmounts on close, so the in-progress filesystem
  // lives here (persisted) and is restored when reopened.
  const [draft, setDraft] = useLocalStorage<FilesystemDraft>({
    key: "create-filesystem-draft-v2",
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
          Create Filesystem
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={{ overflowY: "auto" }}
      >
        <CreateFilesystemForm close={close} draft={draft} setDraft={setDraft} />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreateFilesystemForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: FilesystemDraft;
  setDraft: (draft: FilesystemDraft) => void;
}) {
  const inv = useInvalidate();
  const { mutate, isPending } = useWrite("CreateFilesystem", {
    onSuccess: (filesystem) => {
      if (filesystem.last_error) {
        // The server applies the source but reports a failed
        // initial sync only on the record's sync status.
        notifications.show({
          message: `Created filesystem, but the sync failed: ${filesystem.last_error}`,
          color: "orange",
        });
      } else {
        notifications.show({
          message: filesystem.provider
            ? "Created filesystem and synced the source."
            : "Created filesystem.",
          color: "green",
        });
      }
      inv(["ListFilesystems"], ["ListNodes"]);
      setDraft(EMPTY_DRAFT);
      close();
    },
  });
  const [sourceMode, setSourceMode] = useState<SourceMode>(
    draft.source_mode ?? "None",
  );
  const [provider, setProvider] = useState(draft.provider ?? "");
  const [contentMode, setContentMode] = useState<ContentMode>(
    draft.content_mode ?? "Raw",
  );
  const [environments, setEnvironments] = useState<string[]>(
    draft.source_environments ?? [],
  );
  // The selected provider's kind decides the source fields: a git
  // ref, or a Cicada source's contents. The validators (fixed at
  // the first render) read it through the ref.
  const kind = useRead(
    "GetFilesystemProvider",
    { id: provider },
    { enabled: sourceMode === "Provider" && !!provider },
  ).data?.kind;
  const kindRef = useRef(kind);
  kindRef.current = kind;
  const cicada = kind === Types.FilesystemProviderKind.Cicada;
  const rendered = cicada && contentMode === "Rendered";
  const source = kindModule(kind).source;
  const form = useForm<FilesystemDraft>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: validateFilesystemName,
      provider: (provider, values) =>
        values.source_mode === "Provider" && !provider
          ? "Filesystem provider is required"
          : null,
      repo: (repo, values) => {
        if (values.source_mode !== "Provider") return null;
        const cicada = kindRef.current === Types.FilesystemProviderKind.Cicada;
        if (!repo.trim()) {
          return cicada
            ? "Remote filesystem is required"
            : "Repository is required";
        }
        // A remote filesystem id passes the name rule too.
        return cicada ? validateFilesystemName(repo) : null;
      },
      source_environments: (environments, values) => {
        if (
          values.source_mode !== "Provider" ||
          kindRef.current !== Types.FilesystemProviderKind.Cicada ||
          values.content_mode !== "Rendered"
        ) {
          return null;
        }
        return environments.length
          ? validateRemoteEnvironments(environments)
          : "List the remote environments to render the files with";
      },
    },
    validateInputOnChange: ["source_environments"],
    onValuesChange: setDraft,
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setSourceMode(EMPTY_DRAFT.source_mode);
    setProvider(EMPTY_DRAFT.provider);
    setContentMode(EMPTY_DRAFT.content_mode);
    setEnvironments(EMPTY_DRAFT.source_environments);
  };
  // The source fields follow the provider's kind, so it must be
  // known to submit.
  const kindPending = sourceMode === "Provider" && !!provider && !kind;
  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) =>
            mutate({
              name: values.name,
              encryption_key: values.encryption_key || undefined,
              ...(values.source_mode === "Provider"
                ? {
                    provider: values.provider,
                    repo: values.repo.trim(),
                    // Git only (400 for Cicada).
                    git_ref: source.gitRef
                      ? values.git_ref.trim() || undefined
                      : undefined,
                    subpath: values.subpath.trim() || undefined,
                    // Cicada only: empty (raw) is the default.
                    source_environments:
                      rendered && values.source_environments.length
                        ? values.source_environments
                        : undefined,
                  }
                : {}),
            }),
          )}
        />
      )}
    >
      <Group justify="space-between">
        <Text fw="bold">New Filesystem</Text>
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
        autoFocus
        label="Name"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <ResourceSelector
        type="EncryptionKey"
        label="Default Encryption Key"
        selected={form.getValues().encryption_key || undefined}
        onSelect={(id) => form.setFieldValue("encryption_key", id)}
        withinPortal={false}
        autoSelect="default"
      />
      <Select
        {...form.getInputProps("source_mode")}
        onChange={(value) => {
          if (value) {
            form.setFieldValue("source_mode", value as SourceMode);
            setSourceMode(value as SourceMode);
          }
        }}
        label="Source"
        description={SOURCE_MODE_DESCRIPTIONS[sourceMode]}
        key={form.key("source_mode")}
        data={[
          { value: "None", label: "Local" },
          { value: "Provider", label: "Filesystem Provider" },
        ]}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      {sourceMode === "Provider" && (
        <>
          <ResourceSelector
            type="FilesystemProvider"
            label="Filesystem Provider"
            selected={provider || undefined}
            onSelect={(id) => {
              form.setFieldValue("provider", id);
              setProvider(id);
            }}
            autoSelect="first"
            withinPortal={false}
            targetProps={{ variant: "default", w: "100%" }}
          />
          <TextInput
            {...form.getInputProps("repo")}
            withAsterisk
            label={source.repo.label}
            description={source.repo.description}
            placeholder={source.repo.placeholder}
            key={form.key("repo")}
          />
          {source.gitRef && (
            <TextInput
              {...form.getInputProps("git_ref")}
              label="Ref"
              description="Branch or tag to sync from. Empty: the remote HEAD."
              placeholder="main"
              key={form.key("git_ref")}
            />
          )}
          <TextInput
            {...form.getInputProps("subpath")}
            label={source.subpath.label}
            description={source.subpath.description}
            placeholder={source.subpath.placeholder}
            key={form.key("subpath")}
          />
          {cicada && (
            <Input.Wrapper
              label="Contents"
              description={CONTENT_MODE_DESCRIPTIONS[contentMode]}
            >
              <SegmentedControl
                mt="0.25rem"
                fullWidth
                value={contentMode}
                onChange={(value) => {
                  form.setFieldValue("content_mode", value as ContentMode);
                  setContentMode(value as ContentMode);
                }}
                data={[
                  { value: "Raw", label: "Raw templates" },
                  { value: "Rendered", label: "Rendered remotely" },
                ]}
              />
            </Input.Wrapper>
          )}
          {rendered && (
            <>
              <RemoteEnvironmentsInput
                label="Remote Environments"
                description="The environments on the remote Core the files render with, by id (env_…) or path, in order: later ones win. The remote user needs secret read on each."
                withAsterisk
                value={environments}
                onChange={(environments) => {
                  form.setFieldValue("source_environments", environments);
                  setEnvironments(environments);
                }}
                error={form.errors.source_environments}
                comboboxProps={{ withinPortal: false }}
              />
              <Alert color="yellow" title="Rendered files hold remote secrets">
                {RENDERED_SECRETS_WARNING}
              </Alert>
            </>
          )}
        </>
      )}
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid() || kindPending}
      >
        Create Filesystem
      </Button>
    </Stack>
  );
}
