import ResourceSelector from "@/components/resource-selector";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  ActionIcon,
  Button,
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
import { Plus, X } from "lucide-react";
import { useShiftKeyListener } from "mogh_ui";
import { useState } from "react";

/** Where the filesystem's files come from: hand-managed through
 * the API, or populated from a git repository on a filesystem
 * provider (git becomes the source of truth). */
type SourceMode = "None" | "Git";

const SOURCE_MODE_DESCRIPTIONS: Record<SourceMode, string> = {
  None: "Files are created and edited through the UI / API.",
  Git: "Files sync from a repository on a filesystem provider. The tree is read-only outside of commits.",
};

const EMPTY_DRAFT = {
  name: "",
  encryption_key: "",
  source_mode: "None" as SourceMode,
  provider: "",
  repo: "",
  git_ref: "",
  subpath: "",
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
    key: "create-filesystem-draft-v1",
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
            ? "Created filesystem and synced the repository."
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
  const form = useForm<FilesystemDraft>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: validateFilesystemName,
      provider: (provider, values) =>
        values.source_mode === "Git" && !provider
          ? "Filesystem provider is required"
          : null,
      repo: (repo, values) =>
        values.source_mode === "Git" && !repo.trim()
          ? "Repository is required"
          : null,
    },
    onValuesChange: setDraft,
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setSourceMode(EMPTY_DRAFT.source_mode);
  };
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
              ...(values.source_mode === "Git"
                ? {
                    provider: values.provider,
                    repo: values.repo.trim(),
                    git_ref: values.git_ref.trim() || undefined,
                    subpath: values.subpath.trim() || undefined,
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
          { value: "Git", label: "Git Repository" },
        ]}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
      />
      {sourceMode === "Git" && (
        <>
          <ResourceSelector
            type="FilesystemProvider"
            label="Filesystem Provider"
            selected={form.getValues().provider || undefined}
            onSelect={(id) => form.setFieldValue("provider", id)}
            autoSelect="first"
            withinPortal={false}
            targetProps={{ variant: "default", w: "100%" }}
          />
          <TextInput
            {...form.getInputProps("repo")}
            withAsterisk
            label="Repository"
            description="The repository path on the provider, appended to its endpoint."
            placeholder="org/configs"
            key={form.key("repo")}
          />
          <TextInput
            {...form.getInputProps("git_ref")}
            label="Ref"
            description="Branch or tag to sync from. Empty: the remote HEAD."
            placeholder="main"
            key={form.key("git_ref")}
          />
          <TextInput
            {...form.getInputProps("subpath")}
            label="Subpath"
            description="The repo subfolder or file to materialize. A file becomes the only file at the filesystem root. Empty: the repo root."
            placeholder="apps/config"
            key={form.key("subpath")}
          />
        </>
      )}
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Filesystem
      </Button>
    </Stack>
  );
}
