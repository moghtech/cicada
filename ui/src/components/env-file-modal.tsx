import {
  requestErrorMessage,
  useInvalidate,
  useRead,
  useWrite,
} from "@/lib/hooks";
import {
  Button,
  Center,
  Checkbox,
  Group,
  Loader,
  Modal,
  Stack,
  Text,
  useMatches,
} from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { useState } from "react";
import { ICONS } from "@/lib/icons";
import { MonacoEditor } from "mogh_ui";
import { Types } from "cicada_client";

/** Summarize an applied env file edit for the notification. */
function summary(res: Types.UpdateEnvironmentEnvFileResponse) {
  const parts = [
    res.created.length && `${res.created.length} created`,
    res.updated.length && `${res.updated.length} updated`,
    res.deleted.length && `${res.deleted.length} deleted`,
  ].filter(Boolean);
  if (!parts.length) {
    return "No secrets changed.";
  }
  return `Applied env file: ${parts.join(", ")} (${res.unchanged.length} unchanged).`;
}

/** Bulk edit an environment's local secrets as a .env file.
 * Comment lines directly above an entry are the secret's
 * description. Only secrets whose value or description actually
 * changed are written (and audited); removed lines only delete
 * their secrets when the checkbox opts in. A child environment can
 * also show the resolved file it inherits, display only. */
export default function EnvFileModal({
  environment,
  write,
}: {
  environment: string;
  /** Without write access the modal only displays the file. */
  write: boolean;
}) {
  const [opened, { open, close }] = useDisclosure(false);
  const inv = useInvalidate();

  const { data, isPending, error } = useRead(
    "GetEnvironmentEnvFile",
    // The editor edits local secrets and imports the result back:
    // mapping and inherited entries stay out.
    { environments: [environment], local_only: true },
    { enabled: opened },
  );
  // Nothing to edit: never an empty editor in its place, which saved
  // with "Delete secrets missing from the file" would archive every
  // secret. (A failed refetch keeps the file already loaded.)
  const loadError = data === undefined ? error : null;

  // Whether there is anything to inherit (the page holds the same
  // record, so this is answered from the cache).
  const record = useRead(
    "GetEnvironment",
    { environment },
    { enabled: opened },
  ).data;
  const [showInherited, setShowInherited] = useState(false);
  const inherited = useRead(
    "GetEnvironmentEnvFile",
    // The resolved file, as a device reads the environment: its
    // own entries, the ones inherited from its ancestors (annotated
    // `# via environment '<path>'`) and its external mappings.
    { environments: [environment], local_only: false },
    { enabled: opened && showInherited },
  );

  const [edited, setEdited] = useState<string | undefined>(undefined);
  const [deleteUnlisted, setDeleteUnlisted] = useState(false);

  const reset = () => {
    setEdited(undefined);
    setDeleteUnlisted(false);
    setShowInherited(false);
  };

  const { mutate: updateEnvFile, isPending: saving } = useWrite(
    "UpdateEnvironmentEnvFile",
    {
      onSuccess: (res) => {
        notifications.show({ message: summary(res), color: "green" });
        inv(
          ["ListSecrets"],
          ["GetSecret"],
          ["GetEnvironment"],
          ["GetEnvironmentEnvFile"],
        );
        reset();
        close();
      },
    },
  );

  const size = useMatches({ base: "xl", lg: "800px" });

  return (
    <>
      <Modal
        opened={opened}
        onClose={() => {
          reset();
          close();
        }}
        title={
          <Group align="center">
            <Text fz="lg">Secrets as .env</Text>
            {!write && (
              <Text fz="md" c="dimmed">
                View only
              </Text>
            )}
          </Group>
        }
        size={size}
      >
        {isPending || saving ? (
          <Center py="xl">
            <Loader />
          </Center>
        ) : (
          <Stack>
            <Text c="dimmed" fz="sm">
              One NAME=value line per secret. # comments directly above a line
              are that secret's description. Only secrets that actually changed
              are written.
            </Text>
            {loadError ? (
              <Text c="red" fz="sm">
                {requestErrorMessage(loadError, "Failed to load the env file.")}
              </Text>
            ) : (
              <MonacoEditor
                language="key_value"
                value={edited ?? data?.env_file ?? ""}
                onValueChange={write ? setEdited : undefined}
                readOnly={!write}
              />
            )}
            {write && !loadError && (
              <Group justify="space-between" align="center">
                <Checkbox
                  label="Delete secrets missing from the file"
                  description="Deleted secrets move to the Archive."
                  checked={deleteUnlisted}
                  onChange={(e) => setDeleteUnlisted(e.currentTarget.checked)}
                />
                <Button
                  leftSection={<ICONS.Save size="1rem" />}
                  onClick={() =>
                    updateEnvFile({
                      environment,
                      env_file: edited ?? data?.env_file ?? "",
                      delete_unlisted: deleteUnlisted,
                    })
                  }
                  loading={saving}
                  disabled={edited === undefined && !deleteUnlisted}
                >
                  Save
                </Button>
              </Group>
            )}
            {record?.parent && (
              <Stack gap="xs" mt="sm">
                <Checkbox
                  label="Show inherited"
                  description="Display only: the resolved file as a device reads it, with the entries inherited from the ancestor environments (annotated # via environment '<path>') and from the external mappings. The editor above only touches this environment's own secrets."
                  checked={showInherited}
                  onChange={(e) => setShowInherited(e.currentTarget.checked)}
                />
                {showInherited &&
                  (inherited.isPending ? (
                    <Center py="md">
                      <Loader size="sm" />
                    </Center>
                  ) : inherited.error ? (
                    // Eg. a mapping in the chain failing to enumerate:
                    // not an empty inheritance.
                    <Text c="red" fz="sm">
                      {requestErrorMessage(
                        inherited.error,
                        "Failed to load the inherited env file.",
                      )}
                    </Text>
                  ) : (
                    <MonacoEditor
                      language="key_value"
                      value={inherited.data?.env_file ?? ""}
                      readOnly
                    />
                  ))}
              </Stack>
            )}
          </Stack>
        )}
      </Modal>

      <Button
        variant="light"
        leftSection={<ICONS.File size="1rem" />}
        onClick={() => {
          reset();
          open();
        }}
      >
        {write ? "Edit as .env" : "View as .env"}
      </Button>
    </>
  );
}
