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
import { useLeaveGuard } from "@/lib/leave-guard";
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
 * their secrets when the checkbox opts in. What the environment
 * inherits and maps is left to the (view only) full environment
 * modal. */
export default function EnvFileModal({
  environment,
  write,
  deleteUnlisted: canDeleteUnlisted = write,
}: {
  environment: string;
  /** Without write access (creating and updating secrets) the modal
   * only displays the file. */
  write: boolean;
  /** Whether saving may archive the secrets missing from the file
   * (deleting secrets). Default: `write`. */
  deleteUnlisted?: boolean;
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

  const [edited, setEdited] = useState<string | undefined>(undefined);
  const [deleteUnlisted, setDeleteUnlisted] = useState(false);
  // The edit lives only in memory (it holds secret values): nothing
  // brings it back after a reload.
  useLeaveGuard(edited !== undefined);

  const reset = () => {
    setEdited(undefined);
    setDeleteUnlisted(false);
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
                {canDeleteUnlisted && (
                  <Checkbox
                    label="Delete secrets missing from the file"
                    description="Deleted secrets move to the Archive."
                    checked={deleteUnlisted}
                    onChange={(e) => setDeleteUnlisted(e.currentTarget.checked)}
                  />
                )}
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
                  ml="auto"
                >
                  Save
                </Button>
              </Group>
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
