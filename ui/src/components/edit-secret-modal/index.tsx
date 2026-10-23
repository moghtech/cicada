import {
  requestErrorMessage,
  useInvalidate,
  useRead,
  useWrite,
} from "@/lib/hooks";
import {
  Button,
  Center,
  Group,
  Loader,
  Modal,
  Stack,
  Text,
  Textarea,
} from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { useState } from "react";
import { ICONS } from "@/lib/icons";

export interface EditSecretModalProps {
  id: string;
  name: string;
  environment: string;
  /** `secret:read`: the value shows. */
  read: boolean;
  /** `secret:update`: the value can be changed. Without `read` too,
   * the change is write-only: a new value replaces the hidden one. */
  update: boolean;
}

export default function EditSecretModal({
  id,
  name,
  environment,
  read,
  update: write,
}: EditSecretModalProps) {
  const [opened, { open, close }] = useDisclosure(false);
  const inv = useInvalidate();

  // The value is only read with `secret:read`: a write-only client
  // replaces it unseen.
  const {
    data: secret,
    isPending: readPending,
    error,
  } = useRead("GetSecret", { id }, { enabled: opened && read });
  const isPending = read && readPending;
  // A failed read (the environment's key not loaded after a restart,
  // a 403, a 502) is no empty secret: never an empty editor in its
  // place, which a writer could save over the real value. (A failed
  // refetch keeps the value already loaded.)
  const loadError = secret === undefined ? error : null;

  const [edited, setEdited] = useState<string | undefined>(undefined);

  const { mutate: updateSecretData, isPending: saving } = useWrite(
    "UpdateSecretData",
    {
      onSuccess: () => {
        notifications.show({ message: "Saved secret data.", color: "green" });
        inv(["GetSecret", { id }]);
        inv(["ListSecrets"]);
        setEdited(undefined);
        close();
      },
    },
  );

  return (
    <>
      <Modal
        opened={opened}
        onClose={() => {
          setEdited(undefined);
          close();
        }}
        title={
          <Group align="center">
            <Text fz="lg">{name}</Text>
            <Text fz="md" c="dimmed">
              Env: {environment}
            </Text>
          </Group>
        }
        size="xl"
      >
        {isPending || saving ? (
          <Center py="xl">
            <Loader />
          </Center>
        ) : (
          <Stack>
            {loadError ? (
              <Text c="red" fz="sm">
                {requestErrorMessage(loadError, "Failed to read the secret.")}
              </Text>
            ) : (
              <Textarea
                value={edited ?? secret?.data ?? ""}
                onChange={(e) => setEdited(e.target.value)}
                placeholder={
                  !read
                    ? "Input a new value. The current one stays hidden."
                    : write
                      ? "Input data..."
                      : "No data"
                }
                resize="vertical"
                readOnly={!write}
                aria-label={`${name} data`}
                styles={{ input: { minHeight: 200, fontFamily: "monospace" } }}
              />
            )}
            {write && !loadError && (
              <Button
                leftSection={<ICONS.Save size="1rem" />}
                onClick={() =>
                  edited !== undefined &&
                  updateSecretData({
                    id,
                    data: edited,
                  })
                }
                loading={saving}
                disabled={edited === undefined}
                ml="auto"
              >
                Save
              </Button>
            )}
          </Stack>
        )}
      </Modal>

      {read || write ? (
        <Button
          leftSection={
            write ? <ICONS.Edit size="1rem" /> : <ICONS.View size="1rem" />
          }
          variant={write ? "filled" : "light"}
          onClick={(e) => {
            e.stopPropagation();
            setEdited(undefined);
            open();
          }}
          w={{ base: 200, lg: 300 }}
          justify="start"
        >
          {!read ? "Set value" : write ? "Edit" : "View"}
        </Button>
      ) : (
        <Text c="dimmed" fz="sm">
          Value hidden
        </Text>
      )}
    </>
  );
}
