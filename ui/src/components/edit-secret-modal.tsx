import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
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
  /// Without write access the modal only displays the data.
  write: boolean;
}

export default function EditSecretModal({
  id,
  name,
  environment,
  write,
}: EditSecretModalProps) {
  const [opened, { open, close }] = useDisclosure(false);
  const inv = useInvalidate();

  const { data: secret, isPending } = useRead(
    "GetSecret",
    { id },
    { enabled: opened },
  );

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
            <Textarea
              value={edited ?? secret?.data ?? ""}
              onChange={(e) => setEdited(e.target.value)}
              placeholder={write ? "Input data..." : "No data"}
              resize="vertical"
              readOnly={!write}
              styles={{ input: { minHeight: 200, fontFamily: "monospace" } }}
            />
            {write && (
              <Button
                leftSection={<ICONS.Save size="1rem" />}
                onClick={() =>
                  updateSecretData({
                    id,
                    data: edited ?? secret?.data ?? "",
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
        {write ? "Edit" : "View"}
      </Button>
    </>
  );
}
