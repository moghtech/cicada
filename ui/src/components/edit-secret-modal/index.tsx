import { useInvalidate, useWrite } from "@/lib/hooks";
import { useDecryptedContents } from "@/lib/decrypted-contents";
import { useLeaveGuard } from "@/lib/leave-guard";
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
import UnreadContents from "@/components/unread-contents";

export interface EditSecretModalProps {
  id: string;
  name: string;
  environment: string;
  /** The secret's encryption key, as its listing row carries it. */
  encryptionKey?: string;
  /** That key's name, as the row carries it. */
  encryptionKeyName?: string;
  /** `secret:read`: the value shows. */
  read: boolean;
  /** `secret:update`: the value can be changed. Without `read` too,
   * the change is write-only: a new value replaces the hidden one. */
  update: boolean;
}

export default function EditSecretModal(props: EditSecretModalProps) {
  const { name, environment, read, update: write } = props;
  const [opened, { open, close }] = useDisclosure(false);
  return (
    <>
      <Modal
        opened={opened}
        onClose={close}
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
        {/* Mounted while the modal shows (through its closing
            transition): the value is read, and the draft kept, only
            then. */}
        <SecretValue {...props} onSaved={close} />
      </Modal>

      {read || write ? (
        <Button
          leftSection={
            write ? <ICONS.Edit size="1rem" /> : <ICONS.View size="1rem" />
          }
          variant={write ? "filled" : "light"}
          onClick={(e) => {
            e.stopPropagation();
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

/**
 * The secret's value, read as the secret page reads it
 * ([useDecryptedContents]) and only with `secret:read`: a write-only
 * client replaces it unseen. A failed read (a 403, a 503) or a key
 * awaiting initialization (Core answers 409, the notice the secret
 * page shows) is no empty secret: never an empty editor in its
 * place, which a writer could save over the real value. The key listing, read with
 * `encryption_key:list` alone, names the key, and tells a write-only
 * client that it awaits initialization (Core would refuse the new
 * value).
 */
function SecretValue({
  id,
  name,
  encryptionKey,
  encryptionKeyName,
  read,
  update: write,
  onSaved,
}: EditSecretModalProps & { onSaved: () => void }) {
  const inv = useInvalidate();
  const value = useDecryptedContents(
    { type: "GetSecret", params: { id } },
    { readable: read, encryptionKey, encryptionKeyName },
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
        onSaved();
      },
    },
  );
  // The edit lives only in memory: nothing brings it back after a
  // reload.
  useLeaveGuard(edited !== undefined);

  if (saving) {
    return (
      <Center py="xl">
        <Loader />
      </Center>
    );
  }
  if (value.state !== "ready" && value.state !== "hidden") {
    return <UnreadContents contents={value} />;
  }
  return (
    <Stack>
      <Textarea
        value={edited ?? value.data ?? ""}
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
        // The decrypted value, shown on purpose: never handed to the
        // browser's spellchecker (some send the text to a remote
        // service) or autofill, as SecretTextarea does.
        spellCheck={false}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        styles={{ input: { minHeight: 200, fontFamily: "monospace" } }}
      />
      {write && (
        <Button
          leftSection={<ICONS.Save size="1rem" />}
          onClick={() =>
            edited !== undefined && updateSecretData({ id, data: edited })
          }
          disabled={edited === undefined}
          ml="auto"
        >
          Save
        </Button>
      )}
    </Stack>
  );
}
