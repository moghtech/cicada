import InlineCode from "@/components/inline-code";
import { useDraft } from "@/lib/drafts";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  expiresOption,
  expiresTimestamp,
  type ExpiresOption,
} from "@/lib/expires";
import { Button, Group, Modal, Select, Stack, Text } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Plus } from "lucide-react";
import { HoldOpen, RevealOnce, useHoldOpen } from "mogh_ui";

import { useState } from "react";

/** Create a recovery key for a device: the private key is shown
 * once, in the modal, after creation. Core needs a recent login for
 * it (the reauthentication prompt otherwise: the login page and
 * back), so the form keeps its draft. */
export default function CreateRecoveryKey({
  device,
}: {
  device: Types.DeviceRecord;
}) {
  const [opened, { open, close }] = useDisclosure(false);
  // The shown private key must not vanish on a stray click or Escape:
  // only its Done closes the modal then.
  const { held, setHeld } = useHoldOpen();
  return (
    <>
      <Button onClick={open} leftSection={<Plus size="1rem" />}>
        Create Recovery Key
      </Button>
      <Modal
        opened={opened}
        onClose={close}
        closeOnClickOutside={!held}
        closeOnEscape={!held}
        withCloseButton={!held}
        title={
          <Group gap="xs">
            <Text opacity={0.6}>Create Recovery Key:</Text>
            <Text fw="bold">{device.name}</Text>
          </Group>
        }
      >
        <HoldOpen.Provider value={setHeld}>
          <CreateRecoveryKeyForm device={device} close={close} />
        </HoldOpen.Provider>
      </Modal>
    </>
  );
}

const EXPIRES_OPTIONS = [
  "1 hour",
  "24 hours",
  "7 days",
  "Never",
] as const satisfies readonly ExpiresOption[];
type ExpiresOptions = (typeof EXPIRES_OPTIONS)[number];

const EMPTY_DRAFT = { expires: "24 hours" as ExpiresOptions };

function CreateRecoveryKeyForm({
  device,
  close,
}: {
  device: Types.DeviceRecord;
  close: () => void;
}) {
  const inv = useInvalidate();
  // The draft is the signed in user's, for every device: the choice
  // is the key's, not the device's.
  const [draft, setDraft] = useDraft(
    "create-recovery-key-draft-v1",
    EMPTY_DRAFT,
  );
  const expires = expiresOption(
    draft.expires,
    EXPIRES_OPTIONS,
    EMPTY_DRAFT.expires,
  );
  const [privateKey, setPrivateKey] = useState<string | null>(null);
  const { mutate, isPending } = useWrite("CreateRecoveryKey", {
    onSuccess: ({ private_key }) => {
      notifications.show({
        message: "Created recovery key.",
        color: "green",
      });
      inv(["ListRecoveryKeys"]);
      setDraft(EMPTY_DRAFT);
      setPrivateKey(private_key);
    },
  });

  if (privateKey) {
    return (
      <RevealOnce
        confirmSaved
        message="Save the recovery key. It cannot be retrieved again later."
        values={[{ label: "Private key", value: privateKey, monospace: true }]}
        onDone={close}
      >
        <Text c="dimmed" fz="sm">
          Set it as <InlineCode>CICADA_RECOVERY_KEY</InlineCode> on the device's
          Periphery and restart it. It works once.
        </Text>
      </RevealOnce>
    );
  }

  return (
    <Stack>
      <Text c="dimmed" fz="sm">
        When the device has no key yet, or its own key is refused (expired, lost
        or replaced), the Periphery holding this key registers a new key pair in
        place of the device's keys.
      </Text>
      <Select
        label="Expires"
        description="An unused recovery key stops working after this."
        data={EXPIRES_OPTIONS}
        value={expires}
        onChange={(value) =>
          value && setDraft({ expires: value as ExpiresOptions })
        }
        allowDeselect={false}
      />
      {!device.enabled && (
        <Text c="Warning" fz="sm">
          This device is disabled. A disabled device can't be recovered, enable
          it before the key is used.
        </Text>
      )}
      <Button
        leftSection={<Plus size="1rem" />}
        loading={isPending}
        onClick={() =>
          mutate({ device: device.id, expires: expiresTimestamp(expires) })
        }
      >
        Create Recovery Key
      </Button>
    </Stack>
  );
}
