import InlineCode from "@/components/inline-code";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { expiresTimestamp, type ExpiresOption } from "@/lib/expires";
import {
  Button,
  Group,
  Modal,
  Select,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { CircleCheckBig, Plus } from "lucide-react";
import { CopyButton } from "mogh_ui";
import { useState } from "react";

/** Create a recovery key for a device: the private key is shown
 * once, in the modal, after creation. */
export default function CreateRecoveryKey({
  device,
}: {
  device: Types.DeviceRecord;
}) {
  const [opened, { open, close }] = useDisclosure(false);
  // The shown private key must not vanish on a stray click.
  const [showingKey, setShowingKey] = useState(false);
  return (
    <>
      <Button onClick={open} leftSection={<Plus size="1rem" />}>
        Create Recovery Key
      </Button>
      <Modal
        opened={opened}
        onClose={close}
        onExitTransitionEnd={() => setShowingKey(false)}
        closeOnClickOutside={!showingKey}
        title={
          <Group gap="xs">
            <Text opacity={0.6}>Create Recovery Key:</Text>
            <Text fw="bold">{device.name}</Text>
          </Group>
        }
      >
        <CreateRecoveryKeyForm
          device={device}
          close={close}
          onCreated={() => setShowingKey(true)}
        />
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
function CreateRecoveryKeyForm({
  device,
  close,
  onCreated,
}: {
  device: Types.DeviceRecord;
  close: () => void;
  onCreated: () => void;
}) {
  const inv = useInvalidate();
  const [expires, setExpires] = useState<ExpiresOptions>("24 hours");
  const [privateKey, setPrivateKey] = useState<string | null>(null);
  const { mutate, isPending } = useWrite("CreateRecoveryKey", {
    onSuccess: ({ private_key }) => {
      notifications.show({
        message: "Created recovery key.",
        color: "green",
      });
      inv(["ListRecoveryKeys"]);
      setPrivateKey(private_key);
      onCreated();
    },
  });

  if (privateKey) {
    return (
      <Stack>
        <Text>Save the recovery key. It cannot be retrieved again later.</Text>
        <Group gap="sm" wrap="nowrap">
          <TextInput value={privateKey} w="100%" ff="monospace" readOnly />
          <CopyButton content={privateKey} />
        </Group>
        <Text c="dimmed" fz="sm">
          Set it as <InlineCode>CICADA_RECOVERY_KEY</InlineCode> on the device's
          Periphery and restart it. It works once.
        </Text>
        <Button
          leftSection={<CircleCheckBig size="1rem" />}
          onClick={() => close()}
        >
          Done
        </Button>
      </Stack>
    );
  }

  return (
    <Stack>
      <Text c="dimmed" fz="sm">
        When the device's own key is refused (expired, lost or replaced), the
        Periphery holding this key registers a new key pair in place of the
        device's keys.
      </Text>
      <Select
        label="Expires"
        description="An unused recovery key stops working after this."
        data={EXPIRES_OPTIONS}
        value={expires}
        onChange={(value) => value && setExpires(value as ExpiresOptions)}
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
