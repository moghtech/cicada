import { useInvalidate, useWrite } from "@/lib/hooks";
import { Button, Group, Modal, PasswordInput, Text } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { kindInitializable } from "@/kinds/encryption-key";
import { Types } from "cicada_client";
import { Plus, SquareArrowUp } from "lucide-react";
import { FC } from "react";

/**
 * The Initialize of a key awaiting its material: `target` (else a
 * button) opening a modal that takes the key. Every caller holds the
 * key's record (a listing row, the key page, a Split key's part), so
 * nothing is read here and the target shows at once. A kind that
 * takes no material (a Disk or Database key loads its own) renders
 * nothing: Core refuses to initialize it.
 */
const InitializeEncryptionKey = ({
  encryptionKey,
  target: Target,
  onInit,
}: {
  encryptionKey: Pick<Types.EncryptionKeyEntity, "id" | "name" | "kind">;
  target?: FC<{ onClick?: () => void }>;
  onInit?: () => void;
}) => {
  const [opened, { open, close }] = useDisclosure(false);
  if (!kindInitializable(encryptionKey.kind)) {
    return null;
  }
  return (
    <>
      {Target ? (
        <Target onClick={open} />
      ) : (
        <Button onClick={open} leftSection={<Plus size="1rem" />}>
          Initialize Encryption Key
        </Button>
      )}
      <Modal
        onClick={(e) => e.stopPropagation()}
        opened={opened}
        onClose={close}
        title={
          <Group gap="xs">
            <Text opacity={0.6}>Initialize Key:</Text>
            <Text fw="bold">{encryptionKey.name}</Text>
          </Group>
        }
      >
        <InitializeEncryptionKeyForm
          key_id={encryptionKey.id}
          split={encryptionKey.kind === Types.EncryptionKeyKind.Split}
          close={close}
          onInit={onInit}
        />
      </Modal>
    </>
  );
};

const InitializeEncryptionKeyForm = ({
  key_id,
  split,
  close,
  onInit,
}: {
  key_id: string;
  /** A Split key: it loads from its parts, the combined key being an
   * override. */
  split: boolean;
  close: () => void;
  onInit?: () => void;
}) => {
  const inv = useInvalidate();
  const { mutate: initialize, isPending } = useWrite(
    "InitializeEncryptionKey",
    {
      onSuccess: () => {
        inv(["GetEncryptionKey"], ["ListEncryptionKeys"]);
        notifications.show({
          message: "Initialized encryption key",
          color: "green",
        });
        close();
        onInit?.();
      },
    },
  );
  const form = useForm({
    mode: "uncontrolled",
    initialValues: {
      key: "",
    },
    validate: {
      key: (key) => (key.length ? null : "Key cannot be empty"),
    },
  });

  return (
    <form
      onSubmit={form.onSubmit((form) =>
        initialize({ id: key_id, key: form.key }),
      )}
      style={{ display: "flex", flexDirection: "column", gap: "1rem" }}
    >
      {split && (
        <Text size="sm" c="dimmed">
          Initialize its parts, unless you supplied the key.
        </Text>
      )}
      <PasswordInput
        {...form.getInputProps("key")}
        withAsterisk
        autoFocus
        label={split ? "Combined Key" : "Key"}
        placeholder="Paste key"
        key={form.key("key")}
      />
      <Button
        leftSection={<SquareArrowUp size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Initialize
      </Button>
    </form>
  );
};

export default InitializeEncryptionKey;
