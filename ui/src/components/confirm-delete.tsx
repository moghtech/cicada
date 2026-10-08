import { ActionIcon, Button, Flex, Modal, Text } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { Trash2 } from "lucide-react";
import { ReactNode, useRef } from "react";

/** Control the modal externally (eg. from a context menu): no trigger
 * button renders, and the types require `onClose` alongside `opened`;
 * without it the modal could never be dismissed. */
type ConfirmDeleteControlProps =
  | { opened: boolean; onClose: () => void }
  | { opened?: undefined; onClose?: undefined };

const ConfirmDelete = ({
  action = "Delete",
  entityType,
  name,
  info,
  note = "Note: This action may not be undoable.",
  onConfirm,
  loading,
  disabled,
  iconOnly,
  opened: controlledOpened,
  onClose,
}: {
  action?: string;
  entityType?: string;
  name: string;
  info?: ReactNode;
  /** The cautionary line under `info`. Deletes which only move the
   * item to the archive should override the default. */
  note?: ReactNode;
  onConfirm: () => Promise<unknown>;
  loading?: boolean;
  disabled?: boolean;
  iconOnly?: boolean;
} & ConfirmDeleteControlProps) => {
  const [internalOpened, { open, close: internalClose }] = useDisclosure(false);
  const controlled = controlledOpened !== undefined;
  const opened = controlled ? controlledOpened : internalOpened;
  const close = controlled ? (onClose ?? (() => {})) : internalClose;
  const formatted_et = entityType ? ` ${entityType}` : "";
  // One delete at a time: a second press before `loading` shows
  // would send it twice, and a second delete purges an archived row
  // (as ConfirmSave guards its save).
  const inFlight = useRef(false);
  const confirm = () => {
    if (inFlight.current) return;
    inFlight.current = true;
    onConfirm()
      .then(close)
      .catch((err) => console.error(err))
      .finally(() => {
        inFlight.current = false;
      });
  };
  return (
    <>
      <Modal
        opened={opened}
        onClose={close}
        title={
          <Flex gap="0.3rem" align="center">
            {action}
            {formatted_et} <Text fw="bolder">{name}</Text>
          </Flex>
        }
      >
        <Flex direction="column" gap="lg">
          {info}
          <span>{note}</span>
          <Button
            onClick={confirm}
            variant="filled"
            color="red"
            loading={loading}
            leftSection={<Trash2 size="1rem" />}
            fullWidth
          >
            {action}
            {formatted_et}
          </Button>
        </Flex>
      </Modal>
      {controlled ? null : iconOnly ? (
        <ActionIcon disabled={disabled} onClick={open} size="xl">
          <Trash2 size="1.3rem" />
        </ActionIcon>
      ) : (
        <Button
          disabled={disabled}
          onClick={open}
          leftSection={<Trash2 size="1rem" />}
        >
          {action}
          {formatted_et}
        </Button>
      )}
    </>
  );
};

export default ConfirmDelete;
