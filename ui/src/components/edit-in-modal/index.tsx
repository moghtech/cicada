import { ICONS } from "@/lib/icons";
import { Button, Group, Modal, ModalProps, Stack } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { HoldOpen } from "mogh_ui";
import { type ReactNode, useContext, useEffect } from "react";

/**
 * A field read inline and edited in a modal: `summary` over an Edit
 * button, and the editor (`children`) in a modal titled `label`,
 * which Done closes. The editor applies its changes as they are made:
 * the modal stages nothing, so closing it any way keeps them (the
 * page's own Save or Cancel decides). Inside a create popover the
 * modal holds the popover open (`HoldOpen`): a click in the modal,
 * outside the popover, would close the popover otherwise, dropping
 * the form.
 */
export default function EditInModal({
  label,
  summary,
  disabled,
  children,
  ...props
}: {
  /** The modal's title, eg. "Roles"; the Edit button is named after
   * it ("Edit roles"). */
  label: string;
  /** The field as read inline. */
  summary: ReactNode;
  /** No editing: the Edit button shows disabled. */
  disabled?: boolean;
  /** The editor. */
  children: ReactNode;
} & Omit<Omit<ModalProps, "onClose">, "opened">) {
  const [opened, { open, close }] = useDisclosure(false);
  const hold = useContext(HoldOpen);
  useEffect(() => {
    hold(opened);
    return () => hold(false);
  }, [hold, opened]);
  return (
    <>
      <Stack gap="md" align="start">
        {summary}
        <Button
          variant="default"
          size="xs"
          leftSection={<ICONS.Edit size="0.9rem" />}
          onClick={open}
          disabled={disabled}
          aria-label={`Edit ${label.toLowerCase()}`}
        >
          Edit
        </Button>
      </Stack>
      <Modal opened={opened} onClose={close} title={label} size="xl" {...props}>
        <Stack gap="md">
          {children}
          <Group justify="end">
            <Button onClick={close}>Done</Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}
