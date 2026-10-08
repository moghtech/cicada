import {
  ActionIcon,
  Button,
  Group,
  Popover,
  Text,
  Tooltip,
} from "@mantine/core";
import { useDisclosure, useLocalStorage } from "@mantine/hooks";
import { Plus, X } from "lucide-react";
import { useShiftKeyListener } from "mogh_ui";
import { type ReactNode } from "react";

/**
 * A create form in a popover, with its in-progress values persisted:
 * the dropdown unmounts on close, so the draft lives here (in
 * localStorage under `draftKey`) and is restored when reopened. A
 * form holding secret material strips it from what it saves.
 */
export default function CreateDraftPopover<D>({
  label,
  width = 500,
  draftKey,
  emptyDraft,
  shortcut = true,
  scroll = true,
  children,
}: {
  /** The button opening the form, eg. "Create Provider". */
  label: string;
  width?: number;
  draftKey: string;
  emptyDraft: D;
  /** Shift+N opens the form; off on a page where another create
   * button holds the shortcut. */
  shortcut?: boolean;
  /** The dropdown scrolls when the form outgrows it. */
  scroll?: boolean;
  children: (props: {
    close: () => void;
    draft: D;
    setDraft: (draft: D) => void;
  }) => ReactNode;
}) {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => shortcut && open());
  const [draft, setDraft] = useLocalStorage<D>({
    key: draftKey,
    defaultValue: emptyDraft,
    getInitialValueInEffect: false,
  });
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width={String(width)}
      onChange={toggle}
      trapFocus
    >
      <Popover.Target>
        <Button onClick={toggle} leftSection={<Plus size="1rem" />}>
          {label}
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={scroll ? { overflowY: "auto" } : undefined}
      >
        {children({ close, draft, setDraft })}
      </Popover.Dropdown>
    </Popover>
  );
}

/** A draft create form's header: its title, and the button
 * clearing the draft. */
export function DraftFormHeader({
  title,
  onClear,
}: {
  title: string;
  onClear: () => void;
}) {
  return (
    <Group justify="space-between">
      <Text fw="bold">{title}</Text>
      <Tooltip label="Clear draft">
        <ActionIcon
          variant="subtle"
          color="gray"
          onClick={onClear}
          aria-label="Clear draft"
        >
          <X size="1rem" />
        </ActionIcon>
      </Tooltip>
    </Group>
  );
}
