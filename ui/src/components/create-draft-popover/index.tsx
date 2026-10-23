import {
  ActionIcon,
  Button,
  Group,
  Popover,
  Text,
  Tooltip,
} from "@mantine/core";
import { useDraft } from "@/lib/drafts";
import { useDisclosure } from "@mantine/hooks";
import { Plus, X } from "lucide-react";
import { HoldOpen, useHoldOpen, useShiftKeyListener } from "mogh_ui";
import { type ReactNode } from "react";

/**
 * A create form in a popover, opened by a button labelled `label`.
 * While the form shows a value only once (mogh_ui's `RevealOnce` with
 * `confirmSaved`, eg. a new secret), the popover holds open
 * (`HoldOpen`): neither a click outside, Escape nor its button closes
 * it, only the form's own Done.
 */
export function CreatePopover({
  label,
  width = 500,
  shortcut = true,
  scroll = true,
  children,
}: {
  /** The button opening the form, eg. "Create Provider". */
  label: string;
  width?: number;
  /** Shift+N opens the form; off on a page where another create
   * button holds the shortcut. */
  shortcut?: boolean;
  /** The dropdown scrolls when the form outgrows it. */
  scroll?: boolean;
  children: (close: () => void) => ReactNode;
}) {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  const { held, setHeld } = useHoldOpen();
  useShiftKeyListener("N", () => shortcut && open());
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width={String(width)}
      onChange={toggle}
      closeOnClickOutside={!held}
      closeOnEscape={!held}
      trapFocus
      // Below a modal (200): the role and capability pickers edit in
      // one, which must cover the form. Still above the app (100).
      zIndex={199}
    >
      <Popover.Target>
        <Button
          onClick={held ? open : toggle}
          leftSection={<Plus size="1rem" />}
        >
          {label}
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={scroll ? { overflowY: "auto" } : undefined}
      >
        <HoldOpen.Provider value={setHeld}>{children(close)}</HoldOpen.Provider>
      </Popover.Dropdown>
    </Popover>
  );
}

/**
 * A create form in a popover (`CreatePopover`), with its in-progress
 * values persisted: the dropdown unmounts on close, so the draft
 * lives here (the signed in user's draft `draftKey`, `lib/drafts.ts`)
 * and is restored when reopened. A form holding secret material
 * strips it from what it saves.
 */
export default function CreateDraftPopover<D>({
  label,
  width,
  draftKey,
  emptyDraft,
  shortcut,
  scroll,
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
  const [draft, setDraft] = useDraft<D>(draftKey, emptyDraft);
  return (
    <CreatePopover
      label={label}
      width={width}
      shortcut={shortcut}
      scroll={scroll}
    >
      {(close) => children({ close, draft, setDraft })}
    </CreatePopover>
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
