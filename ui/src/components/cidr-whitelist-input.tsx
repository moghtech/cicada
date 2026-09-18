import {
  Button,
  Popover,
  Stack,
  TagsInput,
  TagsInputProps,
  Text,
} from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { Pencil } from "lucide-react";
import { useState } from "react";

export interface CidrWhitelistInputProps extends Omit<
  TagsInputProps,
  "data" | "value" | "onChange"
> {
  /** Absent on records typeshare marks optional (serde default). */
  value?: string[];
  onChange: (value: string[]) => void;
}

/** Free text entry of an ip list: CIDR ranges or bare ips (source
 * ip whitelists, the audit logs ip filter). Entries are validated
 * server side (400 on an invalid one), so the input only splits and
 * trims. */
export default function CidrWhitelistInput({
  value = [],
  onChange,
  ...props
}: CidrWhitelistInputProps) {
  return (
    <TagsInput
      placeholder={value.length ? "Add ip or CIDR" : "All ips allowed"}
      value={value}
      onChange={(value) =>
        onChange(value.map((entry) => entry.trim()).filter(Boolean))
      }
      splitChars={[",", " "]}
      styles={{
        pillsList: {
          flexWrap: "nowrap",
          overflowX: "auto",
          scrollbarWidth: "none",
        },
      }}
      {...props}
    />
  );
}

/** The whitelist summarized in a table cell, with an inline popover
 * editor. */
export function CidrWhitelistCell({
  value,
  onSave,
}: {
  value: string[];
  onSave: (value: string[]) => void;
}) {
  const [opened, { open, close }] = useDisclosure(false);
  const [draft, setDraft] = useState<string[]>(value);
  return (
    <Popover
      opened={opened}
      onChange={(opened) => (opened ? open() : close())}
      position="bottom-start"
      width={360}
      trapFocus
    >
      <Popover.Target>
        <Button
          variant="subtle"
          size="compact-sm"
          color={value.length ? undefined : "gray"}
          rightSection={<Pencil size="0.8rem" />}
          onClick={() => {
            setDraft(value);
            open();
          }}
        >
          {value.length ? value.join(", ") : "All ips"}
        </Button>
      </Popover.Target>
      <Popover.Dropdown onClick={(e) => e.stopPropagation()}>
        <Stack gap="sm">
          <Text fz="sm">
            Source ips this key is accepted from, as CIDR ranges or bare ips.
            Empty allows all ips.
          </Text>
          <CidrWhitelistInput value={draft} onChange={setDraft} autoFocus />
          <Button
            size="compact-sm"
            onClick={() => {
              onSave(draft);
              close();
            }}
          >
            Save
          </Button>
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}
