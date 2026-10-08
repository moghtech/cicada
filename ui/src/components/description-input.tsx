import { ICONS } from "@/lib/icons";
import { Button, Group, Text, TextInput } from "@mantine/core";
import { useEffect, useState } from "react";

/**
 * A record's description: an input with a Save button for those who
 * may change it, the text otherwise. Saving an empty input clears the
 * description.
 *
 * The draft ends when the record's description changes (a save here,
 * or anyone else's), so the input follows the record again; a failed
 * save keeps it to retry. Key the element by the record id where the
 * page is reused for another record.
 */
export default function DescriptionInput({
  description,
  editable,
  onSave,
  saving,
}: {
  description: string;
  editable: boolean;
  /** Rejects when the save fails (the write's notification says why). */
  onSave: (description: string) => Promise<unknown>;
  saving?: boolean;
}) {
  const [draft, setDraft] = useState<string>();
  useEffect(() => setDraft(undefined), [description]);

  if (!editable) {
    return description ? (
      <Text style={{ whiteSpace: "pre-wrap" }}>{description}</Text>
    ) : (
      <Text c="dimmed">No description</Text>
    );
  }

  const changed = draft !== undefined && draft !== description;
  const save = () => {
    if (changed && !saving) onSave(draft).catch(() => {});
  };

  return (
    <Group>
      <TextInput
        aria-label="Description"
        placeholder="No description"
        value={draft ?? description}
        onChange={(e) => setDraft(e.currentTarget.value)}
        onKeyDown={(e) => e.key === "Enter" && save()}
        w={{ base: "100%", xs: 400 }}
      />
      <Button
        leftSection={<ICONS.Save size="1rem" />}
        disabled={!changed}
        loading={saving}
        onClick={save}
      >
        Save
      </Button>
    </Group>
  );
}
