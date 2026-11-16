import ConfirmSave from "@/components/confirm-save";
import { TextInput } from "@mantine/core";
import { useEffect, useState } from "react";

/** The fields of a checkpointed contents save: the caller spreads
 * them into its UpdateNodeData / UpdateSecretData request. */
export interface CheckpointSave {
  data: string;
  checkpoint_name?: string;
  checkpoint_description?: string;
}

export interface ConfirmCheckpointSaveProps {
  /** The target's name: the diff language follows its extension.
   * Absent while the target is loading, which disables the save. */
  name: string | undefined;
  /** The target's current contents. */
  original: string | null | undefined;
  /** The draft contents; `undefined` when there is nothing to save. */
  data: string | undefined;
  /** Sends the write. A rejection keeps the modal (and the
   * checkpoint's name and description) as they are. */
  onSave: (save: CheckpointSave) => Promise<unknown>;
  /** The checkpoint description the form starts with. */
  initDescription?: string;
  restore?: boolean;
  disabled?: boolean;
}

/**
 * Save (or restore) the contents of a file or secret behind a diff
 * confirmation, with an optional name and description for the
 * checkpoint the save creates.
 *
 * The name field starts empty, and a name is sent only when the user
 * types one: Core keeps a named checkpoint beyond the retention and
 * leaves it out of the count, so a name the UI made up would keep
 * every such save forever.
 */
export default function ConfirmCheckpointSave({
  name,
  original,
  data,
  onSave,
  initDescription,
  restore,
  disabled,
}: ConfirmCheckpointSaveProps) {
  const [checkpointName, setCheckpointName] = useState("");
  const [checkpointDescription, setCheckpointDescription] =
    useState(initDescription);
  useEffect(() => setCheckpointDescription(initDescription), [initDescription]);
  return (
    <ConfirmSave
      name={name ?? ""}
      disabled={disabled || name === undefined || data === undefined}
      original={original ?? ""}
      modified={data ?? ""}
      extra={
        <>
          <TextInput
            autoFocus
            label="Name"
            value={checkpointName}
            onChange={(e) => setCheckpointName(e.target.value)}
            placeholder="Optional: named checkpoints are always kept."
          />
          <TextInput
            label="Description"
            value={checkpointDescription}
            onChange={(e) => setCheckpointDescription(e.target.value)}
            placeholder="Add description (optional)"
          />
        </>
      }
      onConfirm={async () => {
        await onSave({
          data: data ?? "",
          // A blank name names nothing.
          checkpoint_name: checkpointName.trim() || undefined,
          checkpoint_description: checkpointDescription || undefined,
        });
        setCheckpointName("");
        setCheckpointDescription("");
      }}
      restore={restore}
    />
  );
}
