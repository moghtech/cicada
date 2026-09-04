import ConfirmSave from "./confirm-save";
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
   * checkpoint message) as they are. */
  onSave: (save: CheckpointSave) => Promise<unknown>;
  initName?: string;
  initDescription?: string;
  restore?: boolean;
  disabled?: boolean;
}

/**
 * Save (or restore) the contents of a file or secret behind a diff
 * confirmation, with an optional message and description for the
 * checkpoint the save creates.
 */
export default function ConfirmCheckpointSave({
  name,
  original,
  data,
  onSave,
  initName,
  initDescription,
  restore,
  disabled,
}: ConfirmCheckpointSaveProps) {
  const [checkpointName, setCheckpointName] = useState(initName);
  const [checkpointDescription, setCheckpointDescription] =
    useState(initDescription);
  useEffect(() => setCheckpointName(initName), [initName]);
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
            label="Message"
            value={checkpointName}
            onChange={(e) => setCheckpointName(e.target.value)}
            placeholder="Add message (optional)"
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
          checkpoint_name: checkpointName,
          checkpoint_description: checkpointDescription,
        });
        setCheckpointName("");
        setCheckpointDescription("");
      }}
      restore={restore}
    />
  );
}
