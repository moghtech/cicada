# Checkpoints and Archive

Config files and secrets change over time, and a bad change to either can take a service down. Cicada keeps history on both, so a known-good state is easy to restore.

## Checkpoints

A **checkpoint** is a stored version of a file's or secret's data, encrypted at rest like the live copy. With checkpointing **enabled** (the default), every data change records a checkpoint. History accumulates without anyone thinking about it. Any checkpoint can be read back and re-applied to undo a bad change.

The mode is set per [filesystem](./filesystems.md) as `Enabled` (default) or `Disabled`, with a per-file override.

:::tip
For high-churn files where history is not needed, set the file's checkpointing mode to `Disabled`. It can also be set at the filesystem level, which all its files inherit by default.
:::

### Reading checkpoints

**Users** who can read the associated file or secret can read its checkpoints. **Devices** get a `403` on all checkpoint reads.

| Read                | Returns                                                      |
| ------------------- | ------------------------------------------------------------ |
| `ListCheckpoints`   | A file's or secret's checkpoints, without their data         |
| `GetCheckpointInfo` | A single checkpoint's name, target, and timestamps. No data. |
| `GetCheckpoint`     | A single checkpoint along with its decrypted data            |

### Managing checkpoints

Managing checkpoints is admin-only. Checkpoints rotate with their file or secret onto a new [encryption key](./encryption.md).

| Request                                       | Does                                                          |
| --------------------------------------------- | ------------------------------------------------------------- |
| `UpdateCheckpoint`                            | Renames a checkpoint or changes its description               |
| `UpdateCheckpointEncryptionKey`               | Moves a checkpoint onto another encryption key                |
| `RotateCheckpointEnvelopeKey`                 | Rotates a checkpoint's envelope key under the same master key |
| `DeleteCheckpoint` / `BatchDeleteCheckpoints` | Deletes permanently. Checkpoints are not archived             |

## Archive

Deleting an **active** resource archives it rather than destroying it. Deleting an **archived** resource is permanent, and takes an admin. Archived resources are not included in normal listings and fail device mounts. They stay encrypted in the database and can be **restored** at any time.

- Name collisions on restore get a ` (restored)` suffix.
- An archived file, folder or secret cannot be updated. Restore it first to edit it.
- An archived provider resolves no secret mapping and syncs no filesystem. Its sourced filesystems stay locked until it is restored. Deleting it permanently drops its mappings, and releases its filesystems with their synced files in place.
- An archived filesystem's files stay as they were, but no read serves them (`404`) until the filesystem is restored.
- A provider with a non-archived encryption key attached can not be archived. [Archive the key first](./encryption.md#archiving-keys).
