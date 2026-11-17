# Checkpoints and Archive

Secrets and config files change over time, and a bad change to either can take a service down. Cicada keeps history on both, so a known-good state is easy to restore.

## Checkpoints

A **checkpoint** is a stored version of a secret's or file's data, encrypted at rest like the live copy. With checkpointing **enabled** (the default), every data change records a checkpoint. History accumulates without anyone thinking about it. Any checkpoint can be read back and re-applied to undo a bad change.

The mode is set per [filesystem](./filesystems.md) as `Enabled` (default) or `Disabled`, with a per-file override.

:::tip
For high-churn files where history is not needed, set the file's checkpointing mode to `Disabled`. It can also be set at the filesystem level, which all its files inherit by default.
:::

### Retention

Cicada keeps a configurable maximum number of checkpoints for each secret and each file. This number is the **checkpoint retention**. When Cicada writes a new checkpoint, it keeps the newest checkpoints up to this number and deletes any other unnamed checkpoints. Cicada does not delete a checkpoint that has a name, and does not include it in the retention count.

Set the retention number on a secret, an environment, a file, a folder, or a filesystem. An empty value uses the value of its parent:

- **Secret**: the secret retention, then its environment, then the Cicada default.
- **File**: the file retention, then its folders (the nearest folder first), then the filesystem, then the Cicada default.

The Cicada default is `10`, see [Checkpoint retention](./setup/advanced.mdx#checkpoint-retention). The value `0` keeps all checkpoints. If you decrease the retention, Cicada deletes the other checkpoints of a secret or a file during the next update.

A retention other than `0` can delete checkpoints, so updating retention also requires [`checkpoint:delete`](./access-control/roles-and-capabilities.md#checkpoints) on the target scope.

### Reading checkpoints

Users may list a secret's checkpoints with [`secret:list`](./access-control/roles-and-capabilities.md#secrets) on its environment, and a file's with [`file:list`](./access-control/roles-and-capabilities.md#files) on its filesystem. Reading a checkpoint's _contents_ requires `secret:read` / `file:read`. Devices may not read checkpoints in any case.

| Read                | Returns                                                      |
| ------------------- | ------------------------------------------------------------ |
| `ListCheckpoints`   | A secret's or file's checkpoints, without their data         |
| `GetCheckpointInfo` | A single checkpoint's name, target, and timestamps. No data. |
| `GetCheckpoint`     | A single checkpoint along with its decrypted data            |

### Managing checkpoints

Managing checkpoints requires the [`checkpoint:update` / `checkpoint:delete`](./access-control/roles-and-capabilities.md#checkpoints) capability on the secret's environment or the file's filesystem. Checkpoints [rotate onto a new encryption key](./encryption.md#rotation) alongside their associated secret or file.

| Request                                       | Does                                                          |
| --------------------------------------------- | ------------------------------------------------------------- |
| `UpdateCheckpoint`                            | Renames a checkpoint or changes its description               |
| `UpdateCheckpointEncryptionKey`               | Moves a checkpoint onto another encryption key                |
| `RotateCheckpointEnvelopeKey`                 | Rotates a checkpoint's envelope key under the same master key |
| `DeleteCheckpoint` / `BatchDeleteCheckpoints` | Deletes permanently. Checkpoints are not archived             |

## Archive

Deleting an **active** resource archives it rather than destroying it. To do so, clients must hold the `:delete` capability on the appropriate scope, such as `secret:delete` on a particular environment.

Deleting an **archived** resource is permanent. That requires the `:purge` capability, such as `file:purge` on the filesystem. Until then, archived resources are not included in normal listings and fail device mounts. They stay encrypted in the database and can be **restored** at any time.

- The [purge capabilities](./access-control/roles-and-capabilities.md#capabilities) exist for secrets, files, environments, filesystems, encryption keys, and providers. Of the built-in roles, only `manager` holds these capabilities.
- A multi-select delete is refused with `403` when the caller holds neither the `:delete` nor the `:purge` capability on any target. Otherwise it skips the items the caller lacks the required capability on.

- Name collisions on restore get a ` (restored)` suffix.
- An archived secret, file, or folder cannot be updated. Restore it first to edit it.
- While implied access is on, restoring an environment or a filesystem require the capabilities of the `reader` role on the target resource's scope. See [Naming](./access-control/index.md#naming).
- An archived provider resolves no secret mapping and syncs no filesystem. Its sourced filesystems stay locked until it is restored. Deleting it permanently drops its mappings, and releases its filesystems with their synced files in place.
- An archived filesystem's files stay as they were, but no read serves them (`404`) until the filesystem is restored.
- A provider with a non-archived encryption key attached can not be archived. [Archive the key first](./encryption.md#archiving-keys).
