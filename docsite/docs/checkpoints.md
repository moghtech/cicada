# Checkpoints and Archive

Config files and secrets change over time, and a bad change to either can take a service down. Cicada keeps history on both.

## Checkpoints

A **checkpoint** is a stored version of a file's or secret's data, encrypted at rest like the live copy. With checkpointing **enabled** (the default), every data change records a checkpoint first, so history accumulates without anyone thinking about it, and any checkpoint can be read back and re-applied to roll back a bad change.

```mermaid
flowchart LR
  A[data change] -->|records| B[checkpoint]
  B -->|GetCheckpoint| C[data read back]
  C -->|UpdateNodeData or UpdateSecretData| D[rollback]
  D -->|is a data change too| B
```

```bash
# List a file's checkpoints, newest first. A secret's: { "type": "Secret", "id": "secret_..." }
curl https://cicada.example.com/read/ListCheckpoints \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "target": { "type": "Node", "id": "node_01m0..." } }'
# => [{ "id": "ckpt_01m2...", "target": { "type": "Node", "id": "node_01m0..." },
#       "name": "known good before cutover", "description": "", "encryption_key": "...",
#       "created_at": "...", "updated_at": "..." }, ...]

# Read one back with its data
curl https://cicada.example.com/read/GetCheckpoint \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "id": "ckpt_01m2..." }'
# => { "id": "ckpt_01m2...", ..., "data": "DB_PASSWORD={{DB_PASSWORD}}\n" }

# Roll back: write that data to the file (UpdateSecretData for a secret).
# A rollback is a data change, so it records a checkpoint too, and you can roll forward again.
curl https://cicada.example.com/write/UpdateNodeData \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "id": "node_01m0...", "data": "DB_PASSWORD={{DB_PASSWORD}}\n", "checkpoint_name": "rollback to known good" }'
```

`ListCheckpoints` takes the usual `terms` (name substrings), `limit` (default `30`, `0` for all), `page`, `sort_by` (`CreatedAt`, newest first, the default) and `sort_desc`. Checkpoints can take a **name and description** (`checkpoint_name` / `checkpoint_description` on the write, or `UpdateCheckpoint` later, which admins also reach on the checkpoint's page), and "known good before cutover" beats scanning timestamps during an incident.

| Operation | Checkpoints recorded |
|---|---|
| API write (`UpdateNodeData`, `UpdateSecretData`, `CreateNode`, ...) | One per write, as the mode says. Node writes take `checkpoint: true` / `false` to force or skip one regardless |
| Save through a writable [FUSE mount](./mounts.md#fuse-mounts) | One, of the contents the file is closed with, not one per chunk written |
| Save by writing a temp file and renaming it over the original (`sed -i`, most editors) | One for the original. The temp file, archived by the rename, keeps the checkpoint its own close recorded until it is purged |
| Rollback | One, since it is a data change, so you can roll forward again |

The mode is set per [filesystem](./filesystems.md) (`Enabled`, the default, or `Disabled`), with a per-file override (`Inherit`, the default for files, `Enabled` or `Disabled`).

:::tip
For high-churn files where history is noise, set the file's (or filesystem's) checkpointing mode to `Disabled`.
:::

### Reading checkpoints

Checkpoint history is for **users** who can read the file or secret: read access to the file's filesystem or the secret's environment, however it is [granted](./access-control.md), grants its checkpoints too. Devices get a `403` on all three reads, even on a grant, since they only ever serve the current contents.

| Read | Returns |
|---|---|
| `ListCheckpoints` | A file's or secret's checkpoints, without their data |
| `GetCheckpointInfo` | One checkpoint's name, target and timestamps, without decrypting its data |
| `GetCheckpoint` | One checkpoint with its data |

### Managing checkpoints

Managing checkpoints is admin-only, and they rotate with their file or secret onto a new [encryption key](./encryption.md).

| Request | Does |
|---|---|
| `UpdateCheckpoint` | Renames a checkpoint or changes its description |
| `UpdateCheckpointEncryptionKey` | Moves a checkpoint onto another encryption key |
| `RotateCheckpointEnvelopeKey` | Rotates a checkpoint's envelope key under the same master key |
| `DeleteCheckpoint` / `BatchDeleteCheckpoints` | Deletes permanently: checkpoints are not archived |

<details>
<summary>The newest checkpoint cannot be deleted, and the Vault version note</summary>

- A file's or secret's **newest** checkpoint cannot be deleted. It records the current value, and its version number is the current version the [Vault API](./ecosystem/vault-api.md#versions-delete-undelete-destroy) serves, so deleting it would rewind the versions and hand its number to the next write.
- `DeleteCheckpoint` answers `400` for it, `BatchDeleteCheckpoints` refuses the whole batch when it names one, and the UI disables its Delete button.
- Older checkpoints delete freely, and deleting the file or secret itself (permanently) removes its whole history.
- `UpdateCheckpointEncryptionKey` and `RotateCheckpointEnvelopeKey` are compare-and-swap on the envelope they read: a rotation committed in between (a key-wide one, say) answers `409` rather than being reverted; retry.
- A checkpoint's `data` comes back `null` when its encryption key is not initialized.
- A version destroyed through the [Vault API](./ecosystem/vault-api.md#versions-delete-undelete-destroy), which takes an admin like the checkpoint deletes here, keeps only a tombstone, its version number for the Vault metadata, without data or key. The checkpoint requests here leave it out (listings skip it, the others answer `404`), and deleting the secret removes it with the rest of the history.

</details>

## Archive

Deleting an **active** resource archives it rather than destroying it, and deleting an **archived** resource is permanent, which takes an admin. Archived resources leave normal listings and device mounts, but stay encrypted in the database and can be **restored** at any time, so a fat-fingered delete of a production config file is a restore away from recovery, while purging for good stays possible when you mean it.

```mermaid
stateDiagram-v2
  [*] --> Active
  Active --> Archived : delete
  Archived --> Active : restore
  Archived --> Deleted : delete again (admins), permanent
  Deleted --> [*]
```

| Kind | Archives | Carries along |
|---|---|---|
| File, folder | Yes | A folder's whole subtree, which restores with it |
| Secret | Yes | |
| Filesystem | Yes | Its files |
| Environment | Yes | Its secrets |
| Secret provider, filesystem provider, key provider | Yes | |
| Encryption key | Yes, see [Deleting is archiving](./encryption.md#deleting-is-archiving) | |
| Everything else (users, devices, policies, onboarding keys, API keys, signing keys, secret mappings, checkpoints) | No: a delete is permanent | |

- Name collisions on restore get a ` (restored)` suffix.
- An archived filesystem's files stay as they were, but no read serves them (`404`) until the filesystem is restored.
- Reading an archived resource by id is for admins, who browse and restore the archive: `GetNode`, `GetSecret`, `GetSecretInfo`, `GetSecretMapping`, the provider and encryption key reads, and the checkpoint reads answer everyone else the `404` of a missing resource. Files on an archived filesystem and the secrets and secret mappings of an archived environment count as archived, and `ListSecretMappings` lists an archived environment's mappings to admins only.
- An archived file, folder or secret takes no writes but the restore and the permanent delete. Edits, data writes and envelope rotations (`UpdateNode`, `UpdateNodeData`, `RotateNodeEnvelopeKey`, `UpdateSecret`, `UpdateSecretData`, `RotateSecretEnvelopeKey`, a checkpoint rollback) answer `400`, restore it first, and so do the files of an archived filesystem and the secrets of an archived environment.
- An archived resource keeps referencing its [encryption key](./encryption.md#deleting-is-archiving), which can be archived after it.
- Restoring the resource then answers `409` until the key is restored first.

### The Archive page

The UI's **Archive** page lists every archived resource you can see, across all kinds, most recently archived first.

- Each row shows the type, the name, where it lives (the filesystem and parent folder for files and folders, linked to the folder it would restore into, the environment for secrets, the kind for providers and keys), when it was archived, and what it carries along (the archived folders and files under a folder or filesystem, the secrets in an environment). Search filters across all of that.
- Rows are the roots of archived subtrees: an archived folder stands for everything under it, and an archived filesystem for its files.
- A row's context menu restores it or deletes it permanently, with a confirmation spelling out what goes with it, and selecting rows enables **Restore** and **Permanently Delete** for the selection. Permanent deletes are offered to admins only.
- Restoring a selection follows dependency order, providers first, then encryption keys, filesystems, and environments, then folders, files, and secrets, so a key restores after the provider it lives on.

```bash
curl https://cicada.example.com/read/ListArchive \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{}'
# => [{ "type": "Node", "item": { ... } }, { "type": "Secret", "item": { ... } }, ...]
```

The page is backed by the `ListArchive` read, returning the same rows tagged by kind (`Filesystem`, `Node`, `Environment`, `Secret`, `SecretProvider`, `FilesystemProvider`, `KeyProvider`, `EncryptionKey`), most recently archived first. Filesystems, nodes, environments, and secrets are narrowed to what you are [granted](./access-control.md), the provider and encryption key sections are admin-only (omitted for everyone else, not an error), and devices cannot call it. The rows carry what the page shows, since only admins can open an archived resource itself.

Per-kind listings with the usual [search and pagination](./ecosystem/api.md#pagination-search-and-sorting) exist too: `ListArchivedFilesystems`, `ListArchivedNodes` (optionally per filesystem), `ListArchivedEnvironments`, `ListArchivedSecrets`, and the admin-only `ListArchivedSecretProviders`, `ListArchivedFilesystemProviders`, `ListArchivedKeyProviders`, `ListArchivedEncryptionKeys`.

### Batch restore and delete

Every archivable kind has batch writes taking a list of `ids`.

| Requests | Semantics |
|---|---|
| `BatchRestoreFilesystems`, `BatchRestoreNodes`, `BatchRestoreEnvironments`, `BatchRestoreSecrets`, `BatchRestoreSecretProviders`, `BatchRestoreFilesystemProviders`, `BatchRestoreKeyProviders`, `BatchRestoreEncryptionKeys` | **All or nothing, in one transaction.** Ids apply one at a time, in order. Any failure (an unknown id, one that is not archived, a key whose provider is archived, an item whose encryption key is archived) rolls back everything, and the response lists what was restored |
| `BatchDeleteFilesystems`, `BatchDeleteNodes`, `BatchDeleteEnvironments`, `BatchDeleteSecrets`, `BatchDeleteSecretProviders`, `BatchDeleteFilesystemProviders`, `BatchDeleteKeyProviders`, `BatchDeleteEncryptionKeys` | **Two-stage, decided per id.** Active ids are archived, already archived ids removed permanently. The Archive page's **Permanently Delete** sends archived ids, so it purges, while the same request from a normal listing archives |

- Every batch write, these and the plain deletes, answers in request order: the records the request names, in the order it names them (an id named twice once, at its first place), then what came along without being named (a folder's or an environment's descendants), in the order they were written. A client can pair the answer with its selection.
- The single-restore rules apply per id: an encryption key needs its provider active, a name taken in the meantime gets the ` (restored)` suffix, and a restored key initializes on the spot.
- `BatchRestoreNodes` restores each id with its archived descendants and *skips* ids that are not archived (where `RestoreNode` would error), so an overlapping selection, such as a file inside a folder listed earlier, is fine.

```bash
curl https://cicada.example.com/write/BatchRestoreSecrets \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "ids": ["secret_01m0...", "secret_01m1..."] }'
```

- Permissions follow the single requests: environments, providers, and encryption keys are admin-only, filesystems and nodes need `filesystem_write`, and secrets need `secret_write` on their environment.
- Purging takes an admin. A policy writer's single delete of an archived filesystem, file or secret is a `403`, and its batch deletes archive the active ids and leave the archived ones out.
- The filesystem, node, and secret batches **silently drop** ids a non-admin lacks permission for rather than failing, so check the response for what happened, and the surviving ids may apply in a different order.
- Filesystems sourced from a [filesystem provider](./filesystems.md#filesystem-providers) keep their trees locked, so their nodes can be neither archived nor restored in batch, though already archived ones can still be purged.
