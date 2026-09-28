# Checkpoints and Archive

Config files and secrets change over time, and a bad change to either can take a service down. Cicada keeps history on both.

## Checkpoints

A **checkpoint** is a stored version of a file's or secret's data, encrypted at rest like the live copy.

With checkpointing **enabled** (the default), every data change records a checkpoint first, so history accumulates without anyone thinking about it. A save through a writable [FUSE mount](./mounts.md#fuse-mounts) counts as one change, recording one checkpoint of the contents the file is closed with rather than one per chunk written. A save made by writing a temp file and renaming it over the original (`sed -i` and most editors) checkpoints the original once, while the temp file, archived by the rename, keeps the checkpoint its own close recorded until it is purged. The mode is set per [filesystem](./filesystems.md) with a per-file override, and individual API writes can force or skip one regardless. Checkpoints can also take a **name and description**, and "known good before cutover" beats scanning timestamps during an incident.

Checkpoints are listed per file or secret, and any one can be read back and re-applied to roll back a bad change. Rolling back is itself a data change, so it records a checkpoint too and you can roll forward again.

Managing checkpoints (renaming, deleting, changing their encryption key) is admin-only, and they rotate with their file or secret onto a new [encryption key](./encryption.md).

Deleting a checkpoint is permanent (checkpoints are not archived), and a file's or secret's **newest** checkpoint cannot be deleted. It records the current value, and its version number is the current version the [Vault API](./ecosystem/vault-api.md#versions-delete-undelete-destroy) serves, so deleting it would rewind the versions and hand its number to the next write. `DeleteCheckpoint` answers `400` for it, `BatchDeleteCheckpoints` refuses the whole batch when it names one, and the UI disables its Delete button. Older checkpoints delete freely, and deleting the file or secret itself (permanently) removes its whole history.

For high-churn files where history is noise, set the file's (or filesystem's) checkpointing mode to `Disabled`.

## Archive

Deleting an **active** file, folder, secret, filesystem, environment, secret provider, filesystem provider, key provider, or encryption key archives it rather than destroying it. Archived resources leave normal listings and device mounts, but stay encrypted in the database and can be **restored** at any time (folders restore with their whole subtree, and name collisions get a ` (restored)` suffix).

Deleting an **archived** resource is permanent.

An archived resource keeps referencing its [encryption key](./encryption.md#deleting-is-archiving), which can be archived after it. Restoring the resource then answers `409` until the key is restored first.

So a fat-fingered delete of a production config file is a restore away from recovery, while purging for good stays possible when you mean it.

### The Archive page

The UI's **Archive** page lists every archived resource you can see, across all kinds, most recently archived first. Each row shows the type, the name, where it lives (the filesystem and parent folder for files and folders, linked to the folder it would restore into, the environment for secrets, the kind for providers and keys), when it was archived, and what it carries along, meaning the archived folders and files under a folder or filesystem, or the secrets in an environment. Search filters across all of that. A row's context menu restores it or deletes it permanently with a confirmation spelling out what goes with it, and selecting rows enables **Restore** and **Permanently Delete** for the selection.

Rows are the roots of archived subtrees, so an archived folder stands for everything under it and an archived filesystem for its files. Restoring a selection follows dependency order, providers first, then encryption keys, filesystems, and environments, then folders, files, and secrets, so a key restores after the provider it lives on.

The page is backed by the `ListArchive` read, returning the same rows tagged by kind (`Filesystem`, `Node`, `Environment`, `Secret`, `SecretProvider`, `FilesystemProvider`, `KeyProvider`, `EncryptionKey`), most recently archived first. Filesystems, nodes, environments, and secrets are narrowed to what your [policies](./access-control.md) grant, and the provider and encryption key sections are admin-only (omitted for everyone else, not an error). Devices cannot call it. Per-kind listings with the usual [search and pagination](./ecosystem/api.md#pagination-search-and-sorting) exist too, namely `ListArchivedFilesystems`, `ListArchivedNodes` (optionally per filesystem), `ListArchivedEnvironments`, `ListArchivedSecrets`, and the admin-only `ListArchivedSecretProviders`, `ListArchivedFilesystemProviders`, `ListArchivedKeyProviders`, and `ListArchivedEncryptionKeys`.

### Batch restore and delete

Every archivable kind has batch writes taking a list of `ids`.

- **Restore** covers `BatchRestoreFilesystems`, `BatchRestoreNodes`, `BatchRestoreEnvironments`, `BatchRestoreSecrets`, `BatchRestoreSecretProviders`, `BatchRestoreFilesystemProviders`, `BatchRestoreKeyProviders`, and `BatchRestoreEncryptionKeys`. Restores apply one id at a time, in order, **all or nothing**. The batch runs in one transaction, so any failure (an unknown id, one that is not archived, a key whose provider is archived, an item whose encryption key is archived) rolls back everything, and the response lists what was restored. The single-restore rules apply per id, so an encryption key needs its provider active, a name taken in the meantime gets the ` (restored)` suffix, and a restored key initializes on the spot. `BatchRestoreNodes` restores each id with its archived descendants and *skips* ids that are not archived (where `RestoreNode` would error), so an overlapping selection, such as a file inside a folder listed earlier, is fine.
- **Delete** covers `BatchDeleteFilesystems`, `BatchDeleteNodes`, `BatchDeleteEnvironments`, `BatchDeleteSecrets`, `BatchDeleteSecretProviders`, `BatchDeleteFilesystemProviders`, `BatchDeleteKeyProviders`, and `BatchDeleteEncryptionKeys`. This is the two-stage delete, decided per id. Active ids are archived, already archived ids removed permanently. The Archive page's **Permanently Delete** sends archived ids, so it purges, while the same request from a normal listing archives.

```bash
curl https://cicada.example.com/write/BatchRestoreSecrets \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "ids": ["sec_01m0...", "sec_01m1..."] }'
```

Permissions follow the single requests. Environments, providers, and encryption keys are admin-only, filesystems and nodes need `filesystem_write`, and secrets need `secret_write` on their environment. The filesystem, node, and secret batches **silently drop** ids a non-admin lacks permission for rather than failing, so check the response for what happened, and the surviving ids may apply in a different order. Filesystems sourced from a [filesystem provider](./filesystems.md#filesystem-providers) keep their trees locked, so their nodes can be neither archived nor restored in batch, though already archived ones can still be purged.
