# Checkpoints and Archive

Config files and secrets change over time, and a bad change to either can take a service down. Cicada keeps history on both.

## Checkpoints

A **checkpoint** is a stored version of a file's or secret's data, encrypted at rest like the live data.

With checkpointing **enabled** (the default), every data change automatically records a checkpoint first, so edit history accumulates without anyone thinking about it. The mode is set per [filesystem](./filesystems.md) with per-file override, and individual API writes can force or skip a checkpoint regardless of mode. Checkpoints can also be given a **name and description** at write time, and "known good before cutover" beats scanning timestamps during an incident.

Checkpoints are listed per file or secret, and any checkpoint's contents can be read back and re-applied to roll back a bad change. Rolling back is itself a data change, so with checkpointing enabled it records a checkpoint too, which means you can roll forward again.

Managing checkpoints (renaming, deleting, changing their encryption key) is admin-only. When a file or secret is rotated to a new [encryption key](./encryption.md), its checkpoints are rotated along with it.

For high-churn files where history is noise, set the file's (or filesystem's) checkpointing mode to `Disabled`.

## Archive

Deleting an **active** file, folder, secret, filesystem, environment, secret provider, filesystem provider, key provider, or encryption key doesn't destroy it. It moves it to the archive. Archived resources disappear from normal listings and from device mounts, but remain encrypted in the database and can be **restored** at any time (folders restore with their whole subtree, and name collisions get a ` (restored)` suffix).

Deleting an **archived** resource is permanent.

This two-step delete means a fat-fingered delete of a production config file is a restore away from recovery, while still giving you a real way to purge data for good when you mean it.

### The Archive page

The UI's **Archive** page lists every archived resource you can see, across all kinds, most recently archived first. Each row shows the type, the name, and where it lives, which is the filesystem and parent folder for files and folders (linked to the folder it would restore into), the environment for secrets, and the kind for providers and keys. It also shows when it was archived, and what it carries along, meaning the archived folders and files under a folder or filesystem, or the secrets in an environment. Search filters across all of that. A row's context menu restores it or deletes it permanently (with a confirmation spelling out what goes with it), and selecting rows enables **Restore** and **Permanently Delete** for the whole selection.

Rows are the roots of archived subtrees. An archived folder stands for everything under it, and the files of an archived filesystem are represented by the filesystem itself. Restoring a selection follows dependency order, with filesystem, key, and secret providers first, then encryption keys, filesystems, and environments, then folders, files, and secrets, so a key restores after the provider it lives on.

The page is backed by the `ListArchive` read, which returns the same rows tagged by kind (`Filesystem`, `Node`, `Environment`, `Secret`, `SecretProvider`, `FilesystemProvider`, `KeyProvider`, `EncryptionKey`), most recently archived first. Filesystems, nodes, environments, and secrets are narrowed to what your [policies](./access-control.md) grant, while the provider and encryption key sections are included only for admins (omitted for everyone else, not an error). Devices cannot call it. Per-kind listings with the usual [search and pagination](./ecosystem/api.md#pagination-search-and-sorting) exist too, namely `ListArchivedFilesystems`, `ListArchivedNodes` (optionally per filesystem), `ListArchivedEnvironments`, `ListArchivedSecrets`, and the admin-only `ListArchivedSecretProviders`, `ListArchivedFilesystemProviders`, `ListArchivedKeyProviders`, and `ListArchivedEncryptionKeys`.

### Batch restore and delete

Every archivable kind has batch write requests taking a list of `ids`.

- **Restore** covers `BatchRestoreFilesystems`, `BatchRestoreNodes`, `BatchRestoreEnvironments`, `BatchRestoreSecrets`, `BatchRestoreSecretProviders`, `BatchRestoreFilesystemProviders`, `BatchRestoreKeyProviders`, and `BatchRestoreEncryptionKeys`. Restores apply one id at a time, in the given order, **all or nothing**. The batch runs in one transaction, so any failure, whether an unknown id, one that is not archived, or a key whose provider is archived, rolls back the whole batch and restores nothing, and the response lists every restored resource. The single-restore rules apply to each id, so an encryption key needs its key provider active, a name taken in the meantime gets the ` (restored)` suffix, and a restored key initializes on the spot. `BatchRestoreNodes` restores each id with its archived descendants and *skips* ids that are not archived (where `RestoreNode` would error), so an overlapping selection, such as a file inside a folder listed earlier, is fine.
- **Delete** covers `BatchDeleteFilesystems`, `BatchDeleteNodes`, `BatchDeleteEnvironments`, `BatchDeleteSecrets`, `BatchDeleteSecretProviders`, `BatchDeleteFilesystemProviders`, `BatchDeleteKeyProviders`, and `BatchDeleteEncryptionKeys`. This is the two-stage delete, decided per id. Active ids are archived, and already archived ids are removed permanently. The Archive page's **Permanently Delete** sends archived ids, so it purges, while the same request from a normal listing archives.

```bash
curl https://cicada.example.com/write/BatchRestoreSecrets \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "ids": ["sec_01m0...", "sec_01m1..."] }'
```

Permissions follow the single requests. Environments, providers, and encryption keys are admin-only, filesystems and nodes need `filesystem_write` on the filesystem, and secrets need `secret_write` on their environment. The filesystem, node, and secret batches **silently drop** ids a non-admin client lacks permission for rather than failing, so check the response for what actually happened, and the surviving ids may apply in a different order. Git-sourced filesystems keep their trees locked, so nodes on them can be neither archived nor restored in batch, though already archived nodes can still be purged.
