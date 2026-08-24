# Filesystems

A **Filesystem** is a named tree of folders and files defined centrally in Cicada. You edit the contents in the Core UI or over the API, and devices mount the result locally — there is no git repo to clone and no files to copy around by hand.

Filesystems are the unit of distribution and access control: a device is granted access to whole filesystems (via [policies](./access-control.md)), and a [mount](./mounts.md) always targets one filesystem (optionally narrowed to a sub-path).

## Files and folders

Every entry in a filesystem is a **node** — either a folder or a file. File contents are stored in Core [encrypted at rest](./encryption.md).

Each node carries its own settings:

- **Permission** — an octal mode (like `0644`) applied to the file when it is delivered to a device. If unset, defaults are used: `0755` for folders, `0644` for files. Combined with the mount-level `uid` / `gid` options, this controls exactly which local users can read each delivered file.
- **Interpolation mode** — how secret references in the file are written, e.g. `[[SECRET_NAME]]`. See [Templates](./templates.md).
- **Checkpointing mode** — whether edits to the file automatically record version history. See [Checkpoints](./checkpoints.md).
- **Encryption key** — which [encryption key](./encryption.md) protects the contents at rest.

## Filesystem defaults and inheritance

Interpolation mode, checkpointing mode, and encryption key are also configured on the filesystem itself, as defaults. Files default to `Inherit` for the interpolation and checkpointing modes, so in the common case you set these once per filesystem and never think about them per file. Any individual file can override the default — for example, disabling interpolation on a file that legitimately contains `[[...]]` text, or pointing an especially sensitive file at a different encryption key.

## Deleting is archiving

Deleting a file, folder, or filesystem moves it to the **archive** rather than destroying it. Archived data stays encrypted in the database and can be inspected or restored later. See [Checkpoints and Archive](./checkpoints.md).

## Delivery

Filesystems don't do anything by themselves — they are delivered to devices by the Periphery agent, which mounts them into RAM-backed tmpfs directories (or serves them live over FUSE) and interpolates secrets into the files on the way. See [Mounting on Devices](./mounts.md).
