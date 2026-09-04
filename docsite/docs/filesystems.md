# Filesystems

A **Filesystem** is a named tree of folders and files defined centrally in Cicada. You edit the contents in the Core UI or over the API, and devices mount the result locally — there is no git repo to clone and no files to copy around by hand.

Filesystems are the unit of distribution and access control: a device is granted access to whole filesystems (via [policies](./access-control.md)), and a [mount](./mounts.md) always targets one filesystem (optionally narrowed to a sub-path).

## Files and folders

Every entry in a filesystem is a **node** — either a folder or a file. File contents are stored in Core [encrypted at rest](./encryption.md).

Each node carries its own settings:

- **Permission** — an octal mode (like `0644`) applied to the file when it is delivered to a device. If unset, defaults are used: `0755` for folders, `0644` for files. Combined with the mount-level `uid` / `gid` options, this controls exactly which local users can read each delivered file.
- **Interpolation mode** — how secret references in the file are written, e.g. `[[SECRET_NAME]]`. See [Templates](./templates.md).
- **Checkpointing mode** — whether edits to the file automatically record version history. See [Checkpoints](./checkpoints.md).

## Filesystem defaults and inheritance

Interpolation mode and checkpointing mode are also configured on the filesystem itself, as defaults. Files default to `Inherit` for both, so in the common case you set these once per filesystem and never think about them per file. Any individual file can override the default — for example, disabling interpolation on a file that legitimately contains `[[...]]` text.

## Encryption key

The [encryption key](./encryption.md) protecting file contents at rest is **filesystem-wide**: every file on a filesystem encrypts under the filesystem's key, chosen at creation (defaulting to the global default key) and changed on the filesystem's config page. Changing it rotates every file — and its checkpoints — onto the new key in one operation.

Each file still displays the key its data is currently under, read-only: it only ever differs from the filesystem's key while a rotation is unfinished (for example, a file's previous key was unavailable part way through). A filesystem with such stragglers is flagged as unhealthy — in the filesystems list and on the filesystem page, with the affected files marked *Unrotated* — and saving the filesystem's encryption key again (even unchanged) rotates the remainder.

## Filesystem Providers

A **Filesystem Provider** syncs a filesystem's contents from a git repository instead of the API, so config that already lives in git can be delivered — encrypted, access-controlled, and secret-interpolated — without maintaining it twice.

A provider is the git host: a base URL (like `https://github.com`) plus one access token shared by every repository on it. Each filesystem then names its own **source** — the repository path on the provider, a repo subfolder (or the repo root, or a single file: the file then becomes the only file at the filesystem root), and optionally a branch or tag to pin (unpinned sources follow the remote HEAD). A filesystem has at most one source, and any number of filesystems can source different repositories through the same provider and credential.

Syncing materializes the repo contents as ordinary nodes: files are stored encrypted under the filesystem's encryption key, interpolate secrets like any other file, and deliver through mounts unchanged. The executable bit maps to permission `0755` (everything else gets the defaults). The repository is the source of truth — while a filesystem has a source, its file tree is read-only in the UI and API, and edits happen through commits. Files removed from the repo are archived, not destroyed. Filesystem-level settings (name, defaults, encryption key) stay editable, and clearing the source releases the filesystem back to hand-managed with its current content.

The repositories are polled for changes (default every 300 seconds per provider; `0` disables polling), and the **Refresh** action — on a filesystem or on the whole provider — syncs immediately. Only changed files are re-encrypted on sync. A private repository's https token is stored like a [secret provider credential](./secrets.md#secret-providers): encrypted on the database under an encryption key, or read from a file on the Core host; public repositories need no credential at all.

Core keeps a bare clone of each synced repository under `repo_cache_path` (default `/repo-cache`, env `CICADA_REPO_CACHE_PATH`). It is purely a cache: safe to clear at any time, and a tmpfs mount works — anything missing is refetched on the next sync.

Deleting a provider archives it: syncing stops, but the sources keep their filesystems locked so half-stale trees aren't edited by accident. Restoring resumes syncing. Permanently deleting the provider from the archive releases the sources — the synced files remain, and become editable again.

## Deleting is archiving

Deleting a file, folder, or filesystem moves it to the **archive** rather than destroying it. Archived data stays encrypted in the database and can be inspected or restored later. See [Checkpoints and Archive](./checkpoints.md).

## Delivery

Filesystems don't do anything by themselves — they are delivered to devices by the Periphery agent, which mounts them into RAM-backed tmpfs directories (or serves them live over FUSE), fetching contents with secrets interpolated by Core on the way. See [Mounting on Devices](./mounts.md).
