# Filesystems

A **Filesystem** is a named tree of folders and files defined centrally in Cicada. File contents are stored in the database [encrypted at rest](./encryption.md), just like secrets, and can store sensitive information inline securely. You edit the contents in the Core UI or over the API, and devices mount the result locally, without any raw data touching any machine's disk.

## Configuration

Each folder or file carries its own settings.

- **Permission** is an octal mode (like `0644`) applied to the file when it is delivered to a device. If it is unset, the defaults are `0755` for folders and `0644` for files. Combined with the mount-level `uid` / `gid` options, this controls exactly which local users can read each delivered file.
- **Checkpointing mode** decides whether edits to the file automatically record version history. See [Checkpoints](./checkpoints.md).
- **Interpolation mode** sets how secret references in the file are written, e.g. `[[SECRET_NAME]]`. See [Templates](./templates.md).

## Interpolation and Environment Layering

Files support interpolation against configured secret environments governed by the file's interpolation mode. Which environments a file resolves against is decided per api call or [device mount](./mounts.md), with the `env=` parameter.

```toml
# staging device
filesystems = ["app|env=base,staging"]

# production device
filesystems = ["app|env=base,prod"]
```

Environments are applied in order, and when the same secret name exists in several, **the later environment wins**. Values shared across deployments live once in `base`, and each deployment's environment overrides only what differs. The template file itself is identical everywhere.

A mount with no `env=` parameter has no environment secrets available at all. Templates only ever resolve against environments you explicitly select (and that the device is granted by policy).

## Encryption key

The [encryption key](./encryption.md) protecting file contents at rest is **filesystem-wide**. Every file on a filesystem encrypts under the filesystem's key, chosen at creation (defaulting to the global default key) and changed on the filesystem's config page. Changing it rotates every file (and its checkpoints) onto the new key in one operation.

Each file still displays the key its data is currently under, read-only. It only ever differs from the filesystem's key while a rotation is unfinished (for example, a file's previous key was unavailable part way through). A filesystem with such stragglers is flagged as unhealthy in the filesystems list and on the filesystem page, with the affected files marked *Unrotated*, and saving the filesystem's encryption key again rotates the remainder.

## Filesystem Providers

A **Filesystem Provider** syncs a filesystem's contents from a git repository instead of the API, so config that already lives in git can be delivered directly to devices with secrets interpolated in.

A provider is the git host, a base URL (like `https://github.com`) plus one access token shared by every repository on it. Each filesystem then names its own **source**, which is the repository path on the provider, a repo subfolder or file, and optionally a branch or tag to pin. A filesystem has at most one source, and any number of filesystems can source different repositories through the same provider and credential.

Syncing materializes the repo contents as ordinary nodes. Files are stored encrypted under the filesystem's encryption key, interpolate secrets like any other file, and deliver through mounts unchanged. The executable bit maps to permission `0755`, and everything else gets the defaults. The repository is the source of truth. While a filesystem has a source, its file tree is read-only in the UI and API, and edits happen only through commits. Filesystem-level settings stay editable, and clearing the source releases the filesystem back to hand-managed with its current content.

The repositories are polled for changes, and the **Refresh** API syncs immediately. A private repository's https token is stored just like a [secret provider credential](./secrets.md#secret-providers), either encrypted on the database under an encryption key, or read from a file on the Core host.

Core keeps a bare clone of each synced repository under `repo_cache_path` (default `/repo-cache`, env `CICADA_REPO_CACHE_PATH`). It is purely a cache, safe to clear at any time, and a tmpfs mount works. Anything missing is refetched on the next sync.

Deleting a provider archives it. Syncing stops, but the sources keep their filesystems locked so half-stale trees aren't edited by accident. Restoring resumes syncing. Permanently deleting the provider from the archive fully releases the sources. The previously synced files remain and now become editable.

## Deleting is archiving

Deleting a file, folder, or filesystem moves it to the **archive** rather than destroying it. Archived data stays encrypted in the database and can be inspected or restored later. See [Checkpoints and Archive](./checkpoints.md).

## Delivery

Ideally, files are loaded directly (via the Cicaca API) by the service which requires them, but this requires support by the application. For generic applications, they are delivered to devices by the Periphery agent, which mounts them into RAM-backed tmpfs directories (or serves them live over FUSE), fetching contents with secrets interpolated by Core on the way. See [Mounting on Devices](./mounts.md).
