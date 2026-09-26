# Filesystems

A **Filesystem** is a named tree of folders and files defined centrally in Cicada. File contents are stored [encrypted at rest](./encryption.md) like secrets, so they can hold sensitive information inline. You edit them in the Core UI or over the API, and devices mount the result locally without raw data touching any disk.

A filesystem's name is its mount directory on devices, so it is one path component (not empty, not `.` or `..`, no `/`, at most 255 bytes). It also cannot contain `,`, `|`, `;`, `?` or a line break, which separate [mount specs](./mounts.md), their parameters and hook selectors, and start the query of a `cicada://` path. A `=` or a bare `*` is allowed, but a [hook](./mounts.md#reload-and-restart-hooks) has to select such a filesystem by its mountpoint. See the [name rules](./ecosystem/api.md#name-rules).

## Configuration

Each folder or file carries its own settings.

- **Permission** is an octal mode (like `0644`) applied on delivery, defaulting to `0755` for folders and `0644` for files. With the mount-level `uid` / `gid` options, it controls which local users can read each file.
- **Checkpointing mode** decides whether edits to the file automatically record version history. See [Checkpoints](./checkpoints.md).
- **Interpolation mode** sets how secret references in the file are written, e.g. `[[SECRET_NAME]]`. See [Templates](./templates.md).

Both modes are also set on the filesystem, and a file set to `Inherit` (the default) follows it. A filesystem has nothing to inherit from, so `Inherit` there is refused with `400`.

## Interpolation and Environment Layering

Files interpolate against secret environments, governed by the file's interpolation mode. Which environments a file resolves against is set per api call or [device mount](./mounts.md), with the `env=` parameter, by id or path.

```toml
# staging device
filesystems = ["app|env=app/staging"]

# production device
filesystems = ["app|env=app/prod"]
```

[Environments form a tree](./secrets.md#environments), and a child inherits its parents. Shared values live once in `app`, `app/staging` and `app/prod` override only what differs, and `env=app/prod` resolves against both. The template file is identical everywhere.

Several environments can also be listed, `,`-separated, for values that do not share a parent: `env=app/prod,shared/prod`. They apply in order, and when a name exists in several, **the later one wins**.

A mount with no `env=` has no secrets available at all. Templates only resolve against environments you select explicitly, and that the device is granted by policy.

## Encryption key

The [encryption key](./encryption.md) protecting file contents is **filesystem-wide**. Every file encrypts under it, chosen at creation (defaulting to the global default key) and changed on the filesystem's config page. Changing it rotates every file and its checkpoints in one operation.

Each file still shows the key its data is under, read-only. It differs from the filesystem's key only while a rotation is unfinished, for example when a file's previous key was unavailable part way through. Such a filesystem is flagged unhealthy with the affected files marked *Unrotated*, and saving its key again rotates the remainder.

## Terraform

Filesystems and their files can be managed as code with the [terraform provider](./ecosystem/terraform.md). Keep each file as a real file on disk next to the terraform config and read it with `file()`, rather than inlining contents in HCL, and you keep editor support and syntax highlighting for the format it actually is.

```hcl
resource "cicada_filesystem" "app" {
  name = "app"
}

resource "cicada_node" "prometheus_yml" {
  filesystem = cicada_filesystem.app.id
  name       = "prometheus.yml"
  kind       = "File"
  perm       = "0644"
  data       = file("${path.module}/files/prometheus.yml")
}

resource "cicada_node" "conf_d" {
  filesystem = cicada_filesystem.app.id
  name       = "conf.d"
  kind       = "Folder"
}

resource "cicada_node" "app_conf" {
  filesystem = cicada_filesystem.app.id
  parent     = cicada_node.conf_d.inode
  name       = "app.conf"
  kind       = "File"
  data       = file("${path.module}/files/app.conf")
}
```

If these files hold only secret *references* like `[[DB_PASSWORD]]`, they are safe to commit alongside the terraform config. Otherwise the file can be gitignored just like environment files.

`parent` is an inode number, `1` for the filesystem root by default, so nesting means referencing another node's `inode`. `perm` is a string, since HCL numbers have no octal form. Leaving `data` out entirely means terraform does not manage the contents at all, for files devices write through a [writable mount](./mounts.md#writable-mounts).

If the files already live in a git repository, point a [filesystem provider](#filesystem-providers) at it instead of copying them through terraform.

## Filesystem Providers

A **Filesystem Provider** syncs a filesystem's contents from a git repository instead of the API, so config that already lives in git can be delivered directly to devices with secrets interpolated in.

A provider is the git host, a base URL (like `https://github.com`) plus one access token shared by every repository on it. Each filesystem names its own **source**, the repository path on the provider, a subfolder or file, and optionally a branch or tag to pin. A filesystem has at most one source, and any number of filesystems can source different repositories through one provider.

Syncing materializes the repo contents as ordinary nodes, encrypted under the filesystem's key, interpolating secrets and delivering through mounts like any other file. The executable bit maps to `0755`, everything else gets the defaults. The repository is the source of truth, so the file tree is read-only in the UI and API while a source is set, and edits happen through commits. Filesystem settings stay editable, and clearing the source releases the filesystem back to hand-managed with its current content.

The repositories are polled for changes every `poll_interval_secs` of their provider (default `300`), and the **Refresh** API syncs immediately. `0` turns polling off, leaving Refresh as the only trigger, and the interval can be at most `3153600000` (100 years). A longer one is refused with `400`.

A private repository's https token is stored just like a [secret provider credential](./secrets.md#secret-providers), either encrypted on the database under an encryption key, or read from a file on the Core host (`token_path`). Core follows no redirect from `https` to plain `http`, so the token never travels unencrypted, and a host redirecting that way fails to sync. Setting or changing that path takes a **super admin**, and so does an endpoint that is not an `https://` URL (a local path or a `file://` URL, which git clones straight off the Core host), since both point Core at its own disk (see [Paths on the Core host](./access-control.md#paths-on-the-core-host)).

Changing the endpoint of a provider holding a token needs the token again in the same update, since Core never sends a stored credential to a new endpoint. Send a new `credential`, or, as a super admin, the `token_path` (even unchanged), or drop the token with `clear_credential: true` when the new endpoint needs none. Otherwise the update is refused with `400` (see [Changing a provider's endpoint](./access-control.md#changing-a-providers-endpoint)). An endpoint equal to the stored one once trimmed and without its trailing `/` is no change. A provider holding no token, for public repositories, changes its endpoint freely.

Core keeps a bare clone of each synced repository under `repo_cache_path` (default `/repo-cache`, env `CICADA_REPO_CACHE_PATH`). It is purely a cache, safe to clear at any time and fine on tmpfs, and anything missing is refetched on the next sync.

Deleting a provider archives it. Syncing stops, but the sources keep their filesystems locked so half-stale trees aren't edited by accident. Restoring resumes syncing. Permanently deleting it releases the sources, leaving the synced files in place and editable.

## Deleting is archiving

Deleting a file, folder, or filesystem moves it to the **archive** rather than destroying it. Archived data stays encrypted in the database and can be inspected or restored later. See [Checkpoints and Archive](./checkpoints.md). An archived file or folder stays where it was archived, so moving it is refused with `400` until it is restored.

## Delivery

Ideally the service loads files directly over the Cicada API, but that needs support in the application. Otherwise the Periphery agent delivers them, mounting them into RAM-backed tmpfs directories or serving them live over FUSE, with secrets interpolated by Core on the way. See [Mounting on Devices](./mounts.md).
