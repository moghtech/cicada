# Filesystems

A **Filesystem** is a named tree of folders and files defined centrally in Cicada, with the contents stored [encrypted at rest](./encryption.md) like secrets, so they can hold sensitive information inline. You edit them in the Core UI or over the API, and devices mount the result locally without raw data touching any disk.

A filesystem's name is its mount directory on devices, so it is a single path component of at most 255 bytes without `,`, `|`, `;`, `?` or a line break, the separators of mount specs: see the [name rules](./ecosystem/api.md#name-rules) for the full list and the `=` / `*` hook caveat. Renaming a filesystem moves its mount on every device, and changes which group reads it through [implied access](./access-control.md#implied-access), so it takes an admin: a policy's `filesystem_write` covers the other settings, not the name.

## Configuration

Each folder or file carries its own settings, and the filesystem holds the defaults its nodes inherit.

| Setting | Default | Meaning | Set on |
|---|---|---|---|
| **Permission** | none: tmpfs mounts deliver `0700` folders and `0600` files | Octal mode (like `0644`) applied on delivery. Who reads a mount on the device is set by its `uid` / `gid`, see [Local file permissions](./mounts.md#local-file-permissions). | file, folder |
| **Checkpointing mode** | `Inherit` on nodes | Whether edits to the file automatically record version history, see [Checkpoints](./checkpoints.md). `Enabled` or `Disabled` on the filesystem. | filesystem, folder, file |
| **Interpolation mode** | `Inherit` on nodes | How secret references in the file are written, e.g. `[[SECRET_NAME]]`, see [Templates](./templates.md). `Brackets`, `CurlyBrackets`, `EnvVar` or `Disabled` on the filesystem. | filesystem, folder, file |

A node set to `Inherit` (the default) follows its filesystem. A filesystem has nothing to inherit from, so `Inherit` there is refused with `400`.

## Interpolation and Environment Layering

Files interpolate against secret environments, governed by the file's interpolation mode. Which environments a file resolves against is set per API call or [device mount](./mounts.md), with the `env=` parameter, by id or path.

```toml
# staging device
filesystems = ["app|env=app/staging"]

# production device
filesystems = ["app|env=app/prod"]
```

- [Environments form a tree](./environments.md#environments), and a child inherits its parents: shared values live once in `app`, `app/staging` and `app/prod` override only what differs, `env=app/prod` resolves against both, and the template file is identical everywhere.
- Several environments can be listed, `,`- or `+`-separated, for values that do not share a parent (`env=app/prod,shared/prod`). They apply in order, and when a name exists in several, **the later one wins**.
- A mount with no `env=` has no secrets available at all: templates only resolve against environments you select explicitly, and that the device is [granted](./access-control.md). The exception is a filesystem [rendered by another Cicada Core](#raw-or-rendered-contents), whose files arrive with the secrets already in them.

## Encryption key

The [encryption key](./encryption.md) protecting file contents is **filesystem-wide**: every file encrypts under it, chosen at creation (defaulting to the global default key) and changed on the filesystem's config page, which rotates every file and its checkpoints in one operation. Either way the key must be usable: an archived key, or one awaiting initialization, is refused with `409`, and one failing to load (its KMS or key provider unreachable) with `503`. Each file still shows the key its data is under, read-only, and it differs from the filesystem's key only while a rotation is unfinished, for example when a file's previous key was unavailable part way through. Such a filesystem is flagged unhealthy with the affected files marked *Unrotated*, and saving its key again rotates the remainder (Terraform does so on the next apply).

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

To mirror a whole local folder, `cicada_filesystem_folder` replaces one `cicada_node` per file: `fileset()` lists every file under it and `file()` reads each one, so adding, editing or deleting local files shows up in the next plan. Per-path permissions and interpolation modes come from the maps, since Terraform cannot read file modes from disk, and the file contents live in the Terraform state either way.

```hcl
resource "cicada_filesystem_folder" "site" {
  filesystem = cicada_filesystem.app.id
  path       = "site"
  files = {
    for f in fileset("${path.module}/site", "**") :
    f => file("${path.module}/site/${f}")
  }
  permissions = { "deploy.sh" = "0755" }
  # The local folder is the source of truth for `site`: anything
  # else found in it is deleted on apply.
  delete_unlisted = true
}
```

- If the files hold only secret *references* like `[[DB_PASSWORD]]`, they are safe to commit alongside the terraform config. Otherwise gitignore them, just like environment files.
- `parent` is an inode number, `1` for the filesystem root by default, so nesting means referencing another node's `inode`. `perm` is a string, since HCL numbers have no octal form, and a file mode: at most `7777`, larger is refused with `400`.
- Leaving `data` out entirely means terraform does not manage the contents at all, for files devices write through a [writable mount](./mounts.md#writable-mounts).

If the files already live in a git repository, or on another Cicada Core, point a [filesystem provider](#filesystem-providers) at them instead of copying them through terraform.

## Filesystem Providers

A **Filesystem Provider** syncs a filesystem's contents from an external source instead of the API, so config that already lives elsewhere is delivered directly to devices with secrets interpolated in. The provider is the source host, a base URL plus one credential shared by everything synced through it: a **git** host (like `https://github.com`) and its access token, or **another Cicada Core**'s address and the credential of a user there (see [Cicada filesystems](#cicada-filesystems)). Each filesystem names its own **source** on the provider, and has at most one, while any number of filesystems can source different repositories or remote filesystems through one provider.

```mermaid
flowchart LR
  host["git host / remote Core"] -->|"endpoint + credential"| provider["filesystem provider"]
  provider -->|"repo or remote fs, subpath, ref"| source["source (one per filesystem)"]
  source -->|"poll / Refresh"| nodes["synced nodes, encrypted under the filesystem's key"]
  nodes -->|"secrets interpolated"| mounts["device mounts"]
```

Syncing materializes the source's files as ordinary nodes, encrypted under the filesystem's key, interpolating secrets and delivering through mounts like any other file.

```hcl
resource "cicada_filesystem_provider" "github" {
  name     = "github"
  endpoint = "https://github.com"
  # At most one of `credential` (stored encrypted on the Cicada
  # database) / `token_path` (file on the Cicada Core host, needs
  # a super admin); omit both for public repositories:
  credential = var.github_token
  # token_path = "/var/lib/cicada/github-token"
}

resource "cicada_filesystem" "synced" {
  name = "synced"
  # Materializes one repo subfolder into the filesystem. While
  # sourced, the filesystem's files change through commits, not
  # the API.
  filesystem_provider = cicada_filesystem_provider.github.id
  repo                = "org/configs"
  git_ref             = "main"     # optional, defaults to the remote HEAD
  subpath             = "apps/web" # optional, defaults to the repo root
}
```

| Setting | Meaning |
|---|---|
| `poll_interval_secs` | Seconds between automatic syncs of every filesystem sourced from the provider. Default `300`. `0` turns polling off, leaving Refresh as the only trigger. At most `3153600000` (100 years); a longer one is refused with `400`. |
| **Refresh** | Syncs immediately instead of waiting for the next poll: `RefreshFilesystem` for one filesystem, `RefreshFilesystemProvider` for every filesystem sourced from the provider. |
| `credential` / `token_path` | The credential is stored just like a [secret provider credential](./environments.md#external-secret-providers): encrypted on the database under an encryption key, or read from a file on the Core host (`token_path`). Setting or changing that path takes a **super admin** (see [Paths on the Core host](./access-control.md#paths-on-the-core-host)). |

- The source is the source of truth, so the file tree is read-only in the UI and API while a source is set, and edits happen at the source (through commits, for git). Filesystem settings stay editable.
- Clearing the source releases the filesystem back to hand-managed, with its current content.
- Deleting a provider archives it: syncing stops, but the sources keep their filesystems locked so half-stale trees are not edited by accident. Restoring resumes syncing.
- Permanently deleting a provider releases the sources, leaving the synced files in place and editable.

Changing the endpoint of a provider holding a credential needs the credential again in the same update (a new `credential`, a super admin's `token_path` even unchanged, or `clear_credential: true` on a git provider whose new endpoint needs none), since Core never sends a stored credential to a new endpoint, otherwise `400`: see [Changing a provider's endpoint](./access-control.md#changing-a-providers-endpoint).

### Git filesystems

A git provider's endpoint is the host's base URL, and each source names a repository path on it (`org/configs`), appended to form the clone URL.

```hcl
# A self-hosted host with its token in a file on the Core host, polled
# every minute. A public repository needs no credential at all.
resource "cicada_filesystem_provider" "gitlab" {
  name               = "gitlab"
  kind               = "Git" # the default
  endpoint           = "https://gitlab.example.com"
  token_path         = "/run/secrets/gitlab-token" # super admin; or credential = var.gitlab_token
  poll_interval_secs = 60                          # default 300; 0 leaves Refresh as the only trigger
}

resource "cicada_filesystem" "web" {
  name                = "web"
  filesystem_provider = cicada_filesystem_provider.gitlab.id
  repo                = "platform/configs" # clones https://gitlab.example.com/platform/configs
  git_ref             = "v2.3.0"           # a branch or tag; omitted, the remote HEAD
  subpath             = "web"              # a folder, or a single file, which becomes the only file at the root
}
```

- The https token is optional, since public repositories need none. A plain `http://` endpoint is refused with `400`.
- An endpoint that is not an `https://` URL (a local path or a `file://` URL, which git clones straight off the Core host) takes a **super admin**, like `token_path`, since it points Core at its own disk.
- Core keeps a bare clone of each synced repository under `repo_cache_path`. It is purely a cache, safe to clear at any time and fine on tmpfs, and anything missing is refetched on the next sync.
- A fetch receives the ref's whole tree, whatever the subpath and the file size limit below. Size `repo_cache_path` for the largest synced tree plus the packs of later changes (on tmpfs, that is memory).

```toml title="core.config.toml"
repo_cache_path = "/repo-cache" # CICADA_REPO_CACHE_PATH
```

<details>
<summary>Redirects, when clones are removed or re-cloned, and the 2 GiB fetch limit</summary>

- Core follows no redirect from `https` to plain `http`, so the token never travels unencrypted, and a host redirecting that way fails to sync. The token is only ever sent to the endpoint's own host and port: a redirect to another host that asks for credentials fails the sync instead.
- A repository's clone is removed once no filesystem sources it any more: when a source moves to another repository or is cleared, when the last filesystem sourcing it is permanently deleted, when the provider's endpoint changes (clones are kept per clone URL), and by a sweep when Core starts. Archived filesystems keep their clone for a restore. A removal waits for a sync in flight on the provider.
- Every sync bringing changes adds a pack to the clone. Once it holds more than **50** packs, the next sync re-clones it, fresh and shallow.
- A fetch receiving more than **2 GiB** is stopped and fails the sync before anything lands in the clone, and the filesystem stays as it is.

</details>

#### What a git sync mirrors

A sync fetches each ref shallow (depth 1, history is never read) and materializes the text files of the tree at its commit. What the API could not hold as a node is left out, with a warning in Core's log.

| In the repository | In the filesystem |
|---|---|
| A UTF-8 text file up to **256 MiB** | A file, encrypted under the filesystem's key, with the default permissions, or `0755` when executable. |
| A binary (non-UTF-8) file, or one over 256 MiB | Skipped: never created, and a file that turns binary or oversized keeps its previous content. |
| A symlink or a submodule | Skipped. As the subpath itself, it fails the sync. |
| A name that is not a valid node name: surrounding whitespace, over 255 bytes, a `\`, not UTF-8 | Skipped, a folder with everything under it. As the name of a single-file subpath, it fails the sync. |
| An empty folder | Not mirrored: folders come from the files listed under them. |
| A file deleted or renamed | Archived here, and a renamed one created under its new path. |

<details>
<summary>Tree size and time limits, repository path rules, and the sync status</summary>

- A tree with more than 100 000 entries, folders nested more than 256 deep, or paths adding up to more than 256 MiB fails the sync, and the filesystem stays as it is.
- Over https, each request of a sync must finish within 30 seconds, and a whole fetch within 5 minutes, so the first sync of a very large repository can fail on the transfer.
- A repository path is made of plain components: none empty, `.` or `..` (percent-encoded or not), and no whitespace, `?`, `#` or `\`. Anything else is refused with `400`.
- The sync status (`synced_commit`) is the commit the source last synced. A ref still at that commit skips the source, and a file whose blob is unchanged (`synced_oid`) is not rewritten.
- While a sync writes, and after one that failed part-way, the status holds the all-zero id instead, so the next sync reconciles the whole tree, wherever the ref points by then.
- A sync writes its changes in chunks of up to 256 files and folders, each in one transaction, so one that fails part-way keeps the chunks written before it.

</details>

### Cicada filesystems

A Cicada provider syncs filesystems of another Cicada Core, read through that Core's API as one of its users. Its endpoint is the remote Core's address, `http://` or `https://`, as for a [Cicada secret provider](./environments.md#cicada-secrets), and never a local path or a `file://` URL, even for a super admin. Core follows no redirect from the remote, and one answering with a redirect fails with an error asking for its final address. A remote Core can also serve as this one's KMS through a Cicada [key provider](./encryption.md#cicada-keys).

:::warning
Prefer `https://`. Over plain `http://`, the file contents (the remote secrets, for [rendered contents](#raw-or-rendered-contents)) cross the network unencrypted, and anyone on the path can forge the responses. In API key mode the API secret and the tokens travel in the clear as well. A signing key keeps the credential off the wire, but not the contents. Core logs a warning for a provider on `http://`, and the UI shows one.
:::

```hcl
resource "cicada_filesystem_provider" "hq" {
  name       = "hq"
  kind       = "Cicada"
  endpoint   = "https://cicada-hq.example.com"
  credential = var.hq_signing_key # a signing key of the remote user, no credential_id
}

resource "cicada_filesystem" "app" {
  name                = "app"
  filesystem_provider = cicada_filesystem_provider.hq.id
  repo                = "fs_01m0..." # the remote filesystem
  subpath             = "prod"
  # source_environments = ["env_01m0..."] # rendered contents, see below
}
```

- A Cicada provider always holds a credential, so creating one without a credential and `clear_credential` are both refused with `400`.
- The credential works as for a [Cicada secret provider](./environments.md#cicada-secrets): an API key (`credential_id` is the key `K_…_K`, the credential its secret `S_…_S`), or, with no `credential_id`, the private key of a signing key of the remote user. The same checks, host, clock and proxy notes and `credential_id` rule apply. See [Remote Cicada identities](./access-control.md#remote-cicada-identities) for setting up the remote user.
- Creating the provider, and every update changing its endpoint, credential or `credential_id`, verifies the credential against the remote.
- **Test Connection** re-checks it, and given a remote filesystem, also that the remote user can read it (it lists no branches for a Cicada provider).

#### Source settings

A filesystem's source on a Cicada provider takes these settings. Setting the source verifies it against the remote.

| Setting | Meaning |
|---|---|
| **Remote filesystem** (`repo`) | By id (`fs_…`) or name. Prefer the id, which survives renames. |
| **Subpath** (`subpath`) | A folder of the remote filesystem, or a single file, which becomes the only file at the filesystem root. Empty means the whole filesystem. |
| **Remote environments** (`source_environments`) | Empty by default (raw contents). Listing remote environments makes the remote render the files, see [Raw or rendered contents](#raw-or-rendered-contents). |

- A filesystem created with a Cicada source and no `interpolation` takes the remote filesystem's mode, once: it stays the filesystem's own to change afterwards.

<details>
<summary>Settings refused on each kind, and moving a source between kinds</summary>

- A `git_ref` does not apply and is refused with `400`, as `source_environments` is on a git source.
- An update moving a source between a git and a Cicada provider drops the one of them it would otherwise keep from the old source.

</details>

#### What the sync mirrors

- **Files**, with their contents and permissions, masked to `0777` so setuid, setgid and sticky bits never reach devices.
- **Interpolation modes** of the files, see [Raw or rendered contents](#raw-or-rendered-contents). The remote sets them, so changing a file's interpolation mode on a filesystem sourced from another Cicada Core is refused with `400`. Moving the source to a git provider resets them to `Inherit`.
- **Folders**, derived from the files as with git, so an empty remote folder is not mirrored. A remote name that is not a valid node name here is skipped with a warning.

#### Remote changes

Remote changes land as they do from git.

| Remote event | Local effect |
|---|---|
| A file is edited | The file is fetched again and rewritten. |
| A file is archived or deleted | The file is archived here. The removal is confirmed by listing the remote again before anything is archived, so a remote edit during a sync does not churn the local tree. |
| A file is renamed | The old file is archived and the new one created. |
| A file is over **64 MiB** (its size on the remote) | Skipped. It keeps its previous content and interpolation mode, even across a switch between raw and rendered contents. |
| A file fails to fetch | It keeps its previous content while the rest apply. The source's last error names it, so the next sync retries. |
| The remote filesystem is archived, the subpath is gone, or the remote answers `403` or `404` (not found, or not granted to the remote user) | The sync fails with that error and the local tree stays as it is. |
| The source names its remote filesystem and the name now resolves to another one (the old filesystem renamed, another created under its name) | A source stays pinned to the filesystem it synced from, so the sync fails with "The remote filesystem '…' now resolves to another filesystem (fs_…): point the source at that id to confirm" and keeps the tree. |

<details>
<summary>What a poll costs and records</summary>

- A poll walks the remote tree with listings the remote does not record: one `GetFilesystem` and a `ListNodes` per folder.
- It fetches only new or changed files, each with a `GetNode` the remote records in its [audit log](./audit-logs.md) as a file read by the remote user. An unchanged tree costs no content reads and no local writes.
- Rotating the remote filesystem's encryption key rewrites every file there, so the next poll fetches them all again (except the files the remote itself syncs from a source, whose markers do not change).
- The sync status (`synced_commit`) is an opaque stamp holding a digest of the remote tree, the remote filesystem's id and, for rendered contents, the remote environments' fingerprint. The UI shows its first 8 characters.
- Each file's marker (`synced_oid`) names the remote version of its content.

</details>

#### Raw or rendered contents

A Cicada source syncs its files in one of two ways, chosen per filesystem with `source_environments`.

| Mode | `source_environments` | What arrives |
|---|---|---|
| **Raw** (the default) | empty | The files as stored on the remote, templates included, each keeping the remote file's own interpolation mode. They interpolate here like any local file, against the environments this Core's mounts and requests select. No remote secret is stored on this Core. |
| **Rendered** | remote environments, by id (`env_…`, preferred, as for [mappings](./environments.md#cicada-secrets)) or path, at most 32, applied in order with later ones winning | The remote Core interpolates the files against those environments. They arrive with the secrets in them, and every one is stored with interpolation `Disabled`. |

Rendering needs the remote user to hold secret read on every listed environment, besides read on the remote filesystem, and setting the list checks it. An empty list switches back to raw.

:::info
Rendered files are never interpolated a second time here, since the remote already consumed the template syntax. A TOML template writing an array of tables escapes it as `[[[servers]]]`, which renders to the literal `[[servers]]`, and a second pass would take that for a reference to a secret named `servers`. A secret value that happens to contain `[[…]]` or `${…}` would be resolved again too.

```toml
# the template on the remote      # what arrives here, stored Disabled
[[[servers]]]                     # [[servers]]
```

:::

Each poll also reads the listed environments' change fingerprint from the remote, which the remote does not record. A rendered file's marker carries a hash of its rendered bytes, so when secrets in those environments change, the poll fetches every file that interpolates again, but writes only those whose rendered bytes changed. Changing the list of environments likewise rewrites only the files whose output changed.

Each rendered read is recorded on the remote with the environments it interpolated. The remote reports the fingerprint volatile when one of its own secret mappings cannot be fingerprinted (see [Credential permissions](./environments.md#credential-permissions)), so give the remote's providers the grants change detection needs, or expect every poll to render every file.

:::warning
Rendered contents store the remote secrets on this Core, encrypted under the filesystem's key like any file, so **reading the filesystem is reading those secrets**. A user or device granted the filesystem reads them with no environment grant here, even from a mount with no `env=`, and their reads are recorded as file reads, not secret reads. Anything the remote user can read in the listed environments can end up in the files, what they inherit from their ancestors and what their mappings resolve included, and whoever may write the source filesystem on the remote chooses what the templates export. Grant the remote user only the environments the files need, and keep write access to that remote filesystem to people who may read those secrets. Archived files keep the values they held, and clearing the source leaves the rendered files in place, still `Disabled`.
:::

<details>
<summary>Why the marker hash is keyed, and what each poll reads and writes</summary>

The hash is keyed with a secret derived from this filesystem's encryption key: the rendered bytes hold the remote secrets, and the marker is stored unencrypted beside the file, so a plain hash would let anyone holding a database backup test guesses of those secrets. Rotating the filesystem's key therefore refetches every file once, and rewrites each under a new marker.

| Situation | Remote reads per poll | Local writes |
|---|---|---|
| Nothing changed | the listings and the fingerprint (not recorded) | none |
| A remote file edited | plus one `GetNode` for it | that file |
| A secret changed in the listed environments, in what they inherit, or in what their mappings resolve | plus one `GetNode` per file whose mode is not `Disabled` on the remote | the files whose rendered bytes changed |
| The fingerprint is volatile | the row above, on every poll | the files whose rendered bytes changed |
| This filesystem's encryption key rotated | one `GetNode` per file, once | every file, once (same content, new marker) |
| Switching between raw and rendered | every file | every file |

</details>

## Deleting is archiving

Deleting a file, folder, or filesystem moves it to the **archive** rather than destroying it, where the data stays encrypted in the database and can be inspected or restored later (see [Checkpoints and Archive](./checkpoints.md)). An archived file or folder stays as it was archived: moving, renaming or writing it, or a file of an archived filesystem, is refused with `400` until it is restored.

## Delivery

Ideally the service loads files directly over the Cicada API, but that needs support in the application. Otherwise the Periphery agent delivers them, mounting them into RAM-backed tmpfs directories or serving them live over FUSE, with secrets interpolated by Core on the way. See [Mounting on Devices](./mounts.md).
