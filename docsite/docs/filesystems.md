# Filesystems

A **Filesystem** is a named tree of folders and files defined centrally in Cicada, with the contents stored [encrypted at rest](./encryption.md) like secrets, so they can hold sensitive information inline. You edit them in the Core UI or over the API, and devices mount the result locally without raw data touching any disk.

Ideally applications load files directly over the Cicada API, but that needs [support in the application](./application-loader.md). Otherwise the Periphery agent delivers the files to applications by syncing them into RAM-backed tmpfs directories, with secrets interpolated by Core on the way. See [Mounting on Devices](./mounts.md).

## Configuration

Each folder or file carries can carry own settings, while the filesystem holds the defaults used when unset.

| Setting                | Default                                   | Meaning                                                                                                                                                                                                    | Set on                   |
| ---------------------- | ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ |
| **Checkpointing mode** | `Enabled` (filesystem), `Inherit` (nodes) | Whether edits to the file automatically record version history, see [Checkpoints](./checkpoints.md).                                                                                                       | filesystem, folder, file |
| **Interpolation mode** | `Enabled` (filesystem), `Inherit` (nodes) | The secret reference format, ie. `[[SECRET_NAME]]` vs `{{SECRET_NAME}}` vs `${SECRET_NAME}`. See [Templates](./templates.md). `Brackets`, `CurlyBrackets`, `EnvVar`, `Disabled`, or `Inherit` (node only). | filesystem, folder, file |
| **Permission**         | `0700` (folders), `0600` (files)          | The file permissions applied on delivery. The owner is set by the mount's `uid` / `gid`, see [Local file permissions](./mounts.md#local-file-permissions).                                                 | file, folder             |

A node set to `Inherit` (the default) follows its filesystem. A filesystem has nothing to inherit from, so `Inherit` there is refused with `400`.

:::info
A filesystem's name is its mount directory on devices, so it is a single path component of at most 255 bytes. It cannot contain `,`, `|`, `;`, `?`, or a line break. See the [name rules](./ecosystem/api.md#name-rules) for the full list.
:::

:::warning
Renaming a filesystem changes its mount on every device, as well as the group which can read it through [implied access](./access-control.md#implied-access). Doing so requires an admin, while a policy's `filesystem_write` still covers the other settings besides the name.
:::

## Interpolation and Environment Layering

Files can interpolate `[[PLACEHOLDERS]]` against secret environments, governed by the file's interpolation mode. The environments are chosen per [device mount](./mounts.md), with the `env=` parameter.

#### Periphery example

```toml
# staging device
filesystems = ["app|env=app/staging"]

# production device
filesystems = ["app|env=shared+app/prod"]
```

#### Komodo example (see [Application loader](./application-loader.md))

```bash
KOMODO_CONFIG_PATHS="cicada://komodo?env=shared+komodo/prod"
CICADA_ADDRESS="https://cicada.example.com"
```

- Several environments can be listed, `+`- or `,`-separated, for values that do not share a parent (`env=app/prod+shared/prod`). They apply in order: when the same name exists in several environments, **the one later in the list wins**.
- A mount with no `env=` has no secrets available at all: templates only resolve against environments you select explicitly, and that the device is [granted](./access-control.md). The exception is a filesystem [rendered by another Cicada Core](#raw-or-rendered-contents), whose files arrive with the secrets already in them.

## History and deletion

Filesystems support [checkpoints](./checkpoints.md) for version history, and deleting one archives it rather than destroying it.

| Function         | Mechanism                                                                                                  |
| ---------------- | ---------------------------------------------------------------------------------------------------------- |
| Version history  | Every change creates a [checkpoint](./checkpoints.md)                                                      |
| Undo a delete    | Deleting archives the filesystem, folder, or file. Restore it from the [archive](./checkpoints.md#archive) |
| Destroy for good | Purge the archive entry                                                                                    |

## Encryption key

The [encryption key](./encryption.md) protecting file contents is **filesystem-wide**. Changing it on the filesystem's config page rotates every file (and its checkpoints) in one operation. Each file still shows the key its data is under, read-only, and it differs from the filesystem's key only while a rotation is unfinished (due to some error). Such a filesystem is flagged unhealthy with the affected files marked _Unrotated_, and saving its key again rotates the remainder. Terraform also will finish rotations on the next apply.

## Terraform

Filesystems and their files can be managed as code with the [terraform provider](./ecosystem/terraform.md). Keep each file as a real file on disk next to the terraform config (`.gitignore` if needed), and read it with the `file()` function. This way you keep editor support and syntax highlighting.

:::warning
The file contents end up in the Terraform state, so [protect it accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data).
:::

```hcl
resource "cicada_filesystem" "app" {
  name = "app"
}

# Managing nodes individually can be tedious for
# many files. See 'cicada_filesystem_folder' below.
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

- If the files hold only secret _references_ like `[[DB_PASSWORD]]`, they are safe to commit alongside the Terraform config. Otherwise gitignore them, just like environment files.
- `parent` is an inode number, `1` for the filesystem root by default, so nesting means referencing another node's `inode`.
- `perm` is a string and must be a valid file mode: at most `"7777"`, with larger values refused.
- Leaving `data` out entirely means Terraform does not manage the file contents. These contents can then be managed outside of Terraform without being reset on the next apply.

### Mirror local folder

To mirror a whole local folder, use the `cicada_filesystem_folder` resource. `fileset()` lists every file in the given folder, and `file()` reads each one. With this in place, adding, editing or deleting local files shows up in the next plan. Per-path permissions and interpolation modes must come from inline maps, since Terraform cannot read file modes from disk.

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

If the files already live in a git repository, you can also point a [filesystem provider](#filesystem-providers) to sync directly from the repository instead of copying them through Terraform.

## Filesystem Providers

A **Filesystem Provider** syncs a filesystem's contents from an external source, so config that already lives elsewhere is delivered directly to devices with any secrets interpolated in. Each filesystem names can name a single **source** (repository) on the provider, while any number of filesystems can source different repositories or remote filesystems through a single provider / credential.

```mermaid
flowchart LR
  git["Git repository"] -->|"Sync files"| nodes["Cicada filesystem"]
  nodes --> render["Apply interpolation"]
  secrets["Environment secrets"] --> render
  render -->|"Resolved files"| mount["Device mount"]
```

Syncing materializes the source's files as ordinary nodes in Cicada, encrypted under the filesystem's key, and supports interpolating secrets and delivering through mounts like any other filesystem.

| Setting                     | Meaning                                                                                                                                                                                                                                                                                                                                                   |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `poll_interval_secs`        | Seconds between automatic syncs of every filesystem sourced from the provider. Default `300`. Setting to `0` turns polling off, leaving Refresh as the only trigger.                                                                                                                                                                                      |
| `credential` / `token_path` | The credential is stored just like a [secret provider credential](./environments.md#external-secret-providers): encrypted on the database under an encryption key, or read from a file on the Core host (`token_path`). Setting or changing that path takes a **super admin** (see [Paths on the Core host](./access-control.md#paths-on-the-core-host)). |
| **Refresh**                 | Syncs immediately instead of waiting for the next poll: `RefreshFilesystem` for one filesystem, `RefreshFilesystemProvider` for every filesystem sourced from the provider.                                                                                                                                                                               |

#### Terraform example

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

- The file tree is read-only on the Cicada side while an external source is set. All edits happen at the source (eg. through commits). Other filesystem settings stay editable.
- Clearing the source releases the filesystem back to being locally-managed, leaving the synced files in place and editable.
- Deleting a provider archives it. Syncing stops, but the sources keep their filesystems locked so half-stale trees are not edited by accident. Restoring the provider will resume syncing.
- Permanently deleting a provider releases all attached filesystems, leaving the synced files in place and editable.

:::info
Changing the endpoint of a provider holding a credential needs the credential again in the same update. See [Changing a provider's endpoint](./access-control.md#changing-a-providers-endpoint).
:::

### Git filesystems

A git provider's endpoint is the host's base URL, and each attached filesystem names the repository path (`org/configs`). These are appended to form the clone URL.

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

- A plain `http://` endpoint is refused with `400`.
- An endpoint that is not an `https://` URL (eg. a local path or a `file://` URL) requires a **super admin** to configure.
- Core keeps a bare clone of each synced repository under `repo_cache_path`. It is purely a cache, safe to clear at any time and fine on tmpfs, and anything missing is refetched on the next sync.
- A fetch receives the ref's whole tree, whatever the subpath. There is a 2 GiB fetch limit.
- The token is optional for public repositories.

### Cicada filesystems

A Cicada provider can sync the filesystems of another Cicada Core, read through that Core's API as one of its users, just like a [Cicada secret provider](./environments.md#cicada-secrets). A remote Cicada can also serve as this one's KMS through a Cicada [key provider](./encryption.md#cicada-keys).

- The credential works as for a [Cicada secret provider](./environments.md#cicada-secrets): an API key (`credential_id` is the key `K_…_K`, the credential its secret `S_…_S`), or, with no `credential_id`, the private key of a signing key of the remote user. The same checks, host, clock and proxy notes and `credential_id` rule apply. See [Remote Cicada identities](./access-control.md#remote-cicada-identities) for setting up the remote user.
- Creating the provider, and every update changing its endpoint, credential or `credential_id`, verifies the credential against the remote.
- **Test Connection** re-checks it, and given a remote filesystem, also that the remote user can read it (it lists no branches for a Cicada provider).

#### Settings

A filesystem's source on a Cicada provider takes these settings. Setting the source verifies it against the remote.

| Setting                                         | Meaning                                                                                                                                                    |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Remote filesystem** (`repo`)                  | By id (`fs_…`) or name. Prefer the id, which survives renames.                                                                                             |
| **Subpath** (`subpath`)                         | A folder of the remote filesystem, or a single file, which becomes the only file at the filesystem root. Empty means the whole filesystem.                 |
| **Remote environments** (`source_environments`) | Empty by default (raw contents). Listing remote environments makes the remote render the files, see [Raw or rendered contents](#raw-or-rendered-contents). |


- A filesystem created with a Cicada source and no `interpolation` takes the remote filesystem's mode, once: it stays the filesystem's own to change afterwards.

#### Terraform example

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

#### What the sync mirrors

- **Files**, with their contents and permissions, masked to `0777` so setuid, setgid and sticky bits never reach devices.
- **Interpolation modes** of the files, see [Raw or rendered contents](#raw-or-rendered-contents). The remote sets them, so changing a file's interpolation mode on a filesystem sourced from another Cicada Core is refused with `400`. Moving the source to a git provider resets them to `Inherit`.
- **Folders**, derived from the files as with git, so an empty remote folder is not mirrored. A remote name that is not a valid node name here is skipped with a warning.

#### Remote changes

Remote changes land as they do from git.

| Remote event                                                                                                                                 | Local effect                                                                                                                                                                                                      |
| -------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A file is edited                                                                                                                             | The file is fetched again and rewritten.                                                                                                                                                                          |
| A file is archived or deleted                                                                                                                | The file is archived here. The removal is confirmed by listing the remote again before anything is archived, so a remote edit during a sync does not churn the local tree.                                        |
| A file is renamed                                                                                                                            | The old file is archived and the new one created.                                                                                                                                                                 |
| A file is over **64 MiB** (its size on the remote)                                                                                           | Skipped. It keeps its previous content and interpolation mode, even across a switch between raw and rendered contents.                                                                                            |
| A file fails to fetch                                                                                                                        | It keeps its previous content while the rest apply. The source's last error names it, so the next sync retries.                                                                                                   |
| The remote filesystem is archived, the subpath is gone, or the remote answers `403` or `404` (not found, or not granted to the remote user)  | The sync fails with that error and the local tree stays as it is.                                                                                                                                                 |
| The source names its remote filesystem and the name now resolves to another one (the old filesystem renamed, another created under its name) | A source stays pinned to the filesystem it synced from, so the sync fails with "The remote filesystem '…' now resolves to another filesystem (fs\_…): point the source at that id to confirm" and keeps the tree. |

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

| Mode                  | `source_environments`                                                                                                                                              | What arrives                                                                                                                                                                                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Raw** (the default) | empty                                                                                                                                                              | The files as stored on the remote, templates included, each keeping the remote file's own interpolation mode. They interpolate here like any local file, against the environments this Core's mounts and requests select. No remote secret is stored on this Core. |
| **Rendered**          | remote environments, by id (`env_…`, preferred, as for [mappings](./environments.md#cicada-secrets)) or path, at most 32, applied in order with later ones winning | The remote Core interpolates the files against those environments. They arrive with the secrets in them, and every one is stored with interpolation `Disabled`.                                                                                                    |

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

:::warning
Over plain `http://`, the file contents cross the network unencrypted, and anyone on the network path can forge responses. In API key mode, the API secret and the tokens travel in cleartext as well. A signing key keeps the credential off the wire, but not the values. **In any case, use https wherever possible**. Core logs a warning for any Cicada provider on `http://`, and the UI shows an alert indicator as well.
:::

<details>
<summary>Why the marker hash is keyed, and what each poll reads and writes</summary>

The hash is keyed with a secret derived from this filesystem's encryption key: the rendered bytes hold the remote secrets, and the marker is stored unencrypted beside the file, so a plain hash would let anyone holding a database backup test guesses of those secrets. Rotating the filesystem's key therefore refetches every file once, and rewrites each under a new marker.

| Situation                                                                                            | Remote reads per poll                                                  | Local writes                                |
| ---------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- | ------------------------------------------- |
| Nothing changed                                                                                      | the listings and the fingerprint (not recorded)                        | none                                        |
| A remote file edited                                                                                 | plus one `GetNode` for it                                              | that file                                   |
| A secret changed in the listed environments, in what they inherit, or in what their mappings resolve | plus one `GetNode` per file whose mode is not `Disabled` on the remote | the files whose rendered bytes changed      |
| The fingerprint is volatile                                                                          | the row above, on every poll                                           | the files whose rendered bytes changed      |
| This filesystem's encryption key rotated                                                             | one `GetNode` per file, once                                           | every file, once (same content, new marker) |
| Switching between raw and rendered                                                                   | every file                                                             | every file                                  |

</details>

## Delivery

Ideally the service loads files directly over the Cicada API, but that needs support in the application. Otherwise the Periphery agent delivers them, mounting them into RAM-backed tmpfs directories or serving them live over FUSE, with secrets interpolated by Core on the way. See [Mounting on Devices](./mounts.md).
