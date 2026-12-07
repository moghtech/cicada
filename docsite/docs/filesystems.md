# Filesystems

A **Filesystem** is a named tree of folders and files. The contents are stored [encrypted at rest](./encryption.md) like secrets, so they can hold sensitive information inline. They can also [reference secrets](#templating) and Cicada will interpolate them on delivery. You manage them in the Cicada UI or using [Terraform](./integrations/terraform.md#files-and-folders), and applications load them in memory without raw secrets touching any disk.

Ideally applications load files directly over the Cicada API, but that needs [support in the application](./delivery/application-loader.md). Otherwise the Periphery agent delivers the files to applications by syncing them into RAM-backed tmpfs directories. See [Mounting on Devices](./delivery/mounts.md).

## Configuration

Each folder or file can carry its own settings, while the filesystem holds the defaults used when unset.

| Setting                  | Default                                                                            | Meaning                                                                                                                                                                                                       | Set on                   |
| ------------------------ | ---------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ |
| **Checkpointing mode**   | `Enabled` (filesystem), `Inherit` (nodes)                                          | Whether edits to the file automatically record version history, see [Checkpoints](./checkpoints.md).                                                                                                          | filesystem, folder, file |
| **Interpolation mode**   | `Brackets` (filesystem), `Inherit` (nodes)                                         | The secret reference format, ie. `[[SECRET_NAME]]` vs `{{SECRET_NAME}}` vs `${SECRET_NAME}`. See [Templating](#templating). `Brackets`, `CurlyBrackets`, `EnvVar`, `Disabled`, or `Inherit` (node only).        | filesystem, folder, file |
| **Checkpoint retention** | Empty                                                                              | The number of checkpoints that Cicada keeps for each file, see [Retention](./checkpoints.md#retention). An empty value uses the value of the containing folder, then the filesystem, then the Cicada default. | filesystem, folder, file |
| **Permission**           | **Read-only**: `0500` (folders) / `0400` (files)<br/>**Writable**: `0700` / `0600` | The permission mode applied to files on delivery. The owner is set by the mount's `uid` / `gid`, see [Local file permissions](./delivery/mounts.md#local-file-permissions).                                   | file, folder             |

A node set to `Inherit` (the default) gets it's value from the containing filesystem. A filesystem has nothing to inherit from, so `Inherit` there is refused with `400`.

:::info
A filesystem's name is its mount directory on devices, so it is a single path component of at most 255 bytes. It cannot contain `,`, `|`, `;`, `?`, or a line break. See the [name rules](./integrations/api.md#name-rules) for the full list.
:::

:::warning
Renaming a filesystem changes its mount on every device, as well as the group which can read it through [implied access](./access-control/index.md#implied-access). Doing so requires [`filesystem:rename`](./access-control/roles-and-capabilities.md#filesystems).
:::

## Interpolation and Environment Layering

Files can interpolate `[[PLACEHOLDERS]]` with secret environments, governed by the file's interpolation mode. The environments are chosen per [device mount](./delivery/mounts.md), with the `env=` parameter.

#### Periphery example

```toml
# staging device
filesystems = ["app|env=app/staging"]

# production device
filesystems = ["app|env=shared+app/prod"]
```

#### Komodo example (see [Application loader](./delivery/application-loader.md))

```bash
KOMODO_CONFIG_PATHS="cicada://komodo/core.config.toml?env=shared+komodo/prod"
CICADA_ADDRESS="https://cicada.example.com"
```

- Several environments can be listed, `+`- or `,`-separated, for values that do not share a parent (`env=app/prod+shared/prod`). They apply in order: when the same name exists in several environments, **the one later in the list wins**.
- The device must hold [`secret:read`](./access-control/roles-and-capabilities.md#secrets) on any named environments.
- A mount with no `env=` has no secrets available for interpolation. Delivery will fail if the file includes any [template placeholders without defaults](./filesystems.md#missing-secrets). Interpolation only ever includes the explicitly selected environments.

## History and deletion

Filesystems support [checkpoints](./checkpoints.md) for version history, and deleting one archives it first rather than destroying it.

| Function            | Mechanism                                                                                                                                                |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Version history     | Every change creates a [checkpoint](./checkpoints.md). By default, Cicada keeps only the newest checkpoints, see [Retention](./checkpoints.md#retention) |
| Undo a delete       | Restore it from the [archive](./checkpoints.md#archive)                                                                                                  |
| Destroy permanently | Purge the archived entry                                                                                                                                 |

## Encryption key

The [encryption key](./encryption.md) protecting file contents is **filesystem-wide**. Changing it on the filesystem's config page rotates every file (and its checkpoints) in one operation. Each file still shows the key its data is under, read-only, and it differs from the filesystem's key only while a rotation is unfinished (due to some error). Such a filesystem is flagged unhealthy with the affected files marked _Unrotated_, and saving its key again rotates the remainder. Terraform also will finish rotations on the next apply.

## Terraform

Filesystems and their files can be managed as code with the [terraform provider](./integrations/terraform.md). Keep each file as a real file on disk next to the terraform config (`.gitignore` if needed), and read it with the `file()` function. This way you keep editor support and syntax highlighting.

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

To mirror a whole local folder, use the `cicada_filesystem_folder` resource. `fileset()` lists every file in the given folder, and `file()` reads each one. With this in place, adding, editing, or deleting local files shows up in the next plan. Per-path permissions and interpolation modes must come from inline maps, since Terraform cannot read file modes from disk.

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

If the files already live in a git repository, you can also [source the filesystem](#external-filesystem-providers) from the repository directly instead of copying them through Terraform.

## External Filesystem Providers

A **sourced filesystem** syncs its contents from an remote source. Both a [Git provider](./providers.md#git) and [another Cicada](./providers.md#cicada) are possible sources. The remote source is configured once as a [provider](./providers.md) and then used with any number of cicada filesystems. Each filesystem points to a specific repository or filesystem on the remote, additionally supporting a `subpath` parameter to narrow what is synced.

```mermaid
flowchart LR
  git["Git repository"] -->|"Sync files"| nodes["Cicada filesystem"]
  nodes --> render["Apply interpolation"]
  secrets["Environment secrets"] --> render
  render -->|"Resolved files"| mount["Device mount"]
```

- Syncing materializes the source's files as ordinary nodes in Cicada, encrypted under the filesystem's key, and supports interpolating secrets and delivering through mounts like any other filesystem.
- The provider polls every filesystem sourced from it every `poll_interval_secs` and syncs them all on **Refresh** (`RefreshProvider`), while `RefreshFilesystem` syncs just the specific single filesystem.
- The file tree is read-only on the Cicada side while an external source is set. All edits happen at the source (eg. through commits). Other filesystem settings stay editable.
- Clearing the source releases the filesystem back to being locally-managed, leaving the synced files in place and editable.
- Creating a sourced filesystem requires `filesystem:create`, and `provider:attach` on the provider. Changing the source of an existing filesystem requires `filesystem:source` on it, and `provider:attach` on the provider. Clearing or refreshing the source requires `filesystem:source` alone. See all [filesystem capabilities here](./access-control/roles-and-capabilities.md#filesystems).
- Deleting a provider archives it. Syncing stops, but the sources keep their filesystems locked so half-stale trees are not edited by accident. Restoring the provider will resume syncing.
- Permanently deleting a provider releases all attached filesystems, leaving the synced files in place and editable.

:::info
Changing the endpoint of a provider with a stored credential also requires passing the credential again in the same update to prevent exfiltration of the previously stored credential. See [Changing a provider's endpoint](./providers.md#changing-a-providers-endpoint).
:::

### Git filesystems

A filesystem sourced from a [git provider](./providers.md#git) names the repository path (`org/configs`) on the host. The provider's endpoint and the path are appended to form the clone URL.

#### Settings

| Setting                 | Meaning                                                                                                                                       |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| **Repository** (`repo`) | The repository path on the host, eg. `org/configs`, appended to the endpoint to form the clone URL, `https://gitlab.example.com/org/configs`. |
| **Ref** (`git_ref`)     | Optional. The branch or tag synced from. Omitted, the remote HEAD.                                                                            |
| **Subpath** (`subpath`) | Optional. A folder of the repository, or a single file, which becomes the only file at the filesystem root. Empty means the repository root.  |

#### Terraform example

```hcl
resource "cicada_filesystem" "web" {
  name        = "web"
  provider_id = cicada_provider.gitlab.id # a Git provider, see Providers
  repo        = "platform/configs"        # clones https://gitlab.example.com/platform/configs
  git_ref     = "v2.3.0"                  # a branch or tag; omitted, the remote HEAD
  subpath     = "web"                     # a folder, or a single file, which becomes the only file at the root
}
```

- **Test Repository** on the provider lists the remote's refs for a repository, verifying the endpoint, credential, and repository before a filesystem names it.
- A fetch receives the ref's whole tree, whatever the subpath. There is a 2 GiB fetch limit.

### Cicada filesystems

A filesystem sourced from a [Cicada provider](./providers.md#cicada) mirrors a filesystem of another Cicada Core, read through that Cicada's API as one of its users. The same provider can also serve the remote's [secrets](./environments.md#cicada-secrets) and act as a [KMS](./encryption.md#cicada-keys).

#### Settings

| Setting                                         | Meaning                                                                                                                                                    |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Remote Filesystem** (`repo`)                  | One filesystem on the remote, by id (`fs_…`) or name. Prefer the id, which survives renames.                                                               |
| **Remote Path** (`subpath`)                     | A folder of the remote filesystem, or a single file, which becomes the only file at the filesystem root. Empty means the whole filesystem.                 |
| **Remote Environments** (`source_environments`) | Empty by default (raw contents). Listing remote environments makes the remote render the files, see [Raw or rendered contents](#raw-or-rendered-contents). |
| `git_ref`                                       | Does not apply, a Cicada source has no ref: setting it is refused with `400`.                                                                              |

The remote user needs read on the remote filesystem and on each listed environment, see [the Cicada provider](./providers.md#cicada).

#### Terraform example

```hcl
resource "cicada_filesystem" "app" {
  name        = "app"
  provider_id = cicada_provider.hq.id # a Cicada provider, see Providers
  repo        = "fs_01m0..."          # the remote filesystem
  subpath     = "prod"
  # source_environments = ["env_01m0..."] # rendered contents, see below
}
```

- **Test Repository** on the provider verifies the connection and that one remote filesystem is readable.

#### What is synced

- **Files**, with their contents and permissions, masked to `0777` so setuid, setgid, and sticky bits never reach devices.
- **Folders**, derived from the files as with git, so an empty remote folder is not mirrored.
- **Interpolation modes** of the files. See [Raw or rendered contents](#raw-or-rendered-contents). Changing a file's interpolation mode on an external Cicada sourced filesystem is refused with `400`.

#### Raw or rendered contents

A Cicada source syncs its files in one of two ways, chosen per filesystem with `source_environments`.

| Mode                  | `source_environments`                                                         | What arrives                                                                                                                                                               |
| --------------------- | ----------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Raw** (the default) | empty                                                                         | The files pre-interpolation as stored on the remote. They interpolate with the environments from the local Cicada.                                                         |
| **Rendered**          | remote environments, by id or path, applied in order with later ones winning. | The remote Cicada interpolates the files with those environments before delivery. They arrive with the secrets inline. Every file is stored with interpolation `Disabled`. |

## Templating

Files in filesystems can reference [secrets](./environments.md) by name. On delivery, the references are **interpolated** with the environments selected on the [mount](./delivery/mounts.md).

```yaml
database:
  url: postgres://app:[[DB_PASSWORD]]@db:5432/app
api:
  stripe_key: [[STRIPE_KEY]]
```

Mounted with `env=app/prod`, where `app/prod` holds `DB_PASSWORD=hunter2` and `STRIPE_KEY=sk_live_..`, the device receives the resolved lines:

| Template line                                     | Delivered to the device                   |
| ------------------------------------------------- | ----------------------------------------- |
| `url: postgres://app:[[DB_PASSWORD]]@db:5432/app` | `url: postgres://app:hunter2@db:5432/app` |
| `stripe_key: [[STRIPE_KEY]]`                      | `stripe_key: sk_live_..`                  |

### Interpolation modes

The reference syntax is set per filesystem and overridden per file. Pick different modes to avoid collisions with anything else in the file. Docker compose already uses `${VAR}` for its own substitution, so keep compose files on `Brackets`. A format where `[[...]]` is meaningful, like TOML section arrays, can use `CurlyBrackets` or `EnvVar` instead, or escape the literal occurrences. Set `Disabled` when a file should be delivered byte-for-byte as stored. Files default to `Inherit`, which takes the mode from their filesystem.

| Mode                 | Reference         | Escaped literal               |
| -------------------- | ----------------- | ----------------------------- |
| `Brackets` (default) | `[[SECRET_NAME]]` | `[[[SECRET_NAME]]]` (tripled) |
| `CurlyBrackets`      | `{{SECRET_NAME}}` | `{{{SECRET_NAME}}}` (tripled) |
| `EnvVar`             | `${SECRET_NAME}`  | `$${SECRET_NAME}`             |
| `Disabled`           | None              | None                          |

:::info
`EnvVar` mode matches only the `${SECRET_NAME}` form. A bare `$SECRET_NAME` is not interpolated.
:::

### Select environments

[Filesystem mounts](./delivery/mounts.md#filesystem-mounts) select the secret environments to interpolate with `env=`. Each is first expanded to its ancestors (a child [inherits](./environments.md#environments) its parents), then they apply in order, with environments later in the list winning on name collisions. see [Combining environments](./environments.md#combining-environments).

```toml
filesystems = ["app|env=app/prod"]
```

- The device must also hold [`secret:read`](./access-control/roles-and-capabilities.md#secrets) on the listed environments. This can be through groups exactly matching the environment paths ([implied access](./access-control/index.md#implied-access)), or in more complex cases through a [policy](./access-control/index.md#policies).

### Missing secrets

Secret references can configure their missing behavior with shell-style default (`:-`) and custom error (`:?`) syntax. If a missing secret has no default value set, delivery will fail rather than handing your service a config with missing values.

| Reference                                           | On missing secret                                       |
| --------------------------------------------------- | ------------------------------------------------------- |
| `[[DB_PASSWORD]]`                                   | Interpolation fails with `Missing secret 'DB_PASSWORD'` |
| `[[DB_PASSWORD:-hunter2]]`                          | Falls back to the default value `hunter2`               |
| `[[DB_PASSWORD:?set this in the prod environment]]` | Interpolation fails with your custom message            |

:::info
Secrets cannot be interpolated if their [encryption key](./encryption.md#memory-keys) is not initialized, but they are not considered missing. So even if there is a default value in the template, delivery still fails, but in this case with a `409` naming the key.
:::

### Interpolated vs raw delivery

Mounts deliver the interpolated result by default. Two situations deliver the **raw template** instead.

- Mounts with `rw=true` sync local edits back into Cicada, so they operate on the raw source. Combining it with `interpolated=true` is rejected, since syncing back an interpolated file would overwrite the template with resolved values.
- Mounts setting `interpolated=false`, for workflows that want the template itself on the device.

That gives a clean edit/deliver split. An admin workstation mounts with `rw=true` and edits templates in place with normal tools, while every service device mounts the same filesystem read-only and interpolated.
