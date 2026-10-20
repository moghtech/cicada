# Filesystems

A **Filesystem** is a named tree of folders and files defined centrally in Cicada, with the contents stored [encrypted at rest](./encryption.md) like secrets, so they can hold sensitive information inline. You edit them in the Core UI or over the API, and devices mount the result locally without raw data touching any disk.

Ideally applications load files directly over the Cicada API, but that needs [support in the application](./application-loader.md). Otherwise the Periphery agent delivers the files to applications by syncing them into RAM-backed tmpfs directories, with secrets interpolated by Core on the way. See [Mounting on Devices](./mounts.md).

## Configuration

Each folder or file carries can carry own settings, while the filesystem holds the defaults used when unset.

| Setting                | Default                                                                            | Meaning                                                                                                                                                                                                    | Set on                   |
| ---------------------- | ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ |
| **Checkpointing mode** | `Enabled` (filesystem), `Inherit` (nodes)                                          | Whether edits to the file automatically record version history, see [Checkpoints](./checkpoints.md).                                                                                                       | filesystem, folder, file |
| **Interpolation mode** | `Enabled` (filesystem), `Inherit` (nodes)                                          | The secret reference format, ie. `[[SECRET_NAME]]` vs `{{SECRET_NAME}}` vs `${SECRET_NAME}`. See [Templates](./templates.md). `Brackets`, `CurlyBrackets`, `EnvVar`, `Disabled`, or `Inherit` (node only). | filesystem, folder, file |
| **Permission**         | **Read-only**: `0500` (folders) / `0400` (files)<br/>**Writable**: `0700` / `0600` | The permission mode applied to files on delivery. The owner is set by the mount's `uid` / `gid`, see [Local file permissions](./mounts.md#local-file-permissions).                                         | file, folder             |

A node set to `Inherit` (the default) gets it's value from the containing filesystem. A filesystem has nothing to inherit from, so `Inherit` there is refused with `400`.

:::info
A filesystem's name is its mount directory on devices, so it is a single path component of at most 255 bytes. It cannot contain `,`, `|`, `;`, `?`, or a line break. See the [name rules](./ecosystem/api.md#name-rules) for the full list.
:::

:::warning
Renaming a filesystem changes its mount on every device, as well as the group which can read it through [implied access](./access-control.md#implied-access). Doing so requires an admin, while a policy's `filesystem_write` still covers the other settings besides the name.
:::

## Interpolation and Environment Layering

Files can interpolate `[[PLACEHOLDERS]]` with secret environments, governed by the file's interpolation mode. The environments are chosen per [device mount](./mounts.md), with the `env=` parameter.

#### Periphery example

```toml
# staging device
filesystems = ["app|env=app/staging"]

# production device
filesystems = ["app|env=shared+app/prod"]
```

#### Komodo example (see [Application loader](./application-loader.md))

```bash
KOMODO_CONFIG_PATHS="cicada://komodo/core.config.toml?env=shared+komodo/prod"
CICADA_ADDRESS="https://cicada.example.com"
```

- Several environments can be listed, `+`- or `,`-separated, for values that do not share a parent (`env=app/prod+shared/prod`). They apply in order: when the same name exists in several environments, **the one later in the list wins**.
- A mount with no `env=` has no secrets available at all: templates only resolve with environments you select explicitly, and that the device is [granted](./access-control.md). The exception is a filesystem [rendered by another Cicada Core](#raw-or-rendered-contents), whose files arrive with the secrets already in them.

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

| Setting                     | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `poll_interval_secs`        | Seconds between automatic syncs of every filesystem sourced from the provider. Default `300`. Setting to `0` turns polling off, leaving Refresh as the only trigger.                                                                                                                                                                                                                                                                                                                 |
| `credential` / `token_path` | The credential is stored just like a [secret provider credential](./environments.md#external-secret-providers): encrypted on the database under an encryption key, or read from a file on the Core host (`token_path`). Setting or changing that path takes a **super admin** (see [Paths on the Core host](./access-control.md#paths-on-the-core-host)). A Cicada provider can log in with a workload identity instead (`jwt_path`), see [Cicada filesystems](#cicada-filesystems). |
| **Refresh**                 | Syncs immediately instead of waiting for the next poll: `RefreshFilesystem` for one filesystem, `RefreshFilesystemProvider` for every filesystem sourced from the provider.                                                                                                                                                                                                                                                                                                          |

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

#### Settings

| Setting                                       | On         | Meaning                                                                                                                                                                                                                                                                                 |
| --------------------------------------------- | ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Endpoint** (`endpoint`)                     | provider   | The host's base URL, eg. `https://gitlab.example.com`, without a trailing slash. Plain `http://` is refused with `400`. An endpoint that is not an `https://` URL (eg. a local path or a `file://` URL of a directory of repositories on the Core host) takes a **super admin** to set. |
| **Https Token** (`credential` / `token_path`) | provider   | Optional, a public repository needs none. Supplied inline (encrypted under an encryption key) or as a file path on the **Core host**.                                                                                                                                                   |
| **Repository** (`repo`)                       | filesystem | The repository path on the host, eg. `org/configs`, appended to the endpoint to form the clone URL, `https://gitlab.example.com/org/configs`.                                                                                                                                           |
| **Ref** (`git_ref`)                           | filesystem | Optional. The branch or tag synced from. Omitted, the remote HEAD.                                                                                                                                                                                                                      |
| **Subpath** (`subpath`)                       | filesystem | Optional. A folder of the repository, or a single file, which becomes the only file at the filesystem root. Empty means the repository root.                                                                                                                                            |

#### Terraform example

A git host takes an https token, or none for public repositories. Store the token in Cicada, or point at a file an agent renews on the Core host, such as a GitHub App installation token a sidecar mints.

```hcl
# A self-hosted host with its token in a file on the Core host, polled
# every minute.
resource "cicada_filesystem_provider" "gitlab" {
  name               = "gitlab"
  kind               = "Git" # the default
  endpoint           = "https://gitlab.example.com"
  token_path         = "/run/secrets/gitlab-token" # super admin
  poll_interval_secs = 60                          # default 300; 0 leaves Refresh as the only trigger
}

# A token stored on the Cicada database.
resource "cicada_filesystem_provider" "github" {
  name       = "github"
  endpoint   = "https://github.com"
  credential = var.github_token
}

# Public repositories need no credential at all.
resource "cicada_filesystem_provider" "github_public" {
  name     = "github-public"
  endpoint = "https://github.com"
}

resource "cicada_filesystem" "web" {
  name                = "web"
  filesystem_provider = cicada_filesystem_provider.gitlab.id
  repo                = "platform/configs" # clones https://gitlab.example.com/platform/configs
  git_ref             = "v2.3.0"           # a branch or tag; omitted, the remote HEAD
  subpath             = "web"              # a folder, or a single file, which becomes the only file at the root
}
```

- **Test Repository** lists the remote's refs for a repository on the provider, verifying the endpoint, credential and repository.
- Core keeps a bare clone of each synced repository under `repo_cache_directory`. It is purely a cache, safe to clear at any time and fine on tmpfs, and anything missing is refetched on the next sync.
- A fetch receives the ref's whole tree, whatever the subpath. There is a 2 GiB fetch limit.

### Cicada filesystems

A Cicada provider can sync the filesystems of another Cicada Core, read through that Core's API as one of its users. A remote Core can also act as a [secret provider](./environments.md#cicada-secrets) or an [encryption key provider](./encryption.md#cicada-keys) (KMS).

#### Settings

| Setting                                                         | On         | Meaning                                                                                                                                                                                                                                                                                   |
| --------------------------------------------------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Cicada Core Address** (`endpoint`)                            | provider   | The remote Core's base URL, `http://` or `https://` (prefer https, see the warning below), eg. `https://cicada.example.com`, without a query or fragment, and never a local path. It must be another Core: an address reaching this Core itself is refused with `400`.                    |
| **Auth** (`credential_id`)                                      | provider   | Chooses how the provider authenticates, in the same modes as a Cicada secret provider (see [Auth modes](./environments.md#auth-modes)). **API Key** mode sets the remote **API Key** (`K_…_K`), **Workload Identity** mode sets `jwt_path` instead, **Signing Key** mode leaves it empty. |
| **API Secret** or **Signing Key** (`credential` / `token_path`) | provider   | The API key's secret (`S_…_S`), or the signing key's private key, supplied inline (encrypted under an encryption key) or as a file path on the **Core host**. A Cicada provider always needs one.                                                                                         |
| **Remote Filesystem** (`repo`)                                  | filesystem | One filesystem on the remote, by id (`fs_…`) or name. Prefer the id, which survives renames.                                                                                                                                                                                              |
| **Remote Path** (`subpath`)                                     | filesystem | A folder of the remote filesystem, or a single file, which becomes the only file at the filesystem root. Empty means the whole filesystem.                                                                                                                                                |
| **Remote Environments** (`source_environments`)                 | filesystem | Empty by default (raw contents). Listing remote environments makes the remote render the files, see [Raw or rendered contents](#raw-or-rendered-contents).                                                                                                                                |
| `git_ref`                                                       | filesystem | Does not apply, a Cicada source has no ref: setting it is refused with `400`.                                                                                                                                                                                                             |

#### Terraform example

Three logins fit a remote Core. A workload identity stores nothing, a trusted issuer rule on the remote names the user. A signing key of that user never leaves this Core. An API key of that user stores its secret in Cicada.

```hcl
# A workload identity: the projected service account token, exchanged at
# the remote for a short lived Cicada token.
resource "cicada_filesystem_provider" "hq" {
  name     = "hq"
  kind     = "Cicada"
  endpoint = "https://cicada-hq.example.com"
  jwt_path = "/var/run/secrets/tokens/cicada" # super admin
}

# A signing key of the remote user: every request is signed here.
resource "cicada_filesystem_provider" "hq_signing" {
  name       = "hq-signing"
  kind       = "Cicada"
  endpoint   = "https://cicada-hq.example.com"
  credential = var.hq_signing_key # the signing key's private key, no credential_id
}

# An API key of the remote user, with its secret.
resource "cicada_filesystem_provider" "hq_api_key" {
  name          = "hq-api-key"
  kind          = "Cicada"
  endpoint      = "https://cicada-hq.example.com"
  credential_id = var.hq_api_key    # K_..._K
  credential    = var.hq_api_secret # S_..._S
}

resource "cicada_filesystem" "app" {
  name                = "app"
  filesystem_provider = cicada_filesystem_provider.hq.id
  repo                = "fs_01m0..." # the remote filesystem
  subpath             = "prod"
  # source_environments = ["env_01m0..."] # rendered contents, see below
}
```

:::warning
Over plain `http://`, the file contents cross the network unencrypted, and anyone on the network path can forge responses. In API key mode, the API secret and the tokens travel in cleartext as well. A signing key keeps the credential off the wire, but not the values. **In any case, use https wherever possible**. Core logs a warning for any Cicada provider on `http://`, and the UI shows an alert indicator as well.
:::

#### Auth modes

The provider acts on the remote Cicada as a user, using either a signing key or an api key to authenticate.

| Mode              | `credential_id`      | Credential                                                                                                                | Exposure                                                                                                                                                                                                                                                     |
| ----------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Signing key       | _empty_              | the private key of one of the remote user's [signing keys](./ecosystem/api.md#signing-keys)                               | Each request is signed for the host of the remote Core's address, and the private key never leaves the local Core.                                                                                                                                           |
| API key           | The API key, `K_…_K` | The API secret, `S_…_S`                                                                                                   | The secret is sent only to the remote's `CreateApiToken` endpoint, which returns a one hour [API token](./ecosystem/api.md#short-lived-api-tokens) used for subsequent requests.                                                                             |
| Workload identity | _empty_              | none: `jwt_path` names a token file the platform issues and rotates, such as a projected Kubernetes service account token | The token is exchanged at the remote's `/auth/token` for a short-lived Cicada token, and a [trusted issuer](./setup/authentication.mdx#trusted-issuers) rule on the remote names the workload user. Nothing is stored. Setting the path takes a super admin. |

See [Remote Cicada identities](./access-control.md#remote-cicada-identities) for setting up the remote user and its keys.

#### Changing or rotating the credential

Changing `credential_id` to another API key or mode also needs the `credential` again in the same update. The reasoning is the same as for an [endpoint change](./access-control.md#changing-a-providers-endpoint), since the stored credential belongs to the old key or mode. Creating or updating a provider will test the credentials, and a failure to authenticate refuses the request. A remote user with admin rights is logged as a warning, since the provider only needs read grants.

To rotate credentials without a gap:

1. Create a new credential for the remote user.
2. Send the new `credential_id` and credential in one update.
3. Delete the old key on the remote (cuts off any active tokens).

#### What is synced

- **Files**, with their contents and permissions, masked to `0777` so setuid, setgid and sticky bits never reach devices.
- **Folders**, derived from the files as with git, so an empty remote folder is not mirrored.
- **Interpolation modes** of the files. See [Raw or rendered contents](#raw-or-rendered-contents). Changing a file's interpolation mode on an external Cicada sourced filesystem is refused with `400`.

#### Raw or rendered contents

A Cicada source syncs its files in one of two ways, chosen per filesystem with `source_environments`.

| Mode                  | `source_environments`                                                        | What arrives                                                                                                                                                             |
| --------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Raw** (the default) | empty                                                                        | The files pre-interpolation as stored on the remote. They interpolate with the environments from the local Cicada.                                                       |
| **Rendered**          | remote environments, by id or path, applied in order with later ones winning | The remote Core interpolates the files with those environments before delivery. They arrive with the secrets inline. Every file is stored with interpolation `Disabled`. |

:::note
Interpolation requires the remote user to be granted read on every listed environment (plus read on the remote filesystem).
:::
