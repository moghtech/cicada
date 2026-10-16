# Mounting on Devices

The Periphery agent delivers [environments](./environments.md) and [filesystems](./filesystems.md) to a device as **mounts**. An [environment mount](#environment-mounts) writes the secrets of one or more environments to either a `.env` file, a directory of secret files, or as a Kubernetes Secret. A [filesystem mount](#filesystem-mounts) delivers a filesystem's files to either a tmpfs, a FUSE mount, or a Kubernetes Secret / ConfigMap. Mounts are declared in the Periphery config or environment through [mount specs](#spec-parameters).

```toml title="periphery.config.toml"
default_mount_root = "/run/cicada"
environments = [
  "app/prod",                                # app/prod's secrets (app's included) as the file /run/cicada/app/prod/.env
  "grafana|kind=dir|uid=472",                # one file per secret under /run/cicada/grafana/, owned by the grafana user
]
filesystems = [
  "app1|env=app/prod",                       # the filesystem app1 on a tmpfs at /run/cicada/app1, interpolated with app/prod's secrets
  "netbird|path=conf/config.yaml|uid=1000",  # a single file of netbird at /run/cicada/netbird/config.yaml, owned by uid 1000
]
```

When passing specs through the environment, separate them with `;` or newlines.

```bash
CICADA_ENVIRONMENTS="app/prod; grafana|kind=dir|uid=472"
CICADA_FILESYSTEMS="app1|env=app/prod; netbird|path=conf/config.yaml|uid=1000"
```

:::tip
If the application reading the files runs as a non-root user, make sure to set a matching `uid=` in the mount specs. Otherwise this user won't have permission to read the files. See [Local file permissions](#local-file-permissions) for more information.
:::

## Spec parameters

A spec starts with **the source to mount**. For filesystems, this is just the filesystem name. For environments, multiple can also be [combined](./environments.md#combining-environments) with `+` (eg. `shared+app/prod`). The source is then followed by `|`-separated `key=value` parameters in any order. Parameters with fixed choices (eg. `kind=tmpfs`, `transport=HTTP`) match case-insensitively.

### Common parameters

These mean the same on an environment and a filesystem mount.

| Parameter    | Aliases     | Default                          | Meaning                                                                                                                                                                   |
| ------------ | ----------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `uid=`       |             | periphery user                   | Owner uid of the delivered files. By default no user besides the owner (and root) can read them (see [Local file permissions](#local-file-permissions)).                  |
| `gid=`       |             | same as `uid`                    | Owner gid of the delivered files.                                                                                                                                         |
| `sync=`      | `interval=` | `default_sync_interval` (`300s`) | Configures the backup reconcile interval. Changes normally arrive in realtime, pushed over the websocket, so this is a maximum staleness bound (see [Syncing](#syncing)). |
| `transport=` |             | `default_transport` (`ws`)       | `ws` or `http`. See [Device connection](./setup/connect-devices.mdx#device-connection).                                                                                   |
| `clear=`     |             | `true`                           | Clear the delivered file contents on Periphery shutdown. The contents are cleared by truncation. `clear=false` keeps the contents available across restarts.              |

### Environment mount parameters

These parameters are specific to environment file mounts.

| Parameter | Aliases   | Default  | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| --------- | --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kind=`   | `format=` | `env`    | The delivered layout. `env` for a single `.env` file, `dir` for a [secret directory](#secret-directory-mounts), or `kubernetes` for a [Kubernetes Secret](#kubernetes-secret-mounts).                                                                                                                                                                                                                                                                      |
| `mount=`  | `local=`  | per kind | `env`: the `.env` file to write, by default `$default_mount_root/<path>/.env`.<br />`dir`: the directory to fill, by default `$default_mount_root/<path>/`.<br />`kubernetes`: refused.<br />Given as absolute path, or relative to `$default_mount_root`. When several environments are combined, the default mount is their paths joined by `-` (`shared+app2/prod` → `shared-app2-prod`), so its better to specify something simpler like `mount=app2`. |
| `mode=`   | `perm=`   | `0600`   | Octal mode of the file(s), e.g. `0644`.                                                                                                                                                                                                                                                                                                                                                                                                                    |

### Filesystem mount parameters

| Parameter       | Aliases                       | Default                     | Meaning                                                                                                                                                                                                                                                                                  |
| --------------- | ----------------------------- | --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kind=`         | `type=`                       | `tmpfs`                     | How the files are delivered. `tmpfs`, `fuse`, or `kubernetes` for a [Kubernetes Secret or ConfigMap](#kubernetes-mounts).                                                                                                                                                                |
| `mount=`        | `local=`                      | `$default_mount_root/$name` | The local mountpoint. Given as absolute path, or relative to `$default_mount_root/$name`. When a `path=` is given, its last component is appended by default, so `netbird\|path=conf/config.yaml` delivers to `$default_mount_root/netbird/config.yaml`. Refused with `kind=kubernetes`. |
| `path=`         | `folder=`, `file=`, `remote=` | the filesystem root folder  | Deliver only this sub-path of the filesystem. Can specify a folder or a single file.                                                                                                                                                                                                     |
| `env=`          | `envs=`, `environments=`      | none                        | Secret environments to interpolate in order, with later ones winning. Separate multiple with `,` or `+`. See [Combining environments](./environments.md#combining-environments)                                                                                                          |
| `rw=`           |                               | `false`                     | Make the mount writable. With `kind=tmpfs`, Periphery watches for local changes and syncs them back to Cicada in realtime. With `kind=fuse`, the kernel mount is read-write and writes go straight to the Core API. Only accepts UTF-8 text                                              |
| `interpolated=` |                               | `!rw`                       | Deliver interpolated contents or raw templates                                                                                                                                                                                                                                           |
| `allow=`        |                               | none                        | `kind=fuse` only. Extra uids granted access, separated with `,` or `+`, and read-only unless suffixed `:rw` (e.g. `allow=1001:rw,1002`).                                                                                                                                                 |

:::warning
When running Periphery inside a container (the most common setup), mounts can only reach the host (and other containers) if they are inside a bind-mounted directory (default: `/run/cicada:/run/cicada`). Take care that a custom `default_mount_root` and any absolute paths used in per-spec `mount=` parameters still end up inside a bind mounted directory, or they won't make it to the host or be usable by other containers.
:::

## Syncing

Periphery holds a realtime websocket to Core, so a sync runs the moment something changes. Changes generally land on any consumers within a second. The `sync` interval is a reconcile safety net on top, running a full sync _at least_ that often to cover anything missed by pushes. A [FUSE mount](#fuse-mounts) is the exception: it reads from Cicada live over the API and so never has to sync.

```mermaid
sequenceDiagram
    participant Core
    participant Periphery
    participant Mount as mount
    participant App as application
    Core->>Periphery: change notification (websocket push)
    Periphery->>Core: fetch node metadata, environment fingerprint
    Core-->>Periphery: only the contents that changed
    Periphery->>Mount: write changed files
    App->>Mount: read
    Note over Core,Periphery: reconcile sync runs every sync interval (default 300s)
```

Every sync diffs cheap change metadata (node timestamps, a fingerprint of the environments' secret material) and re-reads only contents that changed, so syncs don't flood the [audit log](./audit-logs.md). While the Core connection is down, mounts keep serving their last-synced contents, and Periphery reconnects with backoff (a full sync runs on every reconnect). See [Device connection](./setup/connect-devices.mdx#device-connection) for the connection model and other configuration options.

## Environment mounts

An environment mount keeps the secrets of one or more [environments](./environments.md) written out for the applications on the device: as a single [`.env` file](#environment-file-mounts) by default, as a [directory with one file per secret](#secret-directory-mounts) with `kind=dir`, or into a [Kubernetes Secret](#kubernetes-secret-mounts) through the cluster's API with `kind=kubernetes`. They are declared in the `environments` config field, or `CICADA_ENVIRONMENTS`.

```toml title="periphery.config.toml"
environments = [
  "app/prod",                 # app/prod's secrets (app's included) as the file /run/cicada/app/prod/.env
  "env2,env3|mount=app2.env", # env2 and env3 merged, env3 winning collisions, at /run/cicada/app2.env
  "db|kind=dir|uid=999",      # one file per secret under /run/cicada/db/, owned by uid 999
  "api|kind=kubernetes",      # the Kubernetes Secret 'api' in the pod's own namespace
]
```

- A spec starts with one or more environments (id or path, `,`- or `+`-separated), each first expanded to the ancestors it inherits, then merged in order with later ones winning on collisions. An environment already in the list keeps its first place, so a child wins over its ancestors wherever they are listed (see [Layering several environments](./environments.md#combining-environments)).
- Entries resolved through [secret mappings](./environments.md#external-secret-providers) are included, local secrets taking priority.
- The device must be [granted](./access-control.md) every listed environment. An application that can load in-process gets the same content without a file through the [loader](./application-loader.md).
- Changes arrive pushed over the websocket, and the secrets are re-fetched only when the environments' secret material changed.
- Keep the target under a tmpfs: Periphery warns when it isn't, since the secrets would land on persistent storage.

Its own parameters are listed under [Environment mount parameters](#environment-mount-parameters).

### Environment file mounts

The default `kind=env` writes one **`.env` file**, for `env_file:` in compose, systemd `EnvironmentFile=`, or anything else reading dotenv.

```toml title="periphery.config.toml"
environments = [
  "app/prod",                 # app/prod's secrets (app's included) at /run/cicada/app/prod/.env
  "env1|mount=app1.env",      # env1's secrets at /run/cicada/app1.env
  "env2,env3|mount=app2.env", # env2 and env3 merged, env3 winning collisions
  "env4|uid=1000|sync=30",    # /run/cicada/env4/.env owned by 1000:1000, re-fetched every 30s
]
```

- Secret descriptions become `#` comments above their entries.
- A value containing `$` is written single quoted (`DB_PASSWORD='pa$$word'`). Compose's `env_file:`, systemd and dotenv libraries read a single quoted value literally, where compose and the dotenv libraries that expand variables would substitute `$word` in an unquoted or double quoted one.
- The file is written atomically (temp file + rename) and updated in place, so bind mounts of it stay valid.

<details>
<summary>Values containing both `$` and a `'` or a line break</summary>

Single quotes cannot hold such a value, so it is double quoted (`"it's $5"`, line breaks as `\n`), which Cicada's own readers (the [loader](./application-loader.md), env file imports, Terraform) still take literally. Compose and the dotenv libraries that substitute variables would expand its `$` though, so for such a secret prefer a [secret directory](#secret-directory-mounts) file, or a reader that does not substitute.

</details>

### Secret directory mounts

`kind=dir` writes the same merged secrets as a **directory with one file per secret**, each named after the secret and holding its value verbatim with no trailing newline. That is the layout docker secrets (`/run/secrets/<name>`) and Kubernetes secret volumes use, so anything reading a secret from a path works unchanged: compose `secrets:` with `file:` entries, `*_FILE` env vars (`POSTGRES_PASSWORD_FILE=/run/cicada/app/POSTGRES_PASSWORD`), or an application walking the directory.

```toml title="periphery.config.toml"
environments = [
  "app|kind=dir",                              # /run/cicada/app/<SECRET_NAME>, one file per secret
  "app/prod|kind=dir|mount=/run/secrets",      # app/prod (app's secrets included) at docker's default path
  "app|kind=dir|mount=app|uid=1000|mode=0444", # readable by anyone (docker-secrets style), owned by 1000
]
```

- Every sync brings the directory to exactly the current secrets: removed secrets have their files deleted, and stale entries of another kind (a subdirectory, a symlink) are removed.
- Files are rewritten in place through their inode, so a container bind mounting one file (`-v /run/cicada/app/DB_PASSWORD:/run/secrets/db_password:ro`) keeps seeing updates, and one mounting the whole directory picks up added and removed secrets too.
- A rotation touching several secrets is not atomic across files, so a reader can briefly see one updated and another not.
- Descriptions are dropped, and a secret whose name is not a plain file name (one with a `/` or NUL, `.` or `..`, or longer than the 255 bytes a file name holds) is skipped with a warning.
- The directory is created `0700`, opened to `0750` / `0755` when `mode=` lets the group or others read. On shutdown (`clear=true`) the files are truncated in place.

:::info

Since the directory is emptied of anything that is not a current secret, an absolute `mount=` outside `default_mount_root` is refused at startup when it already holds subdirectories or symlinks, things this mount never creates, so the path most likely belongs to something else. Point it at an empty directory, or one holding only a previous run's secret files.

:::

### Kubernetes Secret mounts

`kind=kubernetes` writes the same merged secrets into a Kubernetes **`Secret` object**, one key per secret, through the cluster's API, so pods consume them the usual way (`envFrom`, `valueFrom.secretKeyRef`, a volume) with nothing Cicada-specific in them. One Periphery, a Deployment with a service account allowed to manage the Secrets, serves a namespace or a cluster: changes arrive pushed over the websocket and land in the Secret within a second, and a [`rollout=` hook](#rollout-restart-a-kubernetes-workload) rolls the pods reading it.

```toml title="periphery.config.toml"
environments = [
  "app/prod|kind=kubernetes",                           # the Secret app-prod in the pod's own namespace
  "app/prod|kind=kubernetes|secret=app|namespace=apps", # the Secret apps/app
  "auth|kind=k8s|secret_type=kubernetes.io/basic-auth",  # an environment holding username and password
]
hooks = ["app/prod|rollout=deployment/app|namespace=apps"]
```

| Parameter             | Aliases | Default                                    | Meaning                                                                                                                                                                                                                                                                                                                                                                       |
| --------------------- | ------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `secret=`             | `name=` | the environments (`app/prod` → `app-prod`) | The Secret's name, a lowercase DNS subdomain name.                                                                                                                                                                                                                                                                                                                            |
| `namespace=`          | `ns=`   | `kubernetes_namespace`, else the pod's own | Where the Secret lives. It has to exist: the mount creates the Secret, never the namespace.                                                                                                                                                                                                                                                                                   |
| `secret_type=`        |         | `Opaque`                                   | The Secret's `type`, which Kubernetes never lets change afterwards. A typed Secret has required keys: `kubernetes.io/basic-auth` needs `username` or `password`, `kubernetes.io/tls` needs `tls.crt` and `tls.key`, `kubernetes.io/dockerconfigjson` needs `.dockerconfigjson`, so name the secrets accordingly, or the API refuses the write, logged and retried every sync. |
| `sync=`, `transport=` |         | as above                                   | As for every environment mount. `mount=` is refused, and `uid=`, `gid=`, `mode=` and `clear=` are ignored: nothing is written to the device.                                                                                                                                                                                                                                  |

- Every sync brings the Secret to hold exactly the current secrets, like a secret directory: a removed secret's key is removed, and the Secret is written only when a key differs, at the version read, so a concurrent change made elsewhere fails the write and the next pass redoes it.
- The Secret is labeled `app.kubernetes.io/managed-by=cicada-periphery` and annotated with its environments. A Secret that exists without the label belongs to something else and is never rewritten: the mount is refused for good, and so is one of another `secret_type`, so name another Secret or delete that one, then restart Periphery. A request the service account is not allowed (a verb missing from its Role) fails the sync and is retried, so a Role fixed afterwards takes effect without a restart. The Secret is updated with a merge patch, so other labels and annotations, owner references and finalizers on it stay; the mount's own annotation is brought current when the spec's environments change, a write that runs no hook. A Secret made [immutable](https://kubernetes.io/docs/concepts/configuration/secret/#secret-immutable) never takes another key: the mount is refused for good when the secrets differ from what it holds. The secrets together may hold 1 MiB at most, the API's limit, checked before anything is sent.
- A secret's name must be a key, made of alphanumerics, `-`, `_` and `.`: one with another name (a `/`) is skipped with a warning, as a secret directory skips it, and descriptions are dropped.
- On shutdown the Secret is left in place, there being nothing on the device to clear, so the pods keep reading it. It is the cluster's copy of the secrets, in etcd like any Secret.
- The change hooks' [first-sync rule](#when-hooks-run) sees the Secret as a target with contents: a Periphery coming back to a Secret already holding the current values runs no hook, one finding other values (a change while it was down) does. A hook selects the mount by its environments (`app/prod`, `base+prod`) or by `<namespace>/<name>`.

<details>
<summary>Reaching the API, and the service account</summary>

Inside a pod nothing needs configuring: the API server comes from `KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT`, the token and CA from the service account mounted into the pod (`/var/run/secrets/kubernetes.io/serviceaccount/`), the token re-read on every request so a rotated projected token is always current, the CA read once at startup, and the namespace from the same mount. The `kubernetes_api`, `kubernetes_token_path`, `kubernetes_ca_path` and `kubernetes_namespace` config fields (`CICADA_KUBERNETES_*`) override each piece, for a Periphery outside the cluster. The service account needs `get`, `create` and `patch` on `secrets` (and on `configmaps`, for [filesystem mounts](#kubernetes-mounts) into one) in the namespaces it writes to, each object read, created when missing and patched when it differs, and `patch` on the workloads its `rollout=` hooks restart:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: cicada-periphery
  namespace: apps
rules:
  - apiGroups: [""]
    resources: ["secrets", "configmaps"]
    verbs: ["get", "create", "patch"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets"]
    verbs: ["patch"]
```

</details>

## Filesystem mounts

A filesystem mount delivers a [filesystem](./filesystems.md), or one folder or file of it with `path=`, with its templates interpolated from the environments `env=` names (see [Templates](./templates.md)): into a RAM-backed [tmpfs](#tmpfs-mounts) by default, into a [Kubernetes Secret or ConfigMap](#kubernetes-mounts) with `kind=kubernetes`, or served live over [FUSE](#fuse-mounts) with `kind=fuse`. They are declared in the `filesystems` config field, or `CICADA_FILESYSTEMS`.

```toml title="periphery.config.toml"
filesystems = [
  "app1",                                      # tmpfs mount at /run/cicada/app1
  "app2|mount=/custom/app2|uid=1000|rw=true",  # custom mountpoint, owned by uid 1000, writable
  "app4|env=app/prod",                         # interpolate secrets from 'app/prod' (and 'app', which it inherits)
  "netbird|path=conf/config.yaml",             # deliver a single file from the filesystem
  "app-config|kind=kubernetes|env=app/prod",   # the files at the root of app-config as the Secret app-config in the pod's namespace
]
```

Its own parameters are listed under [Filesystem mount parameters](#filesystem-mount-parameters).

### Tmpfs mounts

The default kind syncs the filesystem into a **RAM-backed tmpfs**, so secrets and config exist only in memory, and a bind mount of the directory carries them into a container (see [Delivering to containers](#delivering-to-containers)).

- A mountpoint already on a tmpfs is used as-is with no special privileges: the default root `/run/cicada` sits under `/run`, a tmpfs on any systemd distro, so the out-of-the-box setup needs no extra capabilities.
- Otherwise Periphery mounts a tmpfs at the mountpoint itself, which requires root or `CAP_SYS_ADMIN`. In a container, a tmpfs mounted below a bound in mount root reaches the host (and the applications) only through shared propagation, `:rshared` on the bind or `mountPropagation: Bidirectional` in Kubernetes: without it Periphery refuses the mount and says so. A mount root on a tmpfs the applications share, such as the host's `/run/cicada`, needs neither.
- Single-file delivery (`path=` naming a file) requires the target to already be under an existing tmpfs.
- Read-only mounts (`rw=false`) need no root either.
- Nothing nested deeper than 256 folders is synced, in either direction: Periphery warns and leaves it out.
- A name longer than the 255 bytes a directory entry holds is skipped with a warning instead of failing the whole sync.

<details>
<summary>Unprivileged read-only syncs, and where over-long names come from</summary>

- A read-only mount's files carry no write bits, so an unprivileged Periphery lifts the owner write bit only while writing and restores it right after, including when a sync fails half way. A sync with nothing to change never touches the tree; root ignores modes entirely.
- Core refuses names over 255 bytes from its API, but a git [filesystem provider](./filesystems.md#filesystem-providers) keeps repository names (a Cicada source skips the names Core would refuse); every name up to that length is written, since Periphery's own staging and sync state files next to it shorten long names to fit.

</details>

#### Lifecycle

The tmpfs lifecycle is deliberately **independent of Periphery**. An existing tmpfs is reused on start, and on shutdown the contents are cleared while the mount itself stays in place, so bind mounts into running containers survive Periphery restarts and upgrades and the files reappear as soon as the agent is back.

|                                               | `clear=true` (default)                              | `clear=false`                                                                                                         |
| --------------------------------------------- | --------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| On shutdown                                   | Files truncated in place; the mount stays.          | Contents kept, for services that must survive an agent outage. Sync state is kept alongside in a `.cicada-base` file. |
| On restart                                    | The tmpfs is reused and refilled by the first sync. | The tmpfs is reused with its contents already there.                                                                  |
| `rw=true` edits made while Periphery was down | Lost.                                               | Pushed on the next start.                                                                                             |

Periphery never removes anything under `default_mount_root` it is not currently configured to mount, since the root may be shared with other Periphery instances or other software. A filesystem removed from the config, or moved to a custom `mount=`, leaves its old entry behind (emptied by the last graceful shutdown when `clear=true`): remove it by hand, and lazily unmount a FUSE mount left from an unclean exit first (`fusermount -uz <path>`).

### Writable mounts

With `rw=true`, local changes on a tmpfs mount are pushed back to Cicada on each sync, turning the mount into an editing surface (a FUSE mount [writes straight to Core](#writing-through-a-fuse-mount) instead). Contents are rewritten only when Cicada's version differs from the one the device last synced, nothing is removed that the sync did not plan to remove, and if anything changed locally meanwhile the mount syncs again straight away.

- Periphery watches writable mounts with inotify, so an edit triggers a sync immediately and reaches Cicada within a second; the `sync` interval is the safety net if the watch cannot be established (inotify limits, where Periphery warns).
- If a file changed both locally and in Cicada between syncs, Cicada wins.
- Writable mounts always operate on raw templates, so `rw=true` cannot be combined with `interpolated=true`: syncing back resolved files would leak secret values into the source.
- A file whose contents are not UTF-8 text (a database or compiled file the app writes there) cannot be stored in Cicada: it is skipped with a warning and stays local, and the rest of the mount keeps syncing.

Files larger than a transport can carry are skipped, never fatal:

| Path                                                                               | Cap                                                                         | A file over it                                                                                                                                                                       |
| ---------------------------------------------------------------------------------- | --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [Device websocket](./setup/connect-devices.mdx#device-connection), both directions | **64 MiB** per message                                                      | Push: skipped with a warning, stays local, the rest of the mount keeps syncing. Fetch (any tmpfs mount): Core answers `413`, the file is skipped with one warning per version of it. |
| `transport=http` push                                                              | **2 MiB** of request body, read before Core verifies the device's signature | Core refuses it with `413`; a local file whose push would exceed that once JSON encoded is skipped with a warning and stays local.                                                   |
| `transport=http` fetch                                                             | no cap of its own                                                           | A mount with `transport=http` fetches the files the websocket cannot carry.                                                                                                          |
| A proxy in front of Core                                                           | its own limit (nginx's `client_max_body_size` defaults to 1 MB)             | A push it refuses with `413` is skipped the same way.                                                                                                                                |

<details>
<summary>Files turned into folders, edits during a sync, and over-sized files on tmpfs and FUSE</summary>

- A file replaced by a folder (or the reverse) is not pushed, nor is anything inside it, nor anything created in a folder Cicada deleted meanwhile: Cicada's version is restored.
- A sync never undoes an edit made while it was running.

A local file over the push limit of its mount's transport is not even read: Periphery sees its size alone, never pushes it, never removes it (in Cicada or locally), and overwrites it only when Cicada's version of that path changes. A file skipped on fetch keeps whatever the mount holds at its path, and nothing is pushed for it until it can be fetched again, when a local edit made meanwhile is weighed against Cicada's version as usual.

**Over-sized files on FUSE mounts**

- Over HTTP, a request carrying the whole file (a truncate that shrinks it, or a rename over another file) fails with `EFBIG`.
- Over the websocket, reading one fails with `EFBIG` (a read-only open fetches the contents, so it fails there already), as does anything else that needs them: a truncate that shrinks it, or renaming it over another file.
- Writing to it, `chmod`, renaming it to a free name and deleting it go through: Core answers those with the whole file as well, but the mount has no use for the answer and takes Core's `413` in its place as done.
- Files that big belong outside a config filesystem anyway.

</details>

### Kubernetes mounts

`kind=kubernetes` on a filesystem mount writes the files **directly under the mounted path** into a Kubernetes **Secret** or **ConfigMap**, one key per file, interpolated with `env=` like a read-only tmpfs mount delivers them, through the cluster's API. Pods then mount the object as a volume or read its keys, with nothing Cicada-specific in them, and a [`rollout=` hook](#rollout-restart-a-kubernetes-workload) rolls them when the files change. The API is reached the way [Kubernetes Secret mounts](#kubernetes-secret-mounts) of environments reach it, with the same service account.

```toml title="periphery.config.toml"
filesystems = [
  "app-config|kind=kubernetes|configmap=app-config|env=app/prod",         # every file at the root of app-config, interpolated, as the ConfigMap app-config
  "app-config|kind=kubernetes|secret=app-certs|path=certs|namespace=apps", # the files of its certs folder as the Secret apps/app-certs
  "app-config|kind=kubernetes|path=nginx.conf",                            # one file, as the Secret app-config in the pod's namespace
]
hooks = ["app-config|rollout=deployment/app"]
```

| Parameter                | Aliases                       | Default                                    | Meaning                                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------ | ----------------------------- | ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `secret=` / `configmap=` |                               | a Secret named after the filesystem        | The object written, one of the two. A ConfigMap holds the files as plain text in etcd, a Secret base64 encoded under the cluster's Secret handling: pick the Secret for anything interpolated with secrets. The default name is the filesystem's lowercased, with `_` and `/` as `-` (`App_Config` → `app-config`); two mounts of one filesystem (two folders of it, say) need names of their own. |
| `namespace=`             | `ns=`                         | `kubernetes_namespace`, else the pod's own | Where the object lives. It has to exist.                                                                                                                                                                                                                                                                                                                                                           |
| `path=`                  | `folder=`, `file=`, `remote=` | the filesystem root                        | The folder whose direct files are written, or one file. A path that does not exist (or is removed later) fails the sync, which is retried: the object keeps what it holds until the path is back or the spec changes.                                                                                                                                                                              |
| `env=`                   | `envs=`, `environments=`      | none                                       | The environments the files are interpolated with, as for any mount.                                                                                                                                                                                                                                                                                                                                |
| `interpolated=`          |                               | `true`                                     | `false` writes the raw templates.                                                                                                                                                                                                                                                                                                                                                                  |
| `secret_type=`           |                               | `Opaque`                                   | A Secret's `type`, with the [required keys](#kubernetes-secret-mounts) a typed Secret has.                                                                                                                                                                                                                                                                                                         |
| `sync=`, `transport=`    |                               | as above                                   | As for every mount. `mount=` and `rw=` are refused (nothing is on the device, nothing is written back), and `uid=`, `gid=`, `allow=` and `clear=` are ignored.                                                                                                                                                                                                                                     |

- A key is a file name made of alphanumerics, `-`, `_` and `.`: a file with another name is skipped with a warning (when it is the one file `path=` names, the sync fails instead). A folder below the path cannot be carried by a flat object and is skipped with a warning: mount it as an object of its own with `path=`.
- The object is written exactly like an environment's Secret: brought to hold the current files on every sync, created when missing, patched at the version read when a key differs, labeled `app.kubernetes.io/managed-by=cicada-periphery` and annotated with the filesystem, its path and the environments, never rewritten when it exists without the label, left in place on shutdown. The [first-sync rule](#when-hooks-run) and the retries apply the same. A label or annotation that fell behind the spec (a changed `path=` or `env=` with the same files) is brought current without running the hooks.
- Contents are re-read only when a file's version or the interpolation inputs changed, as a tmpfs mount re-reads them (see [Tmpfs mounts](#tmpfs-mounts)); a file too large to fetch over the mount's transport fails the sync rather than drop its key.
- An object holds 1 MiB at most, the API's limit for both kinds: files over it together fail the sync before anything is sent. An object made [immutable](https://kubernetes.io/docs/concepts/configuration/secret/#secret-immutable) never takes another key: the mount is refused for good when the files differ from what it holds, and left to its sync (and its metadata) when they do not.
- A hook selects the mount by the filesystem's name (`app-config`) or by `<namespace>/<name>` (`apps/app-certs`), as it selects an [environment's Secret](#kubernetes-secret-mounts). `kind=k8s` is an alias of `kind=kubernetes`.

### FUSE mounts

`kind=fuse` serves the filesystem live, so **opening a file hits Cicada Core** and devices see current contents without a sync interval. Two short caches sit in front, and the trade-off is a hard runtime dependency on Core. Every node is presented as owned by the mounting user. FUSE mounts are served by Periphery running as a [binary on the host](./setup/connect-devices.mdx#fuse-mounts), not from the container images.

:::note
FUSE mode is not recommended to use with container mounts due to node stability. For example, Periphery restarts recreate the FUSE filesystem, breaking any active container mounts. The application inside then fails to read anything over the mount paths until the container is also recreated.
:::

| Operation                                      | Behavior                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Open a file                                    | Contents are fetched once on open and served from that snapshot until close. An open of a file that is already open shares its snapshot instead, one Core read and one decrypted copy for all of them, for 10 seconds at most and until a write through the mount or a change Core pushes for the filesystem; descriptors already open keep reading theirs. Once the last one closes, the next open fetches afresh. Only opening a file reads its contents. |
| `ls -l`, `stat`, directory listing             | The kernel caches directory entries and attributes for 10 seconds, so they can trail a change by that long.                                                                                                                                                                                                                                                                                                                                                 |
| Attribute read (`stat`)                        | Fetches metadata only: Core reports the file size (measured after interpolation on an interpolated mount) without shipping contents. Cheap, and leaves no [audit](./audit-logs.md) record.                                                                                                                                                                                                                                                                  |
| `access(X_OK)` (`test -x`, `cd` into a folder) | Follows the owner's execute bit of the node's mode.                                                                                                                                                                                                                                                                                                                                                                                                         |
| Core connection down                           | Reads fail immediately with `ENOTCONN` rather than hanging. Snapshots are not shared meanwhile, since no change could reach the mount.                                                                                                                                                                                                                                                                                                                      |
| Core slow                                      | Reads block up to `core_request_timeout_secs` (default `10`), so keep that low.                                                                                                                                                                                                                                                                                                                                                                             |
| `transport=http`, Core unreachable             | There is no connection to observe, so each read costs up to `core_connect_timeout_secs` (default `5`) instead.                                                                                                                                                                                                                                                                                                                                              |

#### Writing through a FUSE mount

With `rw=true`, writes also go straight to Core, one request per chunk the kernel hands over. File contents must stay valid UTF-8 text: a write of binary data fails with `EIO`.

- A save (open, write, close) records a single [checkpoint](./checkpoints.md), of the contents the file is closed with: the chunks, a truncate on open (`O_TRUNC`) and an `ftruncate` in between record none of their own. A `truncate` by path is a change of its own and checkpoints as usual.
- Growing a file by truncating it is capped at 8 MiB (`EFBIG`), since the zeros filled in have to come back over the websocket. So is a write starting past the end of the file, whose gap is zero filled the same way.
- A uid granted read-only access by `allow=` fails `access(W_OK)` (`test -w`) as it fails a write.

<details>
<summary>Rename, replace and rmdir semantics</summary>

- Renaming over an existing name replaces it, as POSIX says, which is how `sed -i` and most editors save (write a temp file, rename it over the original). The replaced file keeps its identity in Cicada, meaning its checkpoint history and per-file modes, and takes the new contents and mode as one change. The renamed temp file is archived like any deleted file, with the checkpoint its own close recorded, so each such save also leaves a copy of the contents in the archive until it is purged.
- A folder replaces only an empty folder (`ENOTEMPTY` otherwise), `mv -n` (`RENAME_NOREPLACE`) never replaces, and exchanging two names is not supported (`EINVAL`).
- For up to the 10 second cache, the kernel may still resolve the replaced name to the temp file, which is gone. It gets `ESTALE` for that and looks the name up again, so path based access keeps working. A descriptor still open on the temp file cannot write through it after the rename (`ESTALE` too), which the usual write, close, rename sequence never does.
- `rmdir` removes an empty folder only (`ENOTEMPTY` otherwise), rather than archiving the folder with everything below it. The emptiness check and the delete are two requests, so a file created in the folder in between is archived with it.

</details>

<details>
<summary>UTF-8 and chunked writes</summary>

- The kernel does not know about UTF-8: it hands a large write over in chunks wherever the byte count falls, and buffered writers (C stdio, Python) cut their own flushes the same way, so a chunk can end inside a multi-byte character.
- Periphery holds such an incomplete character back, at most 3 bytes, and sends it with the write that continues it. Meanwhile the file's size and reads through the mount include it.
- Anything else sends it first, as it is: a write elsewhere in the file or a truncate (unless it cuts the bytes off), which fails with `EIO` if Core refuses the bytes as an incomplete character.
- Closing a descriptor sends it too, and `close` fails with `EIO` on a refusal, but the character stays held: the descriptor closed need not be the one writing (a duplicate, or a child process's inherited copy), and the next write through the open file still continues it. Only the last close of the file sends it for good, logging a refusal.
- A write starting in the middle of an existing character, with no held beginning to join, fails with `EIO` too.

</details>

## Local file permissions

A tmpfs mount is readable by its owner alone, and root. The mount directory and every folder without a `perm` in Cicada are `0700`, files without one `0600`, with the write bits off on a read-only mount; an environment mount writes its file(s) `0600` unless `mode=` says otherwise. The owner is the Periphery user, or `uid=` / `gid=` when set (`gid` falls back to `uid`), so `uid=` is how a mount is handed to the application reading it.

```toml title="periphery.config.toml"
filesystems = [
  "prometheus|uid=65534",  # for the prometheus image's user, nobody
]
```

| You want                                                                                            | You need                                                                                                                                                                                             |
| --------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| An application to read a mount                                                                      | `uid=` its user: the files and folders are then its own, and no other user's.                                                                                                                        |
| Files owned by another uid (`uid=` other than Periphery's own user, or `gid=` a group it is not in) | Root or `CAP_CHOWN`, which the Periphery images have. Without them the sync fails with `Failed to set owner <uid>:<gid>` and retries with backoff rather than silently delivering as the wrong user. |
| Several users to read the same files                                                                | One mount per user, each at its own `mount=` with its own `uid=`, or a FUSE mount with `allow=`. Tmpfs mounts ignore `allow=`, with a warning.                                                       |
| Extra uids on a FUSE mount                                                                          | `allow=`, read-only unless marked `:rw` (`allow=1001:rw,1002`).                                                                                                                                      |

<details>
<summary>Modes set in Cicada</summary>

- A `perm` set on a file or folder in Cicada applies to it as set, write bits off on a read-only mount. Inside a directory mount its group and other bits reach no other local user, since the mount directory lets in its owner alone.
- A single-file mount (`path=` naming a file), and a file or folder bind mounted into a container on its own, are reached without passing the mount directory, so their own mode decides: `0600` (`0700` for a folder) without a `perm`, or the `perm` as set.
- FUSE mounts show nodes with their `perm`, or `0755` / `0644` without one, but let in only the mount's `uid=` and `allow=` uids, whatever the mode (see [FUSE mounts](#fuse-mounts)).

</details>

<details>
<summary>Mount root permissions</summary>

- Periphery ensures `0700` on `default_mount_root` at startup, relaxing to `0711` (traversable but not listable) only when a mount grants access to another uid (`uid=`, or `allow=` of a FUSE mount).
- An existing root keeps any execute bits it already has for group and others, since another Periphery sharing it may have opened traversal for its own consumers; only read and write are stripped.
- When the root is owned by another user, the default is left as is, provided it stays writable.
- `default_mount_root_perm`, `default_mount_root_user` and `default_mount_root_group` override owner and permissions. An explicit setting is always applied, failing startup when it cannot be.
- Sharing one root between Periphery instances running as _different_ users is not supported, since the second cannot create entries in a `0700` / `0711` root.

</details>

## Delivering to containers

Since a tmpfs mount is just a directory, delivering secrets to a container is a plain bind mount.

```yaml title="compose.yaml"
services:
  app:
    image: your-org/app
    volumes:
      - /run/cicada/app1/config.yaml:/etc/app/config.yaml:ro
```

The container reads the file as its own user, so give the mount that uid with `uid=` unless the application runs as root (see [Local file permissions](#local-file-permissions)). Because the tmpfs survives Periphery restarts, the container's view of the file stays stable. The Periphery images ship a healthcheck that reports healthy once **every** configured mount has completed its first successful sync, so dependent containers gate startup with `depends_on: condition: service_healthy`. Outside a container, wait for the ready marker itself, `$default_mount_root/.cicada-ready` by default or the path set with `ready_marker`.

Periphery itself runs fine as a container for everything but FUSE; see [Connect Devices](./setup/connect-devices.mdx) for the compose file.

| Mount kind                                | Periphery runs as                                                                                                                                           |
| ----------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Tmpfs, environment file, secret directory | A container with the host's mount root bound in (`/run/cicada:/run/cicada`), with no privileges since `/run` is already a tmpfs. Or the binary on the host. |
| FUSE                                      | The [binary on the host](./setup/connect-devices.mdx#fuse-mounts) only.                                                                                     |

## Change hooks

A mount keeps a file current, but the application reading it usually reads it once, at startup. Applications embedding the [loader](./application-loader.md) learn of changes themselves (`on_change`, `CICADA_EXIT_ON_CHANGE`). For everything else, Periphery runs a **change hook**: an action taken once the bytes of a mount actually changed on disk, so the application reloads or restarts into the new configuration. Hooks are declared like mounts, in `hooks` or the `CICADA_HOOKS` env var, one spec per hook.

```toml title="periphery.config.toml"
hooks = [
  "app+prod|docker=app",                              # restart the container 'app' when the app+prod env file changes
  "app+prod,app-config|docker=app|signal=HUP",        # send it SIGHUP instead, once per change wave over both mounts
  "*|docker=label:cicada.reload=true|signal=HUP",     # every container carrying that label, on any change
  "prometheus|http=http://prometheus:9090/-/reload",  # a reload endpoint
  "nginx|exec=systemctl reload nginx",                # on a bare host
  "app|kill=HUP|comm=app",                            # a sidecar sharing the PID namespace
  "app/prod|rollout=deployment/app",                  # roll the Deployment reading the Secret or volume
]
```

```bash
CICADA_HOOKS="app+prod|docker=app; prometheus|http=http://prometheus:9090/-/reload"
```

### When hooks run

A hook runs when a sync pass wrote different bytes to one of its mounts, or, for a FUSE mount, once what the mount serves moved, as the change events Core pushes tell. Changes are coalesced per hook, so an application with several mounts restarts once per change wave, and a failed run is retried unless a newer change arrived in the meantime.

```mermaid
flowchart LR
    A["bytes changed on a mount"] --> B["debounce (1s default)"]
    B -->|debounce loop, 5x max| B
    B --> C["run once"]
    C -->|ok| D["done"]
    C -->|failed| E["retry with backoff"]
    E --> C
    E -->|newer change| B
```

| Mount kind                         | Runs when                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Tmpfs                              | A sync changed its tree: files written, removed or moved. A permission-only change is not a change, nor is a writable mount's own edit.                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Environment file, secret directory | A sync changed the file(s).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Kubernetes Secret or ConfigMap     | A sync wrote the object: keys added, changed or removed. A write the API applied but did not answer counts as well, so a hook may run once too often, never too rarely.                                                                                                                                                                                                                                                                                                                                                                                     |
| FUSE (writes nothing)              | What the mount serves moved, as Core's change events tell: for a filesystem change (a restore from the archive included), any change for a whole-filesystem mount, and a change of the listing of its `path=` folder (a path, kind, mode, interpolation or update stamp below it) for one serving a folder; for an environment change, a change of its environments' fingerprint on an interpolated mount. A lookup that fails fires it rather than missing a change, and so does Core's catch-all event (below). Never on a reconnect or a **Force sync**. |

On a mount's first sync after Periphery starts, a hook runs only when the target already held different, non-empty contents. With the default `clear=true` option, the shutdown cleared every file, so the refill on the next start is not a change. A Periphery restart or upgrade never restarts the applications. A Kubernetes Secret is left in place instead, so a restart finds it holding the current values and runs nothing, and finds a change made while Periphery was down as a secret directory would.

<details>
<summary>Restarts with `clear=false`, debounce and retries, Core's catch-all event, and shutdown</summary>

**First sync after startup**

- With `clear=false` the contents survived, and differing ones mean a change happened while Periphery was down, which the application has not seen, so the hook fires.
- A sync pass that fails part way keeps what it already changed, so the next successful pass reports it, and a first sync retried after such a failure does not count its own earlier writes as contents the target held.

**On changes**

- After the first change, the hook waits `hook_debounce_ms` (`CICADA_HOOK_DEBOUNCE_MS`, default `1000`) for the other mounts it selects to catch up, restarting the wait with every further change and giving up waiting after five times that, then runs once.
- A hook never runs concurrently with itself. A change arriving during a hook run waits for that run to finish, then triggers the hook again.
- A failed run is retried with backoff unless a newer change arrived in the meantime.
- A run is cut off at a bound above its own timeout, and a `docker=` run at the bound of each of its requests (one restart per container a label matches).

**Core's catch-all event type**

- These events reach a device only when a write grants or revokes one of the filesystems or environments its mounts declare: a policy write, or an environment or filesystem create, rename, reparent or restore that moves a group's [implied access](./access-control.md#implied-access). A write that leaves what the device's mounts are served unchanged does not trigger it.
- When a database error keeps Core from telling what a write changed, Core logs a warning and sends the catch-all anyway, to the device in question for a policy write and to every device for a node write, so every FUSE hook fires.
- Core does not exclude the originating device from its events, so a hook on a writable FUSE mount fires on the application's own writes, and Periphery warns about that at startup.

**Shutdown and logging**

- On shutdown, Periphery drops every wave still waiting and every retry still scheduled: the mounts are clearing their contents, and restarting an application into cleared secrets would help no one. A run already in flight gets five seconds to finish, then is abandoned with a warning.
- Every run is logged as `[HOOK]`, and traced as a `HookRun` span when tracing is configured.

</details>

### Hook spec syntax

A spec starts with the **mounts** it applies to, `,`-separated, then `|`-separated `key=value` parameters, exactly one of which names the action. Values may not contain `|`, and through `CICADA_HOOKS` not `;` either, so a header holding one goes in the config file. Periphery reports a hook whose mounts match none of the configured ones at startup, and it never runs.

| Selector              | Matches                                                                                                                              |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `app1`                | The filesystem mount named `app1`.                                                                                                   |
| `app+prod`            | The environment mount merging `app` and `prod`, its environments joined with `+`. A single environment is just its path, `app/prod`. |
| `/custom/app2`        | The mount at that absolute mountpoint.                                                                                               |
| `netbird/config.yaml` | A path relative to `default_mount_root`, including single files.                                                                     |
| `*`                   | Every mount.                                                                                                                         |

Two parameters apply to every action:

| Parameter   | Default                        | Meaning                                                                                                                                                                                                                                                                                                                                 |
| ----------- | ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `debounce=` | `hook_debounce_ms` (`1000` ms) | How long after a change the hook waits for further changes before running, so an application with several mounts restarts once per change wave. Capped at five times this value under constant churn. A duration: `500ms`, `2s`, `1m`; a bare number is seconds (`debounce=2` is two seconds, unlike `hook_debounce_ms`). At most `1h`. |
| `retries=`  | `3`                            | How often a failed run is retried, with backoff (1s, 2s, 4s, ...). A newer change cancels the retries and runs afresh.                                                                                                                                                                                                                  |

### `docker=`: restart or signal a container

`docker=<name>` restarts the container through the Docker Engine API, and `docker=label:<key>=<value>` every running container carrying that label, one after another (a rolling restart). The API is reached at `docker_host` (`CICADA_DOCKER_HOST`, in `DOCKER_HOST` syntax), or the spec's own `host=`.

| Parameter                             | Default                                                                          | Meaning                                                                                                                                                                                                                                                    |
| ------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `label:<key>=<value>` (as the target) |                                                                                  | Every running container carrying that label; `label:<key>` matches any value.                                                                                                                                                                              |
| `signal=`                             | none (restart)                                                                   | Send this signal instead of restarting (`docker kill -s`), for applications that reload on one: `signal=HUP`.                                                                                                                                              |
| `timeout=` / `t=`                     | the container's own stop timeout (compose's `stop_grace_period`, 10s when unset) | How long a restart waits for the container to stop before killing it. Whole seconds: `45`, `45s`, `2m`.                                                                                                                                                    |
| `all=`                                | `false`                                                                          | Let a label match stopped containers too, which a restart starts.                                                                                                                                                                                          |
| `host=`                               | `docker_host` (`unix:///var/run/docker.sock`)                                    | Where the Docker API is, in `DOCKER_HOST` syntax. The daemon takes no credentials, so any in a `tcp://` or `http(s)://` host are dropped with a warning (a proxy asking for Basic authentication is not supported), and the startup config log hides them. |

There are two postures for reaching the API.

**The socket itself** is the default (`unix:///var/run/docker.sock`): bind it into the Periphery container. Anything that can talk to the socket can start a privileged container with the host filesystem mounted, so this makes Periphery root on the host. Podman's compatible socket (`/run/podman/podman.sock`) and rootless Docker's (`$XDG_RUNTIME_DIR/docker.sock`) work the same way.

```yaml title="compose.yaml"
services:
  cicada-periphery:
    image: ghcr.io/moghtech/cicada-periphery:0
    init: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    environment:
      CICADA_HOOKS: "app+prod|docker=app"
```

**A socket proxy** narrows that. With [tecnativa/docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy), `POST=1` and `ALLOW_RESTARTS=1` permit exactly stop, restart and kill of a container by name, and nothing else. `label:` targeting additionally needs `CONTAINERS=1`, which opens the container list but also inspect (every container's environment variables), create and exec, a real step up from name targeting. Periphery logs a `403` from the proxy with the variable it needs.

```yaml title="compose.yaml"
services:
  docker-socket-proxy:
    image: tecnativa/docker-socket-proxy
    environment:
      POST: 1
      ALLOW_RESTARTS: 1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  cicada-periphery:
    image: ghcr.io/moghtech/cicada-periphery:0
    init: true
    environment:
      CICADA_DOCKER_HOST: tcp://docker-socket-proxy:2375
      CICADA_HOOKS: "app+prod|docker=app"
```

Two things about the container side:

- Compose's `env_file:` is read when the container is _created_, so a restart never picks up a changed env file. Bind mount the file into the container and have the application read it (a `.env` loader, `*_FILE` variables pointing at a [secret directory](#secret-directory-mounts), or the [loader](./application-loader.md)), and a restart is enough; a container that must be recreated is an `exec=docker compose up -d app` on a host with the CLI.
- A signal reaches the container's PID 1, and an application running as PID 1 ignores a signal it has no handler for, so `signal=HUP` only helps applications that handle it. With `init: true` the application is not PID 1 and default actions apply: `HUP` then terminates an application without a handler, and the restart policy brings it back. When in doubt, restart.

<details>
<summary>Docker request timeouts, and which answers are retried</summary>

A restart request answers once the container is back up, so Periphery waits for it up to that stop timeout plus 30s, or up to 5 minutes without `timeout=`; every other Docker request gets 30s.

| Docker answers                                                              | Outcome                |
| --------------------------------------------------------------------------- | ---------------------- |
| `409` (not running), `404` (no such container), `403` (denied by the proxy) | Logged, not retried.   |
| A daemon error, or an unreachable API                                       | Retried, with backoff. |

</details>

### `rollout=`: restart a Kubernetes workload

`rollout=<kind>/<name>` restarts a Deployment, StatefulSet or DaemonSet the way `kubectl rollout restart` does, through the cluster's API: a patch stamping the pod template's `kubectl.kubernetes.io/restartedAt` annotation, on which the workload rolls its pods into the new contents. A bare name is a deployment. The API is reached as [Kubernetes Secret mounts](#kubernetes-secret-mounts) reach it, with the pod's own token, CA and namespace unless the `kubernetes_*` config fields say otherwise, and the service account needs `patch` on the workload.

```toml title="periphery.config.toml"
hooks = [
  "app/prod|rollout=deployment/app",                # the Deployment reading the Secret or volume, in the pod's namespace
  "app/prod|rollout=statefulset/db|namespace=data", # one elsewhere
]
```

| Parameter    | Default                                    | Meaning                                                 |
| ------------ | ------------------------------------------ | ------------------------------------------------------- |
| `namespace=` | `kubernetes_namespace`, else the pod's own | Where the workload is.                                  |
| `timeout=`   | `10s`                                      | For the patch request, a duration like the `http=` one. |

- A `2xx` is done; a `409`, `408` or `429`, a `5xx`, a connection failure and a timeout are retried; any other refusal (a workload that does not exist, a permission the service account lacks) is logged and not retried.
- A paused Deployment and a workload with `updateStrategy: OnDelete` take the patch and roll nothing, as `kubectl` warns.
- A sidecar Periphery is recreated by the rollout it triggered, which does not loop: its fresh mounts hold nothing yet, and the [first-sync rule](#when-hooks-run) keeps it quiet. A Periphery syncing a Secret the workload reads is not part of the workload, and runs on.

### `http=`: a webhook

`http=<url>` sends a request, `POST` unless `method=` says otherwise: prometheus' and alertmanager's `/-/reload` (with `--web.enable-lifecycle`), any reload endpoint or webhook. `http=file:<path>` reads the url from a file instead (see [below](#webhook-urls-holding-a-token)).

| Parameter       | Default | Meaning                                                                                                                                                          |
| --------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `method=`       | `POST`  | The request method.                                                                                                                                              |
| `header=`       | none    | `header=Name: value`, repeatable.                                                                                                                                |
| `bearer=`       | none    | An `Authorization: Bearer` header.                                                                                                                               |
| `body=`         | none    | The request body. `{{now}}` (RFC 3339, UTC), `{{mounts}}`, `{{mountpoints}}`, `{{environments}}` and `{{trigger}}` are replaced, literally (nothing is escaped). |
| `content_type=` | none    | The `Content-Type` header.                                                                                                                                       |
| `timeout=`      | `10s`   | For the whole request. A duration: `500ms`, `10s`, `1m`; a bare number is seconds.                                                                               |
| `insecure=`     | `false` | Skip TLS verification.                                                                                                                                           |
| `ca=`           | none    | A PEM bundle of extra root certificates to trust.                                                                                                                |
| `unix=`         | none    | Send over this unix socket instead of TCP (the url's host is then ignored).                                                                                      |

- A `bearer=` or header value of `file:<path>` is read from the file each time the hook fires, so a rotated token (a Kubernetes projected service account token) is always current.
- The startup config log and every hook log line redact `bearer=` and `header=` values and the url's credentials and query (a docker `host=` and `docker_host` too), while `body=` and the url's path stay visible.

A Kubernetes rollout restart has its own action, [`rollout=`](#rollout-restart-a-kubernetes-workload), which sends this patch with the pod's own token and CA.

<details>
<summary>Redirects, retried statuses and url passwords</summary>

- Redirects are not followed, so a `303` that would turn the POST into a GET is reported instead.
- A `2xx` is done; a `408` or `429`, a `5xx`, a connection failure and a timeout are retried; any other status is logged and not retried.
- Percent-encode `/`, `?`, `#` and `@` in a url password (`%2F`, `%3F`, `%23`, `%40`): unencoded, they end the url's host part early, the url is refused or misread, and the log shows less of it to be safe.

</details>

#### Webhook urls holding a token

A literal url's path is logged verbatim, and exported in the `HookRun` span when tracing is configured. Some webhooks carry their token in the path: Slack's `/services/T…/B…/<token>`, Discord's `/api/webhooks/<id>/<token>`, a Portainer stack webhook's id. Such a url belongs in a file, given as `http=file:<path>`, so the startup config log, every hook log line, error and span show only the file's path.

- The url is read from the file each time the hook fires, so a rotated url is picked up.
- A file that is missing or empty at startup only warns, since it may be a secret one of Periphery's own mounts writes after the hooks are parsed. The hook's runs then fail (each retried up to `retries=` times, like any failed run) until it holds a url.
- A url file inside a mount (or the mount root) cannot be combined with `bearer=`, `header=` or `unix=`: the hook is refused at startup. Its url is whatever that filesystem's writers put there, so a local credential would go wherever they point it; `body=` does go there, so keep secrets out of it.

Keeping the url in Cicada itself, as a secret of a [secret directory](#secret-directory-mounts) mount:

```toml title="periphery.config.toml"
environments = ["hooks|kind=dir"] # /run/cicada/hooks/SLACK_WEBHOOK_URL
hooks = [
  'app+prod|http=file:/run/cicada/hooks/SLACK_WEBHOOK_URL|content_type=application/json|body={"text":"{{mounts}} changed"}',
]
```

<details>
<summary>Url file checks at startup, and which files are read</summary>

- The file is read at startup too, and a bad url in it (not http or https, or credentials next to `bearer=` or an `Authorization` header) refuses the hook.
- Each `file:` value is read only as a small regular file (at most 64 KiB, never a FIFO); a symlink on the operator's path is followed.

</details>

### `exec=`: a command

`exec=<command line>` runs the command, split like a shell would (quotes and escapes honored) but without one, so nothing is expanded, and kills its whole process group (a shell's children included) when it has not exited after `timeout=` (default `60s`, a duration like the `http=` one). It covers what the other actions do not: `systemctl reload nginx` on a bare host, `docker compose up -d app` where a container must be recreated.

| The command gets           | Value                                                                                        |
| -------------------------- | -------------------------------------------------------------------------------------------- |
| `CICADA_HOOK_MOUNTS`       | The changed mounts' names, comma separated.                                                  |
| `CICADA_HOOK_MOUNTPOINTS`  | Their mountpoints.                                                                           |
| `CICADA_HOOK_ENVIRONMENTS` | Every environment they use.                                                                  |
| `CICADA_HOOK_TRIGGER`      | `sync`, or `event` for a FUSE mount.                                                         |
| Everything else            | Periphery's environment minus every `CICADA_*` variable (Periphery's own can hold its keys). |

- Its output is logged, and a non-zero exit is retried.
- The command line itself and the command's output are logged verbatim, so keep credentials out of them: a token belongs in a file the command reads, not in an argument.
- The Periphery images carry no docker or kubectl CLI, so `exec=` is for a Periphery on the host or in a custom image.
- Run a Periphery container with `init: true`, as the compose file does.

<details>
<summary>Background processes, and why `init: true`</summary>

- The run ends when the command exits: a process it starts in the background (`app &`) is not waited for, nor killed, and what it writes to the inherited output is drained and dropped. Such a process still shares the hook's process group and output pipes, which end with Periphery, so a long-lived one should detach properly (`setsid`, output redirected to a file) or, better, be run by a service manager the hook tells to restart it.
- A process the command leaves behind passes to the container's PID 1 once the command exits, and the init reaps it when it ends, where Periphery as PID 1 would leave it a zombie.

</details>

### `kill=`: a signal in a shared PID namespace

`kill=<signal>` (`HUP`, `USR1`, `TERM`, or a number) signals a process Periphery shares a PID namespace with: a Kubernetes pod with `shareProcessNamespace: true` (where the pause container is PID 1, so the application is not), or a compose service with `pid: "service:app"`. The process is named by exactly one of `pid=`, `pidfile=` or `comm=`.

| Parameter  | How the target is found                                                                                                                                                                                                                                                                                                                                                                   |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pid=`     | That pid, signaled as given.                                                                                                                                                                                                                                                                                                                                                              |
| `pidfile=` | The file is read when the hook fires and its pid signaled as given; an unreadable file means the application is not running, and nothing is done. It must be a regular file (a symlink at its name is refused), and the process must run as the pidfile's owner or as a `uid=` of the hook's mounts, or it is not signaled: whoever can write the file can only name their own processes. |
| `comm=`    | Every process with that command name whose parent is not named the same, so `comm=nginx` signals the master and not each worker. Signals go through a pidfd with a start-time check, so a pid recycled between the scan and the send is never hit.                                                                                                                                        |

- Periphery and its own children are never targets, and neither is PID 1: `pid=1` is refused, and a pidfile holding 1 (or Periphery's pid) is skipped with a warning.
- Periphery needs the same uid as the process, or `CAP_KILL`.
- A signal sent from inside the namespace to its PID 1 is ignored unless the process handles it (that even holds for `KILL`), so target something other than PID 1, or give the container `init: true`.
