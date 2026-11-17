# Mounting on Devices

The Periphery agent delivers [environments](../environments.md) and [filesystems](../filesystems.md) to a device as **mounts**. An [environment mount](#environment-mounts) writes the secrets of one or more environments to either a `.env` file, a directory of secret files, or as a Kubernetes Secret. A [filesystem mount](#filesystem-mounts) delivers a filesystem's files to either a tmpfs, a FUSE mount, or a Kubernetes Secret / ConfigMap. Mounts are declared in the Periphery config through [mount specs](#common-spec-parameters).

```toml title="periphery.config.toml"
default_mount_root = "/run/cicada"
environments = [
  "app/prod",                                  # app/prod's secrets (app's included) as the file /run/cicada/app/prod/.env
  "grafana|kind=dir|uid=472",                  # one file per secret under /run/cicada/grafana/, owned by the grafana user
]
filesystems = [
  "app1|env=app/prod",                         # the filesystem app1 on a tmpfs at /run/cicada/app1, interpolated with app/prod's secrets
  "netbird|remote=conf/config.yaml|uid=1000",  # a single file of netbird at /run/cicada/netbird/config.yaml, owned by uid 1000
]
```

When passing specs through the environment, separate them with `;` or newlines.

```bash
CICADA_ENVIRONMENTS="app/prod; grafana|kind=dir|uid=472"
CICADA_FILESYSTEMS="app1|env=app/prod; netbird|remote=conf/config.yaml|uid=1000"
```

:::tip
If the application reading the files runs as a non-root user, make sure to set a matching `uid=` in the mount specs. Otherwise this user won't have permission to read the files. See [Local file permissions](#local-file-permissions) for more information.
:::

## Common spec parameters

A mount spec begins with **the source to mount**. For filesystems, this is just the filesystem name. For environments, multiple can be [combined](../environments.md#combining-environments) with `+` (eg. `shared+app/prod`). The source is then followed by `|`-separated `key=value` parameters in any order. Parameters with fixed choices (eg. `kind=tmpfs`, `transport=HTTP`) match case-insensitively.

The following parameters are the same on an environment and a filesystem mount. Each variant also has additional parameters, listed under [Environment mounts](#environment-mounts) and [Filesystem mounts](#filesystem-mounts).

| Parameter    | Aliases     | Default                          | Meaning                                                                                                                                                                   |
| ------------ | ----------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `uid=`       |             | periphery user                   | Owner uid of the delivered files. By default no user besides the owner (and root) can read them (see [Local file permissions](#local-file-permissions)).                  |
| `gid=`       |             | same as `uid`                    | Owner gid of the delivered files.                                                                                                                                         |
| `sync=`      | `interval=` | `default_sync_interval` (`300s`) | Configures the backup reconcile interval. Changes normally arrive in realtime, pushed over the websocket, so this is a maximum staleness bound (see [Syncing](#syncing)). |
| `transport=` |             | `default_transport` (`ws`)       | `ws` or `http`. See [Device connection](../setup/connect-devices.mdx#device-connection).                                                                                  |
| `clear=`     |             | `true`                           | Clear the delivered file contents on Periphery shutdown. The contents are cleared by truncation. `clear=false` keeps the contents available across restarts.              |

:::warning
When running Periphery inside a container, mounts can only reach the host (and other containers) if they are inside a bind-mounted directory (default: `/run/cicada:/run/cicada`). Ensure that a custom `default_mount_root` (and any additional absolute paths) still end up inside a bind mounted directory. Otherwise, they won't make it to the host or be usable by other containers.
:::

## Environment mounts

An environment mount syncs the secrets of one or more [environments](../environments.md). They can be written in multiple ways, as required by the consuming application:

| Kind                 | Written as                                                       |
| -------------------- | ---------------------------------------------------------------- |
| `kind=env` (default) | A single [`.env` file](#environment-file-mounts)                 |
| `kind=dir`           | A directory with [one file per secret](#secret-directory-mounts) |
| `kind=kubernetes`    | A [Kubernetes Secret](#kubernetes-secret-mounts)                 |

They are declared in the `environments` config field, or `CICADA_ENVIRONMENTS`:

```toml title="periphery.config.toml"
environments = [
  "app/prod",                 # app/prod's secrets (app's included) as the file /run/cicada/app/prod/.env
  "env2,env3|local=app2.env", # env2 and env3 merged, env3 winning collisions, at /run/cicada/app2.env
  "db|kind=dir|uid=999",      # one file per secret under /run/cicada/db/, owned by uid 999
  "api|kind=kubernetes",      # the Kubernetes Secret 'api' in the pod's own namespace
]
```

### Environment spec parameters

On top of the [common parameters](#common-spec-parameters), environment mounts accept:

| Parameter | Aliases   | Default  | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| --------- | --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kind=`   | `format=` | `env`    | The delivered layout. `env` for a single `.env` file, `dir` for a [secret directory](#secret-directory-mounts), or `kubernetes` / `k8s` for a [Kubernetes Secret](#kubernetes-secret-mounts).                                                                                                                                                                                                                                                              |
| `local=`  | `mount=`  | per kind | `env`: the `.env` file to write, by default `$default_mount_root/<path>/.env`.<br />`dir`: the directory to fill, by default `$default_mount_root/<path>/`.<br />`kubernetes`: refused.<br />Given as absolute path, or relative to `$default_mount_root`. When several environments are combined, the default mount is their paths joined by `-` (`shared+app2/prod` → `shared-app2-prod`), so its better to specify something simpler like `mount=app2`. |
| `mode=`   | `perm=`   | `0400`   | Octal mode of the file(s), e.g. `0444` for docker-secrets style files. The default lets only the owner read, since an environment mount never syncs an edit back (see [Local file permissions](#local-file-permissions)).                                                                                                                                                                                                                                  |

#### Additional notes

- Entries resolved through [secret mappings](../environments.md#external-secret-providers) are included.
- The device must have [read access](../access-control/index.md) to every listed environment.
- An integrated application can load typesafe environments directly through the [loader](./application-loader.md).
- Changes are pushed over the websocket and new values generally land within a second, triggering any configured [change hooks](#change-hooks).
- Make sure to keep the mount under a tmpfs. Periphery warns when it isn't, since the secrets would land on persistent storage.

### Environment file mounts

The default `kind=env` writes one **`.env` file** for the mount. This file can be mounted into containers and loaded by entrypoint scripts, or by applications themselves which support the common `dotenv` file syntax. It can also be used with Docker Compose's `env_file:` service option, but be aware that the variables become clearly visible by anyone that can inspect the container when passed this way.

```toml title="periphery.config.toml"
environments = [
  "app/prod",                 # app/prod's secrets at /run/cicada/app/prod/.env
  "env1|local=app1.env",      # env1's secrets at /run/cicada/app1.env
  "env2,env3|local=app2.env", # env2 and env3 merged at /run/cicada/app2.env
  "env4|uid=1000|sync=30",    # /run/cicada/env4/.env owned by 1000:1000, re-fetched every 30s
]
```

#### Additional notes

- Secret descriptions become `#` comments above their entries.
- A value containing `$` is written single quoted (`DB_PASSWORD='pa$$word'`) when it holds no `'` and no line break. Compose's `env_file:`, systemd, and many `dotenv` libraries read a single quoted value literally, where compose and the dotenv libraries that expand variables would again substitute `$word` if it was unquoted or double quoted.
- Cicada writes some line break characters (for example U+2028) as a `\uXXXX` escape in a double quoted value. A parser which splits lines on these characters then does not read the rest of the value as another entry. Cicada's own readers give back the character, and other dotenv parsers read the escape text.
- Once created, the file is rewritten in place through the same inode, so a bind mount of it into a container keeps seeing updates. A reader may briefly see the file truncated during a rewrite.

### Secret directory mounts

`kind=dir` writes the full secret set as a **directory with one file per secret**. Each file is named after the secret and holds its value exactly. This is the same layout that docker secrets (`/run/secrets/<name>`) and Kubernetes secret volumes use, and is likewise compatible with applications which support those solutions by reading secrets from files (eg. `*_FILE` env vars, `POSTGRES_PASSWORD_FILE=/run/cicada/app/POSTGRES_PASSWORD`).

```toml title="periphery.config.toml"
environments = [
  "app|kind=dir",                              # /run/cicada/app/<SECRET_NAME>, one file per secret
  "app/prod|kind=dir|local=/run/secrets",      # app/prod (app's secrets included) at docker's default path
  "app|kind=dir|local=app|uid=1000|mode=0444", # readable by anyone (docker-secrets style), owned by 1000
]
```

#### Additional notes

- Every sync brings the directory to exactly the current secrets. Removed secrets have their files deleted, as are stale entries of another kind (directories, symlinks).
- Files are rewritten in place through their inode, so a container bind mounting one file (`-v /run/cicada/app/DB_PASSWORD:/run/secrets/db_password:ro`) keeps seeing updates. Usually it is better to mount the whole directory anyways if there are multiple secrets.
- A rotation touching several secrets is not atomic across files, so a reader can briefly see one updated and another not.
- Secret names are written with each `/` replaced by `_`, so a Vault-style name `app/db` lands at `app_db`. The names `.` and `..` become `_` and `__`. If this new name collides with another secret, it is skipped with a warning.
- Any secret name longer than 255 bytes is skipped, as this is the maximum length of file names.
- The directory is `0500`, opened to `0550` / `0555` when `mode=` (which applies to the files) lets the group / other users read. Periphery lifts its own write bit on it only while it adds or removes a file.
- On shutdown the files are truncated in place with `clear=true` (the default).

:::info
Since the directory is emptied of anything that is not a current secret, an absolute `local=` outside `default_mount_root` is refused at startup if it already holds any subdirectories or symlinks, as the path most likely belongs to something else. Point it at an empty directory, or one only containing a previous run's secret files.
:::

### Kubernetes Secret mounts

`kind=kubernetes` writes the full secret set into a Kubernetes **`Secret` object** through the cluster API, with one key per secret. Pods consume these as usual, using `envFrom`, `valueFrom.secretKeyRef`, or a volume.

A single Periphery Deployment can serve the entire cluster. Example manifests are available on the [Kubernetes page](./kubernetes.md#periphery-writing-secrets-and-configmaps).

1. [**Create a service account**](./kubernetes.md#1-create-the-service-account-and-role) for Periphery, with a Role allowing it to manage the Secrets of one namespace, or a ClusterRole for every namespace.
2. [**Create an onboarding key**](./kubernetes.md#2-create-the-onboarding-key-and-grants) bound to the cluster's [trusted issuer](../setup/authentication.mdx#trusted-issuers). This allows the pod to onboard with its service account token. Periphery must have a read grant on all the mounted environments, so make sure to add the necessary groups to the onboarding key.
3. [**Create the Periphery Deployment**](./kubernetes.md#3-create-the-periphery-deployment), with mount specs naming the environments to write, and [`rollout=` hooks](#rollout-restart-a-kubernetes-workload) naming which workload(s) to restart for each mount.

From then on, changes arrive over the websocket and land in the Secret within a second, and the hook restarts the relevant pods.

```toml title="periphery.config.toml"
environments = [
  "app/prod|kind=kubernetes",                           # the Secret app-prod, named after the environment, in the pod's own namespace
  "db/prod|kind=kubernetes|secret=db|namespace=data",   # the Secret db in the namespace data
  "auth|kind=k8s|secret_type=kubernetes.io/basic-auth", # a typed Secret, from an environment holding username and password
]
hooks = [
  "app/prod|rollout=deployment/app",               # roll the app when the app-prod Secret changes
  "db/prod|rollout=statefulset/db|namespace=data", # roll the database when the db Secret changes, leaving the app running
]
```

On top of the [environment spec parameters](#environment-spec-parameters), environment kubernetes mounts accept:

| Parameter      | Aliases | Default                                                                                         | Meaning                                                                                                                                                                                                                                                                                                                                                                       |
| -------------- | ------- | ----------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `secret=`      | `name=` | Environment name (`app/prod` → `app-prod`)                                                      | The Secret's name. Must be a valid lowercase DNS subdomain name.                                                                                                                                                                                                                                                                                                              |
| `namespace=`   | `ns=`   | [`kubernetes_namespace`](./kubernetes.md#3-create-the-periphery-deployment), else the pod's own | Where the Secret lives. It has to exist: the mount creates the Secret, never the namespace.                                                                                                                                                                                                                                                                                   |
| `secret_type=` |         | `Opaque`                                                                                        | The Secret's `type`, which Kubernetes never lets change afterwards. A typed Secret has required keys: `kubernetes.io/basic-auth` needs `username` or `password`, `kubernetes.io/tls` needs `tls.crt` and `tls.key`, `kubernetes.io/dockerconfigjson` needs `.dockerconfigjson`, so name the secrets accordingly, or the API refuses the write, logged and retried every sync. |

#### Additional notes

- `local=` is refused, and `uid=`, `gid=`, `mode=`, and `clear=` are ignored
- The Kubernetes Secret is labeled `app.kubernetes.io/managed-by=cicada-periphery` and annotated with its environments. A Secret that exists without the label belongs to something else and is never rewritten.
- Key names are taken from the environment secret names. Each character that is not a letter, a digit, `-`, `_` or `.` is replaced by `_`, so a Vault-style name `app/db` lands at `app_db`. The names `.` and `..` become `_` and `__`. If this new name collides with another key, it is skipped with a warning.
- On Periphery shutdown, the Secret is left in place in the cluster secret store. This is unlike the `tmpfs` options, which clear the files on shutdown. If the Secret _was_ cleared on every restart, it would turn routine operations that happen to restart Periphery (like moving it to another node) into a potential outage for applications reading the Secret.

## Filesystem mounts

A filesystem mount syncs the files of a [filesystem](../filesystems.md), with their templates interpolated with the environments named by `env=` (see [Templates](../templates.md)). They are delivered as required by the consuming application:

| Kind                   | Written as                                                                          |
| ---------------------- | ----------------------------------------------------------------------------------- |
| `kind=tmpfs` (default) | A directory on a RAM-backed [tmpfs](#tmpfs-mounts), for bind mounts into containers |
| `kind=kubernetes`      | A [Kubernetes Secret or ConfigMap](#kubernetes-mounts), with one key per file       |
| `kind=fuse`            | A [FUSE filesystem](#fuse-mounts) connected directly to the Cicada Core API         |

They are declared in the `filesystems` config field, or `CICADA_FILESYSTEMS`:

```toml title="periphery.config.toml"
filesystems = [
  "app1",                                      # tmpfs mount at /run/cicada/app1
  "app2|local=/custom/app2|uid=1000|rw=true",  # custom mountpoint, owned by uid 1000, writable
  "app4|env=app/prod",                         # interpolate secrets from 'app/prod' (and 'app', which it inherits)
  "netbird|remote=conf/config.yaml",           # deliver a single file from the filesystem
  "app-config|kind=kubernetes|env=app/prod",   # the files at the root of app-config as the Secret app-config in the pod's namespace
]
```

### Filesystem spec parameters

On top of the [common parameters](#common-spec-parameters), filesystem mounts accept:

| Parameter       | Aliases                     | Default                     | Meaning                                                                                                                                                                                                                                                                                      |
| --------------- | --------------------------- | --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kind=`         | `type=`                     | `tmpfs`                     | How the files are delivered. `tmpfs`, `fuse`, or `kubernetes` for a [Kubernetes Secret or ConfigMap](#kubernetes-mounts).                                                                                                                                                                    |
| `local=`        | `mount=`                    | `$default_mount_root/$name` | The local mountpoint. Given as absolute path, or relative to `$default_mount_root/$name`. When a `remote=` is given, its last component is appended by default, so `netbird\|remote=conf/config.yaml` delivers to `$default_mount_root/netbird/config.yaml`. Refused with `kind=kubernetes`. |
| `remote=`       | `path=`, `folder=`, `file=` | the filesystem root folder  | Deliver only this path inside the Cicada filesystem. Can specify a folder or a single file. See [Single writer, many readers](../access-control/index.md#single-writer-many-readers).                                                                                                        |
| `env=`          | `envs=`, `environments=`    | none                        | Environments to interpolate in order, with later ones winning. Separate multiple with `,` or `+`. See [Combining environments](../environments.md#combining-environments)                                                                                                                    |
| `rw=`           |                             | `false`                     | Make the mount writable. With `kind=tmpfs`, Periphery watches for local changes and syncs them back to Cicada in realtime. With `kind=fuse`, the kernel mount is read-write and writes go straight to the Cicada API. Only accepts UTF-8 text                                                |
| `interpolated=` |                             | `!rw`                       | Deliver interpolated contents or raw templates                                                                                                                                                                                                                                               |
| `allow=`        |                             | none                        | `kind=fuse` only. Extra uids granted access, separated with `,` or `+`, and read-only unless suffixed `:rw` (e.g. `allow=1001:rw,1002`).                                                                                                                                                     |

### Tmpfs mounts

By default the filesystem syncs into a **RAM-backed tmpfs**, so secrets and config exist only in memory, and a bind mount of the directory carries them into a container (see [Delivering to containers](#delivering-to-containers)).

```toml title="periphery.config.toml"
filesystems = [
  "app1",                              # the whole filesystem at /run/cicada/app1
  "app2|env=app/prod|uid=1000",        # interpolated with app/prod's secrets, owned by uid 1000
  "netbird|remote=conf/config.yaml",   # one file, at /run/cicada/netbird/config.yaml
  "grafana|remote=dashboards|uid=472", # one folder, at /run/cicada/grafana/dashboards, owned by the grafana user
  "prometheus|local=/run/prometheus",  # a custom mountpoint; /run is a tmpfs already, so no privileges are needed
  "site|clear=false|sync=30",          # contents kept across Periphery restarts, reconciled every 30s
  "notes|rw=true",                     # writable, local edits sync back to Cicada
]
```

- A mountpoint already on a tmpfs is used as-is with no special privileges. The default mount root `/run/cicada` sits under `/run`, a tmpfs on any systemd distro, so the default setup needs no extra capabilities.
- Otherwise, Periphery mounts a new tmpfs at the mountpoint itself. This requires root, `CAP_SYS_ADMIN`, and `:rshared` / `mountPropagation: Bidirectional` on the host bind mount.
- Single-file delivery (when `remote=` names a file) requires the mountpoint to already be under an existing tmpfs.
- Nothing nested deeper than 256 folders is synced in either direction. Periphery warns and leaves it out.

#### Writable mounts

With `rw=true`, Periphery watches the files for local changes and pushes them back to Cicada in realtime, turning the mount into an editing surface.

- Mounts files are watched with `inotify`, so an edit triggers a sync immediately and reaches Cicada within a second. The backup sync is also able to reconcile local changes if the files cannot be watched due to `inotify` limits.
- If a file changed both locally and in Cicada between syncs, Cicada wins. Local changes will be overwritten by the remote on the next sync.
- Writable mounts always operate on raw templates, so `rw=true` cannot be combined with `interpolated=true`. Doing so would sync back the resolved files, replacing the templating with raw secrets inline.
- A file whose contents are not UTF-8 text (a database or other compiled file) cannot be stored in Cicada. These files are skipped with a warning and stay local, and the rest of the mount keeps syncing.
- Files which are larger than a transport can carry are also skipped (~64 MiB for websocket, ~2 MiB for http).
- A file replaced by a folder (or the reverse) is not pushed. Cicada's version ends up restored.
- Editor scratch files (`*~`, `*.swp`, `*.swx`, `.#*`) are not synced in a writable mount. A file in Cicada that does have such a name is not delivered to a write mount either. A read-only mount delivers it normally.
- A local file with a name that Cicada does not accept (`*`, or spaces at the start or the end) is not pushed, and a warning is logged by Periphery.

### Kubernetes mounts

`kind=kubernetes` on a filesystem mount writes the files into a Kubernetes **Secret** or **ConfigMap** through the cluster API. Pods then consume the objects as normal, and a [`rollout=` hook](#rollout-restart-a-kubernetes-workload) rolls them when the files change. The API and the service account are the same as for [Kubernetes Secret mounts](#kubernetes-secret-mounts), with example manifests available on the [Kubernetes page](./kubernetes.md#periphery-writing-secrets-and-configmaps).

```toml title="periphery.config.toml"
filesystems = [
  "app-config|kind=kubernetes|configmap=app-config|env=app/prod",            # every file at the root of app-config as the ConfigMap app-config
  "app-config|kind=kubernetes|secret=app-certs|remote=certs|namespace=apps", # the files of its certs folder as the Secret apps/app-certs
  "app-config|kind=kubernetes|remote=nginx.conf",                            # one file, as the Secret app-config in the pod's namespace
]
hooks = ["app-config|rollout=deployment/app"]
```

On top of the [filesystem spec parameters](#filesystem-spec-parameters), filesystem kubernetes mounts accept:

| Parameter                | Aliases                     | Default                                                                            | Meaning                                                                                                                                                                                                                                                                |
| ------------------------ | --------------------------- | ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `secret=` / `configmap=` |                             | a Secret named after the filesystem                                                | The type and name of object written. Only define one of them. A **ConfigMap** holds the files as plain text in etcd, while a **Secret** is base64 encoded under the cluster's Secret handling. If none is provided, it defaults to a Secret named after the filesystem |
| `namespace=`             | `ns=`                       | `kubernetes_namespace` (Periphery config), falling back to the pod's own namespace | The namespace the object is created under. It has to already exist.                                                                                                                                                                                                    |
| `remote=`                | `path=`, `folder=`, `file=` | the filesystem root                                                                | A path to a specific folder or file inside the Cicada filesystem. A path that does not exist fails the sync. The object keeps what it holds from its last sync until the path is back or the spec changes.                                                             |
| `secret_type=`           |                             | `Opaque`                                                                           | A Secret's `type`, with the [required keys](#kubernetes-secret-mounts) a typed Secret has.                                                                                                                                                                             |

- `local=` and `rw=` are refused, and `uid=`, `gid=`, `allow=`, and `clear=` are ignored.
- A key is a file name made of alphanumerics, `-`, `_`, and `.`. A file with an incompatible name is skipped with a warning.
- A folder below the path cannot be carried by a flat object and is skipped with a warning. Mount it as an object of its own with `remote=`.
- An object holds 1 MiB at most. A sync which would fail by exceeding this limit is cancelled.

### FUSE mounts

`kind=fuse` routes filesystem operations directly to the Cicada API over [FUSE](https://www.kernel.org/doc/html/next/filesystems/fuse.html). Apart from a short caching period, every read of a file becomes an API request to Cicada Core through the Periphery FUSE driver. With `rw=true`, writes also go straight to Cicada, with one request per chunk as the kernel hands it to the FUSE driver. FUSE mounts are served by Periphery running as a [binary on the host](../setup/connect-devices.mdx#fuse-mounts), not from the container images.

:::note
FUSE mode is not recommended to use with any container mounts due to node stability. For example, Periphery restarts recreate the FUSE filesystem, breaking any active container mounts. The application inside then fails to read anything over the mount paths until its container is also recreated.
:::

## Local file permissions

By default, a mount is readable only by its owner and root, and carries no write bits unless it is writable. On a read-only tmpfs mount (the default), the mount directory and every folder without a `perm` set will get `0500` and files `0400`, while with `rw=true` they get `0700` and `0600`. The owner is the Periphery user, or `uid=` / `gid=` when set on a mount. If a consuming application runs as a specific user, it should usually be set as the `uid`.

```toml title="periphery.config.toml"
filesystems = [
  "prometheus|uid=65534",  # for the prometheus image's user, nobody
]
```

## Delivering to containers

Mounts on `tmpfs` are just files in a directory, and can be delivered to containers through bind mounts.

```yaml title="compose.yaml"
services:
  app:
    image: your-org/app
    volumes:
      - /run/cicada/app1/config.yaml:/etc/app/config.yaml:ro
```

- Because the tmpfs survives Periphery restarts, the container's view of the file stays stable.
- The Periphery images ship a healthcheck that reports healthy once **every** configured mount has completed its first successful sync, so dependent containers gate startup with `depends_on: condition: service_healthy`.

## Syncing

Periphery holds a realtime websocket to Cicada to trigger a sync the moment something changes. Changes generally land on any consumers within a second. The `sync` interval is a reconcile safety net on top, running a full sync _at least_ that often to cover anything missed by pushes. A [FUSE mount](#fuse-mounts) is the exception: it reads from Cicada live over the API and so never has to sync.

```mermaid
sequenceDiagram
    participant Core as Cicada Core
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

- While the Cicada connection is down, mounts keep serving their last-synced contents, and Periphery reconnects with backoff.
- If Cicada cuts off access to the environment or filesystem of a mount (eg. by changing permissions or deletion), Periphery clears the mount and triggers any change hooks. When the access comes back, the files are refilled and any change hooks are again triggered.
- On connection, Periphery always runs a full reconciliatory sync.

## Change hooks

A mount keeps a file current, but the application reading it often needs some additional action taken in order for it to pick up the new configuration. Periphery provides **change hooks**. These specify additional actions taken after Periphery [finishes syncing changes](#when-hooks-run), for example to reload or restart the application. Hooks are declared similarly to mounts, in `hooks` or the `CICADA_HOOKS` env var.

```toml title="periphery.config.toml"
hooks = [
  # Restart the container 'app' when the app+prod env file changes
  "app+prod|container=app",
  # Send SIGHUP instead, once per change wave over both mounts
  "app+prod,app-config|container=app|signal=HUP",
  # Target every container carrying that label
  "*|container=label:cicada.reload=true|signal=HUP",
  # Call an http reload endpoint
  "prometheus|http=http://prometheus:9090/-/reload",
  # Execute command on a bare host
  "nginx|exec=systemctl reload nginx",
  # A Periphery sidecar sharing the application PID namespace
  "app|process=app|signal=HUP",
  # Roll a Kubernetes Deployment reading the Secret or volume
  "app/prod|rollout=deployment/app",
]
```

```bash
# In environment variable, separate multiple hooks with ';'
CICADA_HOOKS="app+prod|container=app; prometheus|http=http://prometheus:9090/-/reload"
```

:::info
Applications embedding the [loader](./application-loader.md) (like [Komodo](https://komo.do)) are able to handle this using `CICADA_EXIT_ON_CHANGE: true` paired with `restart: always`.
:::

### Selecting the mounts

A hook spec begins by selecting the **mounts** it applies to, using `,` to select multiple.

| Selector                       | Matches                                                                                                                              |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------ |
| `app1`                         | The filesystem mount named `app1`.                                                                                                   |
| `app+prod`                     | The environment mount merging `app` and `prod`, its environments joined with `+`. A single environment is just its path, `app/prod`. |
| `/custom/app2`                 | The mount at that absolute mountpoint.                                                                                               |
| `netbird/config.yaml`          | The mount at that local path, relative to `default_mount_root`, including single files.                                              |
| `*`                            | Every mount.                                                                                                                         |
| `app1, app+prod, /custom/app2` | Any of the three. The kinds mix freely and spaces around entries are ignored.                                                        |

### Hook spec parameters

The mounts are then followed by `|`-separated `key=value` parameters in any order. Exactly one of them is the **action** to run on change, and each action's section below lists the parameters specific to it.

#### Action parameters

| Parameter                                                         | Meaning                                                                                                                                                        |
| ----------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`http=`](#http-send-an-http-request)                             | Send a request to a url, such as a reload endpoint or webhook.                                                                                                 |
| [`container=`](#container-restart-or-signal-containers)           | Restart container(s) named or matched by label through the container engine's API (Docker, Podman), or signal them with `signal=`.                             |
| [`rollout=`](#rollout-restart-a-kubernetes-workload)              | Roll a Kubernetes Deployment, StatefulSet, or DaemonSet, akin to `kubectl rollout restart`.                                                                    |
| [`process=`](#process-signal-a-process-in-a-shared-pid-namespace) | Signal a process in a PID namespace Periphery shares, by command name, pid, or pidfile.                                                                        |
| [`exec=`](#exec-run-a-command)                                    | Execute a shell command. Only for Periphery installs that [run on the directly host](../setup/connect-devices.mdx#run-the-binary-directly), with no container. |

#### Common parameters

| Parameter   | Default                        | Meaning                                                                                                                                                                                                                                                                                                                                 |
| ----------- | ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `debounce=` | `hook_debounce_ms` (`1000` ms) | How long after a change the hook waits for further changes before running, so an application with several mounts restarts once per change wave. Capped at five times this value under constant churn. A duration: `500ms`, `2s`, `1m`; a bare number is seconds (`debounce=2` is two seconds, unlike `hook_debounce_ms`). At most `1h`. |
| `retries=`  | `3`                            | How often a failed run is retried, with backoff (1s, 2s, 4s, ...). A newer change cancels the retries and runs afresh.                                                                                                                                                                                                                  |

### `http=`: Send an http request

`http=<url>` sends an http request whenever mounted contents change. For example, it can be used with prometheus' and alertmanager's `/-/reload` API to load the new configuration without restarting the process. Pass `http=file:<path>` to [load the url from a file](#webhook-urls-holding-a-token).

```toml title="periphery.config.toml"
hooks = [
  # Call an http reload endpoint
  "prometheus|http=http://prometheus:9090/-/reload",
]
```

| Parameter       | Default | Meaning                                                                                                                                       |
| --------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `method=`       | `POST`  | The request method.                                                                                                                           |
| `header=`       | none    | `header=Name: value`. Can specify multiple times. Accepts `file:<path>` for `value`.                                                          |
| `bearer=`       | none    | An `Authorization: Bearer` header. Accepts `file:<path>`.                                                                                     |
| `body=`         | none    | The request body, with placeholders for what changed. Accepts `file:<path>`. See [The request body](#the-request-body).                       |
| `content_type=` | none    | The `Content-Type` header.                                                                                                                    |
| `timeout=`      | `10s`   | A timeout for the request. Accepts a duration: `500ms`, `10s`, `1m`.                                                                          |
| `insecure=`     | `false` | Skip TLS verification.                                                                                                                        |
| `ca=`           | none    | A PEM bundle of extra root certificates to trust.                                                                                             |
| `unix=`         | none    | Send over this unix socket instead of TCP. The `http=` parameter becomes just the request path. See [Call a unix socket](#call-a-unix-socket) |

#### The request body

`body=` is sent with these placeholder variables replaced with references to what changed to trigger the sync. The request receiver, such as a notification webhook, can use these values to know what change lead to the hook being triggered. `exec=` commands also get the same placeholder variables through environment variables (`CICADA_HOOK_*`). Using `body=file:<path>` uses the file's contents as the body.

| Placeholder        | Value                                                                                                                                                                                              | Example                                     |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| `{{mounts}}`       | The changed mounts' names, comma separated, with the earliest changed mount listed first. A filesystem mount is named by its filesystem, an environment mount by its environments joined with `+`. | `app+prod,fs1`                              |
| `{{mountpoints}}`  | Their mountpoints, given in the same order as above.                                                                                                                                               | `/run/cicada/app-prod/.env,/run/cicada/fs1` |
| `{{environments}}` | Every environment the mounts use, deduped, in order.                                                                                                                                               | `app,prod`                                  |
| `{{trigger}}`      | `sync` after a sync pass wrote different bytes, `event` for a FUSE mount.                                                                                                                          | `sync`                                      |
| `{{now}}`          | When the request is sent, RFC 3339 in UTC up to seconds.                                                                                                                                           | `2026-10-17T12:34:56Z`                      |

#### Example request body

```toml title="periphery.config.toml"
hooks = [
  'app+prod,fs1|http=https://hooks.example.com/reload|content_type=application/json|body={"mounts":"{{mounts}}","mountpoints":"{{mountpoints}}","environments":"{{environments}}","trigger":"{{trigger}}","at":"{{now}}"}',
]
```

```json title="Example request body"
{
  "mounts": "app+prod,fs1",
  "mountpoints": "/run/cicada/app-prod/.env,/run/cicada/fs1",
  "environments": "app,prod",
  "trigger": "sync",
  "at": "2026-10-17T12:34:56Z"
}
```

#### Call a unix socket

`unix=<path>` sends the request over a unix socket instead of TCP. The `http=` parameter is then the request path alone.

Most admin APIs are reached over TCP with a plain `http=` url. `unix=` is for the ones that only listen over sockets, or for an API kept off TCP on purpose, where the socket's permissions do the authentication. The socket has to be available in Periphery's filesystem when running as a container, make sure to mount it.

#### Webhook urls holding a token

A url or other credential passed inline within a hook spec is logged verbatim. Such a url belongs in a file, given as `file:<path>`. The parameters `header=`, `bearer=`, `body=`, and `http=` itself all support `file:<path>` syntax.

You can keep the url or other value in a Cicada environment and mount it as a [secret directory](#secret-directory-mounts):

```toml title="periphery.config.toml"
environments = ["hooks|kind=dir"] # Provides /run/cicada/hooks/SLACK_WEBHOOK_URL
hooks = [
  'app+prod|http=file:/run/cicada/hooks/SLACK_WEBHOOK_URL|content_type=application/json|body={"text":"{{mounts}} changed"}',
]
```

- The value is read from the file each time the hook fires, so any rotations are picked up.
- A file that is missing or empty at startup only warns, since it may be a secret one of Periphery's own mounts.

:::warning
Whoever can write the url file chooses where the request goes. Keep in mind that a url sourced through Cicada is controlled by that environment's writers.

- When combined with `bearer=` or `header=`, the url also receives those credentials. Anyone who controls the url file can exfiltrate them.
- With `unix=`, the file writers control the API path called on the socket. Depending on the socket, this can give significant capabilities.

For these reasons, Periphery logs a warning at startup when a url file inside a mount is combined with any of `bearer=`, `header=`, or `unix=`.
:::

### `container=`: Restart or signal container(s)

`container=` restarts the container(s) through the container engine's API. You can specify a container by name with `container=<container-name>`, or match by container label: `container=label:<key>=<value>`. The API is reached at `container_host` (`CICADA_CONTAINER_HOST`, in `DOCKER_HOST` / `CONTAINER_HOST` syntax), or the spec's own `host=`. Left unset, Periphery attempts to find the engine socket itself, see [Reach the Docker API](#reach-the-docker-api) and [Reach the Podman API](#reach-the-podman-api).

```toml title="periphery.config.toml"
hooks = [
  # Restart the container 'app' when the app+prod env file changes
  "app+prod|container=app",
  # Send SIGHUP instead, once per change wave over both mounts
  "app+prod,app-config|container=app|signal=HUP",
  # Target every container carrying that label
  "*|container=label:cicada.reload=true|signal=HUP",
]
```

#### Additional parameters

| Parameter         | Default                                                                          | Meaning                                                                                                                          |
| ----------------- | -------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `signal=`         | none (restart)                                                                   | Send this signal instead of restarting (the engine's `kill -s`), for applications that can reload through signals: `signal=HUP`. |
| `timeout=` / `t=` | the container's own stop timeout (compose's `stop_grace_period`, 10s when unset) | How long a restart waits for the container to stop before killing it. Whole seconds: `45`, `45s`, `2m`.                          |
| `all=`            | `false`                                                                          | Let a label match stopped containers too, which a restart starts.                                                                |
| `host=`           | `container_host`, else the socket found                                          | Where the engine's API is, in `DOCKER_HOST` / `CONTAINER_HOST` syntax: `unix:///run/podman/podman.sock`, `tcp://proxy:2375`.     |

#### Reach the Docker API

By default, Periphery reaches the engine API over its socket. With `container_host` unset, it reads `CONTAINER_HOST` or `DOCKER_HOST` from the environment, then falls back to the first socket it finds among `/var/run/docker.sock`, `/run/podman/podman.sock`, and the rootless Podman socket under `$XDG_RUNTIME_DIR`. For Docker, bind mount the socket: `/var/run/docker.sock:/var/run/docker.sock`.

```yaml title="compose.yaml"
services:
  cicada-periphery:
    image: ghcr.io/moghtech/cicada-periphery:0
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    environment:
      CICADA_HOOKS: "app+prod|container=app"
```

Alternatively, you can use a socket proxy like [tecnativa/docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy). It filters the API paths, so it works in front of Podman's socket too.

```yaml title="compose.yaml"
services:
  docker-socket-proxy:
    image: tecnativa/docker-socket-proxy
    environment:
      POST: 1
      ALLOW_RESTARTS: 1
      CONTAINERS: 1 # Only required when using `label:` container selector
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  cicada-periphery:
    image: ghcr.io/moghtech/cicada-periphery:0
    environment:
      CICADA_CONTAINER_HOST: tcp://docker-socket-proxy:2375
      CICADA_HOOKS: "app+prod|container=app"
```

`CICADA_DOCKER_HOST` and `docker_host` are accepted as aliases of `CICADA_CONTAINER_HOST` and `container_host`.

#### Reach the Podman API

When enabled (as root), Podman serves the same API with the `podman.socket` systemd unit (`/run/podman/podman.sock`). For rootless containers, enable and use `$XDG_RUNTIME_DIR/podman/podman.sock` (`/run/user/<uid>/podman/podman.sock`).

```bash
# As root, for rootful containers
systemctl enable --now podman.socket # /run/podman/podman.sock

# --------------- OR --------------- #

# As the user running the rootless containers
systemctl --user enable --now podman.socket # /run/user/<uid>/podman/podman.sock
```

Bind the socket into the Periphery container at `/run/podman/podman.sock` where it is picked up automatically. A host with SELinux enforcing usually needs `--security-opt label=disable` (compose: `security_opt: ["label=disable"]`) for the socket bind mount.

```bash
# Rootful: /run/podman/podman.sock. Rootless: $XDG_RUNTIME_DIR/podman/podman.sock
podman run -d --name cicada-periphery \
  -v /run/podman/podman.sock:/run/podman/podman.sock:ro \
  --security-opt label=disable \
  -e CICADA_HOOKS="app+prod|container=app" \
  ghcr.io/moghtech/cicada-periphery:0
```

- The `podman-docker` package links `/var/run/docker.sock` to the rootful Podman socket. The Docker instructions above then apply unchanged.
- Container names and labels work the same as with Docker. A Quadlet container is named by a `ContainerName=`, or `systemd-<unit name>` otherwise.

#### Additional notes

- Compose's `env_file:` is only read when the container is _created_. A container restart never picks up a changed env file. Instead, bind mount files into the container and have the application read them directly (a `.env` loader, `*_FILE` variables with a [secret directory](#secret-directory-mounts)).
- A signal reaches the container's PID 1. Applications running as PID 1 must intentionally listen for and handle the signal, which applications may not handle natively. With `init: true` on the container, [`tini`](https://github.com/krallin/tini) is given PID 1 instead of the application, which handles the signals using default signal handling behavior. `HUP` then terminates an application without a handler, and the restart policy on the container brings it back.
- containerd (`nerdctl`) and CRI-O serve no such API. Under Kubernetes, use [`rollout=`](#rollout-restart-a-kubernetes-workload). On a [binary periphery install](../setup/connect-devices.mdx#run-the-binary-directly), can use [`exec=`](#exec-run-a-command) to invoke the engine's CLI: `exec=nerdctl restart app`.

### `rollout=`: Restart a Kubernetes workload

`rollout=<kind>/<name>` restarts a kubernetes workload (Deployment, StatefulSet, or DaemonSet) the same way `kubectl rollout restart` does, directly through the cluster's API. The API is reached with the Periphery pod's own token, CA, and namespace unless the `kubernetes_*` config fields say otherwise. The associated periphery service account needs `patch` on the workload. See [Kubernetes](./kubernetes.md) for a complete example.

```toml title="periphery.config.toml"
hooks = [
  "app/prod|rollout=deployment/app",                # A deployment the pod's namespace
  "app/prod|rollout=statefulset/db|namespace=data", # A statefulset in the 'data' namespace
]
```

| Parameter    | Default                                                                                                   | Meaning                                                 |
| ------------ | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| `namespace=` | [`kubernetes_namespace`](./kubernetes.md#3-create-the-periphery-deployment), else the pod's own namespace | The namespace containing the workload.                  |
| `timeout=`   | `10s`                                                                                                     | For the patch request, a duration like the `http=` one. |

### `process=`: Signal a process in a shared PID namespace

`process=<target>|signal=<signal>` sends a signal (`HUP`, `USR1`, `TERM`, or a number) to a process Periphery shares a PID namespace with. This is possible for Periphery setups using a Kubernetes pod with `shareProcessNamespace: true`, or with a [containerless install](../setup/connect-devices.mdx#run-the-binary-directly). Compose setups generally don't work with this method. The target is named one of three ways:

| Target           | Description                                                                                                                                                                                                                                         |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nginx`          | Signals every process with this name, except those whose parent has the same name. So `process=nginx` signals the nginx master, but not its workers.                                                                                                |
| `pid:1234`       | Signal a process with this PID.                                                                                                                                                                                                                     |
| `pidfile:<path>` | Signal the process identified by a pid file. An unreadable file means the application is not running, and nothing is done. The signalled process must run as the pidfile's owner or as a `uid=` of the hook's mounts, otherwise it is not signaled. |

- Both `pid:1` and Periphery's own PID are refused. A pidfile holding either is skipped with a warning.
- Periphery needs the same uid as the process, or with `CAP_KILL`.
- A command name may match PID 1. If this is the case, the application receiving the signal must explicitly handle it in order to have any effect. You can give containers `init: true` so the application is not PID 1.

### `exec=`: Run a command

:::info
`exec=` is only for Periphery installs that [run directly on the host](../setup/connect-devices.mdx#run-the-binary-directly), with no container. Container installs should use the other hook types instead. The exception is a custom image carrying the tools a command needs, which also requires `init: true` on the container.
:::

`exec=<command line>` runs a command of your choosing, such as `systemctl reload nginx` or `nginx -s reload`. The command line is split like a shell would (quotes and escapes honored), but no shell runs it, so variables are not expanded. When it has not exited after `timeout=` (default `60s`), its whole process group is killed, a shell's children included.

| Parameter  | Default | Meaning                                                                |
| ---------- | ------- | ---------------------------------------------------------------------- |
| `timeout=` | `60s`   | A timeout for the execution. Accepts a duration: `500ms`, `10s`, `1m`. |

:::warning
The command and its output are logged. Any credentials belong in files the command reads rather than placed inline.
:::

The command is passed environment variables specific to the sync or event that triggered it:

| Variable                   | Value                                                                                                                                                                                              | Example                                     |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| `CICADA_HOOK_MOUNTS`       | The changed mounts' names, comma separated, with the earliest changed mount listed first. A filesystem mount is named by its filesystem, an environment mount by its environments joined with `+`. | `app+prod,fs1`                              |
| `CICADA_HOOK_MOUNTPOINTS`  | Their mountpoints, given in the same order as above.                                                                                                                                               | `/run/cicada/app-prod/.env,/run/cicada/fs1` |
| `CICADA_HOOK_ENVIRONMENTS` | Every environment the mounts use, deduped, in order.                                                                                                                                               | `app,prod`                                  |
| `CICADA_HOOK_TRIGGER`      | `sync` after a sync pass wrote different bytes, `event` for a FUSE mount.                                                                                                                          | `sync`                                      |

### When hooks run

A hook runs when a there are changes to the data served through the mount. For **environment mounts**, this includes changes to any secret in the environment chain, including secrets which come from parent environments and external mappings. For **filesystem mounts**, both changes to the filesystem contents inline as well as rotations of any referenced secrets trigger a hook run. Any detected changes are coalesced per hook run with a debounce interval, so many changes made closely together won't trigger rapid fire hook runs. Failed hook runs are retried with backoff.

```mermaid
flowchart LR
    A["mount contents changed"] --> B["debounce (1s default)"]
    B -->|debounce loop, 5x max| B
    B --> C["run once"]
    C -->|ok| D["done"]
    C -->|failed| E["retry with backoff"]
    E --> C
    E -->|newer change| B
```

- On a mount's first sync after Periphery starts, a hook runs only when the target already held different, non-empty contents.
- With the default `clear=true` option, the shutdown cleared every file. The refill on the next start is not considered a change and no hook runs.
- The first sync of a target which a revocation emptied runs the hooks. Periphery marks such a target with an empty `.<target>.cicada-revoked` file beside it, or with the `cicada.moghtech.com/revoked` annotation on a Kubernetes object.
- A Kubernetes Secret is left in place instead, so a restart finds it holding the current values and no hook runs.

### Run history

Periphery reports each hook run to Cicada Core immediately after it finishes. The device page lists the runs in its **Hook Runs** section, including the trigger, the changed mounts, and any outputs or errors. The reported text is redacted like Periphery's own log lines. The output of an `exec=` command is whatever the command printed, so a script that prints secret values shows them to every holder of `device:read`.

:::warning
The output of an `exec=` command is recorded here, so a script that prints secret values shows them to every holder of `device:read`. Set `disable_hook_reports = true` on Periphery (`CICADA_DISABLE_HOOK_REPORTS`) to turn the reports off.
:::

Cicada keeps the newest 500 runs per device and drops runs older than 90 days. The Cicada config fields `device_log_retention_cap` and `device_log_retention_days` adjust these bounds, and `0` disables pruning by that dimension.
