# Mounting on Devices

The Periphery agent delivers [environments](../environments.md) and [filesystems](../filesystems.md) to a device as **mounts**. An [environment mount](#environment-mounts) writes the secrets of one or more environments to either a directory of secret files, a `.env` file, or as a Kubernetes Secret. A [filesystem mount](#filesystem-mounts) delivers a filesystem's files to either a tmpfs, a FUSE mount, or a Kubernetes Secret / ConfigMap. Mounts are declared in the Periphery config through [mount specs](#common-spec-parameters). [Change hooks](./change-hooks.md) reload or restart the applications when a mount changes.

```toml title="periphery.config.toml"
default_mount_root = "/run/cicada"
environments = [
  "grafana|uid=472",                           # one file per secret under /run/cicada/grafana/, owned by the grafana user
  "app/prod|kind=file",                        # app/prod's secrets (app's included) as the file /run/cicada/app/prod/.env
]
filesystems = [
  "app1|env=app/prod",                         # the filesystem app1 on a tmpfs at /run/cicada/app1, interpolated with app/prod's secrets
  "netbird|remote=conf/config.yaml|uid=1000",  # a single file of netbird at /run/cicada/netbird/config.yaml, owned by uid 1000
]
```

When passing specs through the environment, separate them with `;` or newlines.

```bash
CICADA_ENVIRONMENTS="grafana|uid=472; app/prod|kind=file"
CICADA_FILESYSTEMS="app1|env=app/prod; netbird|remote=conf/config.yaml|uid=1000"
```

:::tip
If the application reading the files runs as a non-root user, make sure to set a matching `uid=` in the mount specs. Otherwise this user won't have permission to read the files. See [Local file permissions](#local-file-permissions) for more information.
:::

## Common spec parameters

A mount spec begins with **the source to mount**. For filesystems, this is just the filesystem name. For environments, multiple can be [combined](../environments.md#combining-environments) with `+` (eg. `shared+app/prod`). The source is then followed by `|`-separated `key=value` parameters in any order. Parameters with fixed choices (eg. `kind=tmpfs`, `transport=HTTP`) match case-insensitively.

Periphery rejects a spec that it cannot read. Such a spec has a parameter that is not for its mount, a parameter with no `=`, a parameter two times, or an incorrect value. The mount then does not start, the log gives the cause, and Periphery is not [healthy](../setup/connect-devices.mdx#healthcheck).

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

### Mountpoints

Each mount has its own mountpoint. This is given by the `local=` parameter in the spec and falls back to the default path of the mount kind. If Periphery rejects a mountpoint, the mount does not start. The log gives the cause, and Periphery is not [healthy](../setup/connect-devices.mdx#healthcheck).

- Periphery rejects a mount with a mountpoint _inside the mountpoint of a different mount_. For example, the default directory of `app/prod` is in the default directory of `app`. If a device mounts the two environments, give `app/prod` a `local=` path, such as `app/prod|local=app-prod`.
- Of two mounts with the same mountpoint, Periphery starts only one. The same applies to two mounts of one Kubernetes object. Give one of them a different `secret=` or `configmap=`.
- A mountpoint must not be `default_mount_root`, or one of its parent directories.
- A `local=` must not contain `..`.

## Environment mounts

An environment mount syncs the secrets of one or more [environments](../environments.md). They can be written in multiple ways, as required by the consuming application:

| Kind                 | Written as                                                       |
| -------------------- | ---------------------------------------------------------------- |
| `kind=dir` (default) | A directory with [one file per secret](#secret-directory-mounts) |
| `kind=file`          | A single [`.env` file](#environment-file-mounts)                 |
| `kind=kubernetes`    | A [Kubernetes Secret](#kubernetes-secret-mounts)                 |

They are declared in the `environments` config field, or `CICADA_ENVIRONMENTS`:

```toml title="periphery.config.toml"
environments = [
  "app/prod",                 # app/prod's secrets (app's included), one file per secret under /run/cicada/app/prod/
  "db|uid=999",               # one file per secret under /run/cicada/db/, owned by uid 999
  "env2,env3|local=app2",     # env2 and env3 merged, env3 winning collisions, under /run/cicada/app2/
  "app/prod|keys=DB_PASSWORD,DB_USER|local=db-secrets", # only these two secrets of app/prod, under /run/cicada/db-secrets/
  "app/prod|kind=file|local=app.env",                   # app/prod's secrets (app's included) as the file /run/cicada/app.env
  "api|kind=kubernetes",      # the Kubernetes Secret 'api' in the pod's own namespace
]
```

### Environment spec parameters

On top of the [common parameters](#common-spec-parameters), environment mounts accept:

| Parameter | Aliases   | Default     | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| --------- | --------- | ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kind=`   | `format=` | `dir`       | The delivered layout. `dir` for a [secret directory](#secret-directory-mounts), `file` for a single [`.env` file](#environment-file-mounts), or `kubernetes` / `k8s` for a [Kubernetes Secret](#kubernetes-secret-mounts).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `local=`  | `mount=`  | per kind    | **`dir`**: the directory to fill, by default `$default_mount_root/<path>/`. Periphery removes each file in it that is not a secret of the mount.<br /><br />**`file`**: the path of the `.env` file to write, by default `$default_mount_root/<path>/.env`.<br /><br />**`kubernetes`**: refused.<br /><br />Given as absolute path, or relative to `$default_mount_root`. For an absolute path outside `$default_mount_root`, refer to [Targets outside the mount root](#targets-outside-the-mount-root). When several environments are combined, the default mount is their paths joined by `-` (`shared+app2/prod` → `shared-app2-prod`), so its better to specify something simpler like `local=app2`. |
| `mode=`   | `perm=`   | `0400`      | Octal mode of the file(s), e.g. `0444` for docker-secrets style files. The default lets only the owner read, since an environment mount never syncs an edit back (see [Local file permissions](#local-file-permissions)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `keys=`   | `key=`    | each secret | The names of the secrets that the mount gets, separated by `,`. For example, `keys=DB_PASSWORD,DB_USER`. Periphery reads only these secrets from Cicada. Only changes to secrets within this list will trigger [change hooks](./change-hooks.md#limit-a-hook-to-specific-secrets). If the environments do not have one of the secrets, Periphery rejects the mount and does not become [healthy](../setup/connect-devices.mdx#healthcheck).                                                                                                                                                                                                                                                                |

#### Additional notes

- Entries resolved through [secret mappings](../environments.md#external-secret-providers) are included.
- The device must have [read access](../access-control/index.md) to every listed environment.
- An integrated application can load typesafe environments directly through the [loader](./application-loader.md).
- Changes are pushed over the websocket and new values generally land within a second, triggering any configured [change hooks](./change-hooks.md).

### Secret directory mounts

The default `kind=dir` writes the full secret set as a **directory with one file per secret**. Each file is named after the secret and holds its value exactly. This is the same layout that docker secrets (`/run/secrets/<name>`) and Kubernetes secret volumes use, and is likewise compatible with applications which support those solutions by reading secrets from files (eg. `*_FILE` env vars, `POSTGRES_PASSWORD_FILE=/run/cicada/app/POSTGRES_PASSWORD`).

```toml title="periphery.config.toml"
environments = [
  "app",                                      # /run/cicada/app/<SECRET_NAME>, one file per secret
  "app/prod|local=/run/secrets",              # app/prod (app's secrets included) at docker's default path
  "web|local=web-secrets|uid=1000|mode=0444", # readable by anyone (docker-secrets style), owned by 1000
]
```

#### Additional notes

- A directory that is not on a tmpfs gets a tmpfs of its own at the first sync, with the same requirements as a [tmpfs mount](#tmpfs-mounts). The tmpfs covers the files that the directory has, and the log gives a warning. While the file contents are usually cleared (as per the `clear=true` default), the tmpfs itself is left on the host after Periphery stops to avoid breaking any container mounts on the tmpfs.
- Every sync brings the directory to exactly the current secrets. Removed secrets have their files deleted, as are stale entries of another kind (directories, symlinks). Outside `default_mount_root`, the first sync examines the directory before it changes it. Refer to [Targets outside the mount root](#targets-outside-the-mount-root).
- Files are rewritten in place through their inode, so a container bind mounting one file (`-v /run/cicada/app/DB_PASSWORD:/run/secrets/db_password:ro`) keeps seeing updates. Usually it is better to mount the whole directory anyways if there are multiple secrets.
- A rotation touching several secrets is not atomic across files, so a reader can briefly see one updated and another not.
- Secret names are written with each `/` replaced by `_`, so a Vault-style name `app/db` lands at `app_db`. If this new name collides with another secret, it is skipped with a warning.
- Any secret name longer than 255 bytes is skipped, as this is the maximum length of file names.
- The directory is `0500`, opened to `0550` / `0555` when `mode=` (which applies to the files) lets the group / other users read. Periphery lifts its own write bit on it only while it adds or removes a file.
- On shutdown the files are truncated in place with `clear=true` (the default).

### Environment file mounts

`kind=file` writes one **`.env` file** for the mount. This file can be mounted into containers and loaded by entrypoint scripts, or by applications themselves which support the common `dotenv` file syntax. It can also be used with Docker Compose's `env_file:` service option, but be aware that the variables become clearly visible by anyone that can inspect the container when passed this way.

```toml title="periphery.config.toml"
environments = [
  "app/prod|kind=file",                 # app/prod's secrets at /run/cicada/app/prod/.env
  "env1|kind=file|local=app1.env",      # env1's secrets at /run/cicada/app1.env
  "env2,env3|kind=file|local=app2.env", # env2 and env3 merged at /run/cicada/app2.env
  "env4|kind=file|uid=1000|sync=30",    # /run/cicada/env4/.env owned by 1000:1000, re-fetched every 30s
]
```

#### Additional notes

- The directory holding the file must be in an existing tmpfs. If it is not, Periphery rejects the mount.
- Once created, the file is rewritten in place through the same inode, so a bind mount of it into a container keeps seeing updates. A reader may briefly see the file truncated during a rewrite.
- Secret descriptions become `#` comments above their entries.
- A value containing `$` is written single quoted (`DB_PASSWORD='pa$$word'`) when it holds no `'` and no line break.
- Cicada writes some line break characters (for example U+2028) as a `\uXXXX` escape in a double quoted value.

### Kubernetes Secret mounts

`kind=kubernetes` writes the full secret set into a Kubernetes **`Secret` object** through the cluster API, with one key per secret. Pods consume these as usual, using `envFrom`, `valueFrom.secretKeyRef`, or a volume.

A single Periphery Deployment can serve the entire cluster. Example manifests are available on the [Kubernetes page](./kubernetes.md#periphery-writing-secrets-and-configmaps).

A workload can also give this mount spec in its annotations: refer to [Deploy the application](./kubernetes.md#4-deploy-the-application).

1. [**Create a service account**](./kubernetes.md#1-create-the-service-account-and-role) for Periphery, with a Role allowing it to manage the Secrets of one namespace, or a ClusterRole for every namespace.
2. [**Create an onboarding key**](./kubernetes.md#2-create-the-onboarding-key-and-grants) bound to the cluster's [trusted issuer](../setup/authentication.mdx#trusted-issuers). This allows the pod to onboard with its service account token. Periphery must have a read grant on all the mounted environments, so make sure to add the necessary groups to the onboarding key.
3. [**Create the Periphery Deployment**](./kubernetes.md#mounts-in-the-configuration-of-periphery), with mount specs naming the environments to write, and [`rollout=` hooks](./change-hooks.md#rollout-restart-a-kubernetes-workload) naming which workload(s) to restart for each mount.

From then on, changes arrive over the websocket and land in the Secret within a second, and the hook restarts the relevant pods.

```toml title="periphery.config.toml"
environments = [
  "app/prod|kind=kubernetes",                           # the Secret app-prod, named after the environment, in the pod's own namespace
  "db/prod|kind=kubernetes|secret=db|namespace=data",   # the Secret db in the namespace data
  "auth|kind=k8s|secret_type=kubernetes.io/basic-auth", # a typed Secret, from an environment holding username and password
  "app/prod|kind=kubernetes|secret=db-creds|keys=DB_PASSWORD,DB_USER", # the Secret db-creds, with these two secrets only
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

- `local=`, `uid=`, `gid=`, `mode=`, and `clear=` are refused
- The Kubernetes Secret is labeled `app.kubernetes.io/managed-by=cicada-periphery` and annotated with its environments. A Secret that exists without the label belongs to something else and is never rewritten.
- Key names are taken from the environment secret names. Each character that is not a letter, a digit, `-`, `_` or `.` is replaced by `_`, so a Vault-style name `app/db` lands at `app_db`. The names `.` and `..` become `_` and `__`. If this new name collides with another key, it is skipped with a warning. With `keys=`, two names that get the same key are an error of the spec.
- On Periphery shutdown, the Secret is left in place in the cluster secret store. This is unlike the `tmpfs` options, which clear the files on shutdown. If the Secret _was_ cleared on every restart, it would turn routine operations that happen to restart Periphery (like moving it to another node) into a potential outage for applications reading the Secret.

## Filesystem mounts

A filesystem mount syncs the files of a [filesystem](../filesystems.md), with their templates interpolated with the environments named by `env=` (see [Templates](../filesystems.md#templating)). They are delivered as required by the consuming application:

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

- A mountpoint already on a tmpfs is used as-is with no special privileges. The default mount root `/run/cicada` sits under `/run`, a tmpfs on any systemd distro, so the default setup needs no extra capabilities. Outside `default_mount_root`, the first sync examines the mountpoint before it changes it. Refer to [Targets outside the mount root](#targets-outside-the-mount-root).
- Otherwise, Periphery mounts a new tmpfs at the mountpoint itself, at the first sync. This requires root, `CAP_SYS_ADMIN`, and `:rshared` / `mountPropagation: Bidirectional` on the host bind mount. Without the shared propagation, the applications do not see the tmpfs, and Periphery rejects the mount. If the mountpoint is not empty, the tmpfs covers its files, and the log prints a warning. The tmpfs stays after Periphery stops.
- Single-file delivery (when `remote=` names a file) requires the mountpoint to already be under an existing tmpfs.
- Nothing nested deeper than 256 folders is synced in either direction. Periphery warns and leaves it out.

#### Writable mounts

With `rw=true`, Periphery watches the files for local changes and pushes them back to Cicada in realtime, turning the mount into an editing surface.

- Mounts files are watched with `inotify`, so an edit triggers a sync immediately and reaches Cicada within a second. The backup sync is also able to reconcile local changes if the files cannot be watched due to `inotify` limits.
- If a file changed both locally and in Cicada between syncs, Cicada wins. Local changes will be overwritten by the remote on the next sync.
- With `clear=true` (the default), Periphery loses the edits made while it is stopped. The first sync after the start writes the files of Cicada over them. With `clear=false`, the mount keeps its sync state in a `.cicada-base` file. Periphery then pushes these edits at the next start.
- Writable mounts always operate on raw templates, so `rw=true` cannot be combined with `interpolated=true`. Doing so would sync back the resolved files, replacing the templating with raw secrets inline.
- A file whose contents are not UTF-8 text (a database or other compiled file) cannot be stored in Cicada. These files are skipped with a warning and stay local, and the rest of the mount keeps syncing.
- Files which are larger than a transport can carry are also skipped (~64 MiB for websocket, ~2 MiB for http).
- A file replaced by a folder (or the reverse) is not pushed. Cicada's version ends up restored.
- Editor scratch files (`*~`, `*.swp`, `*.swx`, `.#*`) are not synced in a writable mount. A file in Cicada that does have such a name is not delivered to a write mount either. A read-only mount delivers it normally.
- A local file with a name that Cicada does not accept (`*`, or spaces at the start or the end) is not pushed, and a warning is logged by Periphery.

### Kubernetes mounts

`kind=kubernetes` on a filesystem mount writes the files into a Kubernetes **Secret** or **ConfigMap** through the cluster API. Pods then consume the objects as normal, and a [`rollout=` hook](./change-hooks.md#rollout-restart-a-kubernetes-workload) rolls them when the files change. The API and the service account are the same as for [Kubernetes Secret mounts](#kubernetes-secret-mounts), with example manifests available on the [Kubernetes page](./kubernetes.md#periphery-writing-secrets-and-configmaps).

A workload can also give this mount spec in its annotations. The configuration of Periphery then has no mount spec for it: refer to [Deploy the application](./kubernetes.md#4-deploy-the-application).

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
| `remote=`                | `path=`, `folder=`, `file=` | the filesystem root                                                                | A path to a specific folder or file inside the Cicada filesystem. A path that does not exist or is not granted clears the object until the path is available to the device again. See [Syncing](#syncing).                                                             |
| `secret_type=`           |                             | `Opaque`                                                                           | A Secret's `type`, with the [required keys](#kubernetes-secret-mounts) a typed Secret has.                                                                                                                                                                             |

- `local=`, `rw=true`, `uid=`, `gid=`, `allow=`, and `clear=` are refused.
- A key is a file name made of alphanumerics, `-`, `_`, and `.`. A file with an incompatible name is skipped with a warning.
- A folder below the path cannot be carried by a flat object and is skipped with a warning. Mount it as an object of its own with `remote=`.
- An object holds 1 MiB at most. A sync which would fail by exceeding this limit is cancelled.

### FUSE mounts

`kind=fuse` routes filesystem operations directly to the Cicada API over [FUSE](https://www.kernel.org/doc/html/next/filesystems/fuse.html). Apart from a short caching period, every read of a file becomes an API request to Cicada Core through the Periphery FUSE driver. With `rw=true`, writes also go straight to Cicada, with one request per chunk as the kernel hands it to the FUSE driver. FUSE mounts are served by Periphery running as a [binary on the host](../setup/connect-devices.mdx#fuse-mounts), not from the container images.

Periphery rejects `sync=` and `clear=` on a FUSE mount. A FUSE mount gets each file from Cicada when an application opens it. It has no sync interval, and it has no file contents to clear.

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

## Targets outside the mount root

An absolute `local=` can name a directory or a file that is not in `default_mount_root`. Such a target can hold the files of a different application. For this, Periphery examines the target before the first sync changes it. A directory that is not on a tmpfs is not examined, instead getting a tmpfs of its own mounted over the top of that directory.

- If Periphery rejects the mount, it does not touch the directory. The log gives the cause, and Periphery does not become [healthy](../setup/connect-devices.mdx#healthcheck).
- Periphery writes the file `.<name>.cicada-mount` beside the mount target, for example `/run/.secrets.cicada-mount` for `local=/run/secrets`. With the file, the next Periphery start knows that the directory belongs to that mount. Remove the record to make the next start examine the directory again. The sync state of a [writable mount](#writable-mounts) with `clear=false` has the same effect as this file.
- Put the target in directories that only root and the Periphery user can change. In a directory such as `/dev/shm` or `/tmp`, another user can make the target first. At each start, Periphery logs a warning for each directory on the way to the target that another user can change.
- Periphery does not write into a file of a user other than the Periphery user and one matching the mount's `uid=`. If encountered, it replaces such a file with a new file with the correct permissions.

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
- When the Docker daemon starts, it does not obey `depends_on` from compose files. Add a [`container=` hook](./change-hooks.md#restart-containers-that-started-before-the-first-sync) to restart any containers that started before the first sync finished populating the files.
- A Docker Swarm service can load the files through a [local volume](./swarm.mdx#files-on-a-volume), but services mainly get their configuration through [Swarm secrets](./swarm.mdx#swarm-secrets).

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
- If Cicada cuts off access to the environment, filesystem, `remote=` path, or a `keys=` secret of a mount (eg. by changing permissions or deletion), Periphery clears the mount and triggers any [change hooks](./change-hooks.md). When the access comes back, the files are refilled and any change hooks are again triggered.
- On connection, Periphery always runs a full reconciliatory sync.
