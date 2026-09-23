# Mounting on Devices

The Periphery agent delivers [filesystems](./filesystems.md) to a device by mounting them locally. Mounts are declared in the Periphery config (or the `CICADA_FILESYSTEMS` env var) using a compact spec syntax.

```toml
default_mount_root = "/run/cicada"
filesystems = [
  "app1",                                      # tmpfs mount at /run/cicada/app1
  "app2|mount=/custom/app2|uid=1000|rw=true",  # custom mountpoint, owned by uid 1000, writable
  "app3|kind=fuse",                            # served live over FUSE
  "app4|env=app/prod",                         # interpolate secrets from 'app/prod' (and 'app', which it inherits)
  "netbird|path=conf/config.yaml",             # deliver a single file from the filesystem
]
```

When passing specs through the `CICADA_FILESYSTEMS` env var, separate them with `;` or newlines (a `,` separates list values *inside* a spec).

```bash
CICADA_FILESYSTEMS="app1|env=app/prod; app2|mount=/custom/app2"
```

## Spec parameters

A spec starts with the filesystem **name or id**, followed by `|`-separated `key=value` parameters in any order. Fixed choices (`kind=`, `transport=`, the booleans) match case-insensitively, so `kind=FUSE` is `kind=fuse`. Repeating a key is not an error, the last wins and Periphery warns about the rest.

| Parameter | Aliases | Default | Meaning |
|---|---|---|---|
| `mount=` | `local=` | see below | Local mountpoint. Absolute, or relative to `$default_mount_root/$name`. |
| `path=` | `folder=`, `file=`, `remote=` | whole filesystem | Deliver only this sub-path of the filesystem, either a folder or a single file. |
| `kind=` | `type=` | `tmpfs` | Mount implementation, either `tmpfs` or `fuse`. |
| `env=` | `envs=`, `environments=` | none | Secret environments to interpolate, by id or path, in order, with later ones winning. A child environment inherits its parents, so `env=app/prod` already covers `app`. Separate with `,` or `+` (`env=app/prod+app2/prod` is handy where commas already delimit, e.g. inside a compose `environment:` string). See [Secrets](./secrets.md). |
| `rw=` | | `false` | Writable mount. On tmpfs, local changes sync back to Cicada. On FUSE, the kernel mount is read-write and writes go straight to Core. |
| `interpolated=` | | `!rw` | Deliver interpolated contents vs the raw templates. See [Templates](./templates.md). |
| `uid=` | | periphery user | Owner uid for delivered files. |
| `gid=` | | same as `uid` | Owner gid for delivered files. |
| `allow=` | | none | Extra uids granted access (FUSE only), separated with `,` or `+`. Read-only unless suffixed `:rw`, e.g. `allow=1001:rw,1002`. |
| `sync=` | `interval=` | `default_sync_interval` (`300s`) | Tmpfs reconcile interval, the maximum staleness bound, since changes normally arrive pushed over the Core websocket. Accepts `90` (seconds), `30s`, `5m`, `2h`, `1d`. |
| `transport=` | `websocket` for `ws` | `default_transport` (`ws`) | `ws` or `http`, naming which transport this mount's Core requests ride. See [Device connection](./setup/connect-devices.mdx#device-connection). |
| `clear=` | | `true` | Clear tmpfs contents (truncate files) on Periphery shutdown. |

With no `mount=`, the filesystem lands at `$default_mount_root/$name`. When a `path=` is given, its last component is appended, so `netbird|path=conf/config.yaml` delivers to `$default_mount_root/netbird/config.yaml`. That needs the filesystem's name to be a single path component, so a name containing `/` (or one that is `.` / `..`) makes Periphery refuse the spec rather than mount somewhere unexpected. Core [refuses such names](./ecosystem/api.md#name-rules) on write, so this only surfaces on a filesystem named before that check existed. An empty `mount=` is refused for the same reason, as is a mountpoint that *is* `default_mount_root` or an ancestor, since Periphery owns and clears what it mounts and the root is shared.

Mounts may not nest either. When one mount's effective mountpoint sits inside another's, or equals it, the second is refused with an error naming both. A refused mount is one Periphery has **given up** on. The rest come up and keep syncing, but the [ready marker](./setup/connect-devices.mdx) is withheld, so the healthcheck stays unhealthy and `auto_shutdown` never fires until the spec is fixed, since a configured file that will never appear is not a healthy device. The log line says which. The common trigger is an upgrade. [Environment file mounts](#environment-file-mounts) used to default to `$default_mount_root/<names>.env` and now default to `$default_mount_root/<names>/.env`, a directory that collides with a filesystem mount of the same name. The warning names the old default, so setting `mount=<names>.env` restores the previous layout. Environment file mounts of a tree nest by path (`env=app` at `$default_mount_root/app/.env`, `env=app/prod` at `$default_mount_root/app/prod/.env`) and never collide with each other, since each mountpoint is the file itself; a `kind=dir` mount or a filesystem mount named `app` does collide with `env=app/prod` and is refused.

## Tmpfs mounts

The default kind syncs the filesystem into a **RAM-backed tmpfs**, so secrets and config exist only in memory. Periphery holds a realtime websocket to Core, so a sync runs the moment something the mount serves changes and edits land within a second. The `sync` interval is a reconcile safety net on top, running a full sync at least that often to cover what push cannot detect, such as an unfingerprintable external provider or a dropped notification. Every sync diffs cheap change metadata (node timestamps, a fingerprint of the interpolation environments) and re-reads only contents that changed, so syncs don't flood the [audit log](./audit-logs.md).

While the Core connection is down, mounts keep serving their last-synced contents, and Periphery reconnects with backoff (a full sync runs on every reconnect). See [Device connection](./setup/connect-devices.mdx#device-connection) for the connection model, device liveness in the UI, and tuning knobs.

- If the mountpoint is already on a tmpfs, it is used as-is with no special privileges. The default mount root `/run/cicada` sits under `/run`, which is a tmpfs on any systemd distro, so the out-of-the-box setup needs no extra capabilities.
- Otherwise Periphery mounts a tmpfs at the mountpoint itself, which requires root or `CAP_SYS_ADMIN`.
- Single-file delivery (`path=` naming a file) requires the target to already be under an existing tmpfs.
- Read-only mounts (`rw=false`) do not need root either. Their directories and files carry no write bits, so an unprivileged Periphery lifts the owner write bit only for as long as it takes to write, and restores it right after, including when a sync fails half way. A sync with nothing to change never touches the tree. Root ignores modes entirely.

### Lifecycle

The tmpfs lifecycle is deliberately **independent of Periphery**. An existing tmpfs is reused on start, and on shutdown the contents are cleared while the mount itself stays in place, so bind mounts into running containers survive Periphery restarts and upgrades and the files reappear as soon as the agent is back.

Set `clear=false` to keep contents available while Periphery is down (for services that must survive an agent outage). Sync state is then kept alongside in a `.cicada-base` file, so with `rw=true`, edits made while Periphery wasn't running are still pushed on the next start.

Periphery never removes anything under `default_mount_root` it is not currently configured to mount, since the root may be shared with other Periphery instances or other software. After removing a filesystem from the config, or moving it to a custom `mount=`, its old entry stays behind, emptied by the last graceful shutdown when `clear=true`. Remove it by hand if it bothers you, and note a FUSE mount left from an unclean exit needs a lazy unmount first (`fusermount -uz <path>`).

### Writable mounts

With `rw=true`, local changes are pushed back to Cicada on each sync, turning a mount into an editing surface. A sync never undoes an edit made while it was running. Contents are rewritten only when Cicada's version differs from the one the device last synced, nothing is removed that the sync did not plan to remove, and if anything changed locally meanwhile the mount syncs again straight away. Periphery watches writable mounts with inotify, so an edit triggers a sync immediately and reaches Cicada within a second, with the `sync` interval as the safety net if the watch cannot be established (inotify limits, where Periphery warns). If a file changed both locally and in Cicada between syncs, Cicada wins. Writable mounts always operate on raw templates, so `rw=true` cannot be combined with `interpolated=true`, since syncing back resolved files would leak secret values into the source.

The [device websocket](./setup/connect-devices.mdx#device-connection) caps a single message at **64 MiB** on both ends. A local file whose push would exceed it is skipped with a warning and stays local rather than taking the connection down, and the rest of the mount keeps syncing. Files that big belong outside a config filesystem anyway.

## FUSE mounts

`kind=fuse` serves the filesystem live, so **every open hits Cicada Core** and devices see current contents without a sync interval. Two short caches sit in front. A file's contents are fetched once on open and served from that snapshot until close (reopening fetches afresh), and the kernel caches directory entries and attributes for 10 seconds, so `ls -l` or `stat` can trail a change by that long. Attribute reads fetch only metadata, since Core reports the file size (measured after interpolation on an interpolated mount) without shipping contents, so they are cheap and leave no audit record. Only opening a file reads its contents. The trade-off is a hard runtime dependency on Core. While the connection is down reads fail immediately with `ENOTCONN` rather than hanging, and against a slow Core they block up to `core_request_timeout_secs`, so keep that low. With `transport=http` there is no connection to observe, so an unreachable Core costs up to `core_connect_timeout_secs` per read instead.

## Environment file mounts

Periphery can also keep the secrets of one or more [environments](./secrets.md) written to a single `.env` file, for `env_file:` in compose, systemd `EnvironmentFile=`, or anything else reading dotenv. With `kind=dir` it writes a [directory with one file per secret](#secret-directory-mounts) instead. Environment mounts are declared in the `environments` config field (or `CICADA_ENVIRONMENTS`, specs separated by `;` or newlines).

```toml
environments = [
  "app/prod",                 # app/prod's secrets (app's included) at /run/cicada/app/prod/.env
  "env1|mount=app1.env",      # env1's secrets at /run/cicada/app1.env
  "env2,env3|mount=app2.env", # env2 and env3 merged, env3 winning collisions
  "env4|uid=1000|sync=30",    # /run/cicada/env4/.env owned by 1000:1000, re-fetched every 30s
]
```

A spec starts with one or more environments (id or path, `,`- or `+`-separated) merged in order, later ones winning on collisions, each first expanded to the ancestors it inherits. Entries resolved through [secret mappings](./secrets.md#secret-providers) are included, local secrets taking priority, and secret descriptions become `#` comments above their entries. The device must be granted every listed environment by [policy](./access-control.md). An application that can load in-process gets the same content without a file through the [loader](./setup/application-loader.md).

| Parameter | Aliases | Default | Meaning |
|---|---|---|---|
| `kind=` | `format=` | `env` | The layout, either `env` for one `.env` file or `dir` for a [secret directory](#secret-directory-mounts). |
| `mount=` | `local=` | `$default_mount_root/<path>/.env` | The file to write (the directory, with `kind=dir`, defaulting to `$default_mount_root/<path>/`). One environment nests by its path (`app/prod` lands at `$default_mount_root/app/prod/.env`); several join their paths with `-`, `/` becoming `-` (`app/prod,app2/prod` → `$default_mount_root/app-prod-app2-prod/.env`), so set `mount=` for those. Relative paths resolve under `$default_mount_root`. |
| `uid=` / `gid=` | | periphery user / same as `uid` | Owner of the file(s). |
| `mode=` | `perm=` | `0600` | Octal mode of the file(s), e.g. `0644`. |
| `sync=` | `interval=` | `default_sync_interval` (`300s`) | Reconcile interval, same syntax and semantics as filesystem `sync=` (changes normally arrive pushed). |
| `transport=` | | `default_transport` (`ws`) | `ws` or `http`, like the filesystem `transport=` parameter. |
| `clear=` | | `true` | Truncate the file(s) on Periphery shutdown. `clear=false` keeps the secrets available across restarts. |

The file is written atomically (temp file + rename) and updated in place, so bind mounts of it stay valid. Keep the target under a tmpfs, since Periphery warns when it isn't and the secrets would land on persistent storage. Changes arrive pushed over the websocket, and the file is re-fetched only when the environments' secret material changed.

### Secret directory mounts

`kind=dir` writes the same merged secrets as a **directory with one file per secret**, each named after the secret and holding its value verbatim with no trailing newline. That is the layout docker secrets (`/run/secrets/<name>`) and Kubernetes secret volumes use, so anything reading a secret from a path works unchanged, including compose `secrets:` with `file:` entries, `*_FILE` env vars (`POSTGRES_PASSWORD_FILE=/run/cicada/app/POSTGRES_PASSWORD`), or an application walking the directory.

```toml
environments = [
  "app|kind=dir",                              # /run/cicada/app/<SECRET_NAME>, one file per secret
  "app/prod|kind=dir|mount=/run/secrets",      # app/prod (app's secrets included) at docker's default path
  "app|kind=dir|mount=app|uid=1000|mode=0444", # readable by anyone (docker-secrets style), owned by 1000
]
```

Every sync brings the directory to exactly the current secrets. Removed secrets have their files deleted, and stale entries of another kind (a subdirectory, a symlink) are removed. Files are rewritten in place through their inode, so a container bind mounting an individual file (`-v /run/cicada/app/DB_PASSWORD:/run/secrets/db_password:ro`) keeps seeing updates, and mounting the whole directory picks up added and removed secrets too. A rotation touching several secrets is not atomic across files, so a reader can briefly see one updated and another not. Descriptions are dropped, and a secret whose name is not a plain file name is skipped with a warning.

The directory is created `0700`, opened to `0750` / `0755` when `mode=` lets the group or others read. On shutdown (`clear=true`) the files are truncated in place. Since the directory is emptied of anything that is not a current secret, an absolute `mount=` outside `default_mount_root` is refused at startup when it already holds subdirectories or symlinks, things this mount never creates, so the path most likely belongs to something else. Point it at an empty directory, or one holding only a previous run's secret files.

## Local file permissions

Delivered files are owned by the Periphery user by default, or by `uid=` / `gid=` when set (`gid` falls back to `uid`). Per-file modes come from the file's `perm` in Cicada, whose [defaults](./filesystems.md) are `0755` for folders and `0644` for files. On FUSE mounts the `allow=` list grants additional uids access, read-only unless marked `:rw`. Tmpfs mounts ignore `allow=`, since access there is plain ownership and modes.

Handing files to another user needs privileges. `uid=` set to anything but Periphery's own user, or `gid=` to a group it is not in, requires root or `CAP_CHOWN`. Without them the sync fails with `Failed to set owner <uid>:<gid>` and retries with backoff rather than silently delivering as the wrong user. An unprivileged Periphery therefore serves tmpfs mounts as its own user only, so use `perm` (for example `0644`) to let others read, or run as root.

The mount root is kept locked down. Periphery ensures `0700` on `default_mount_root` at startup, relaxing to `0711` (traversable but not listable) only when a mount grants access to another uid. An existing root keeps any execute bits it already has for group and others, since another Periphery sharing it may have opened traversal for its own consumers, so only read and write are stripped. When the root is owned by another user, the default is left as is provided it stays writable. Owner and permissions can be overridden with `default_mount_root_perm`, `default_mount_root_user`, and `default_mount_root_group`, and an explicit setting is always applied, failing startup when it cannot be. Sharing one root between Periphery instances running as *different* users is not supported, since the second cannot create entries in a `0700`/`0711` root.

## Delivering to containers

Since a tmpfs mount is just a directory, delivering secrets to a container is a plain bind mount.

```yaml
services:
  app:
    image: your-org/app
    volumes:
      - /run/cicada/app1/config.yaml:/etc/app/config.yaml:ro
```

Because the tmpfs survives Periphery restarts, the container's view of the file stays stable. The Periphery images ship a healthcheck that reports healthy once **every** configured mount has completed its first successful sync, so dependent containers gate startup with `depends_on: condition: service_healthy`. Outside a container, wait for the ready marker itself, `$default_mount_root/.cicada-ready` by default or the path set with `ready_marker`.

Periphery itself runs fine as a container. In tmpfs mode, bind the host's mount root in (`/run/cicada:/run/cicada`), needing no privileges since `/run` is already a tmpfs. FUSE mode needs the `/dev/fuse` device, `CAP_SYS_ADMIN`, an AppArmor profile allowing fuse mounts, and an `rshared` bind of the mount root so mounts propagate back to the host. See [Connect Devices](./setup/connect-devices.mdx) for ready-made compose files for both.
