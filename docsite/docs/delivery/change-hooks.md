# Change hooks

A [mount](./mounts.md) keeps a file current, but the application reading it often needs some additional action taken in order for it to pick up the new configuration. Periphery provides **change hooks** for this purpose. These specify additional actions taken after Periphery [finishes syncing changes](#when-hooks-run), for example to reload or restart the application depending on the mount files. Hooks are declared similarly to mounts, in `hooks` or the `CICADA_HOOKS` env var.

```toml title="periphery.config.toml"
hooks = [
  # Restart the container 'app' when the app+prod mount changes
  "app+prod|container=app",
  # Send SIGHUP instead, once per change wave over both mounts
  "app+prod,app-config|container=app|signal=HUP",
  # Target every container carrying that label
  "*|container=label:cicada.reload=true|signal=HUP",
  # Roll a Kubernetes Deployment reading the Secret or volume
  "app/prod|rollout=deployment/app",
  # Restart a Docker Swarm service
  "app+prod|service=mystack_app",
  # Call an http reload endpoint
  "prometheus|http=http://prometheus:9090/-/reload",
  # Execute command on a bare host
  "nginx|exec=systemctl reload nginx",
  # A Periphery sidecar sharing the application PID namespace
  "app|process=app|signal=HUP",
]
```

```bash
# In environment variable, separate multiple hooks with ';'
CICADA_HOOKS="app+prod|container=app; prometheus|http=http://prometheus:9090/-/reload"
```

:::info
Applications embedding the [loader](./application-loader.md) (like [Komodo](https://komo.do)) are able to handle this using `CICADA_EXIT_ON_CHANGE: true` paired with `restart: always`.
:::

## Selecting the mounts

A hook spec begins by selecting the **mounts** it applies to, using `,` to select multiple.

| Selector                       | Matches                                                                                                                              |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------ |
| `app1`                         | The filesystem mount named `app1`.                                                                                                   |
| `app+prod`                     | The environment mount merging `app` and `prod`, its environments joined with `+`. A single environment is just its path, `app/prod`. |
| `/custom/app2`                 | The mount at that absolute mountpoint.                                                                                               |
| `netbird/config.yaml`          | The mount at that local path, relative to `default_mount_root`, including single files.                                              |
| `apps/db-creds`                | The Kubernetes Secret or ConfigMap `db-creds` in the namespace `apps`. In general, the object path of a `kind=kubernetes` mount.     |
| `*`                            | Every mount.                                                                                                                         |
| `app1, app+prod, /custom/app2` | Any of the three. The kinds mix freely and spaces around entries are ignored.                                                        |

## Hook spec parameters

The mounts are then followed by `|`-separated `key=value` parameters in any order. Exactly one of them is the **action** to run on change, and each action's section below lists the parameters specific to it.

Periphery rejects a hook spec that it cannot read, as it rejects a [mount spec](./mounts.md#common-spec-parameters). The hook then does not run, the log gives the cause, and Periphery does not report [healthy](../setup/connect-devices.mdx#healthcheck).

A value cannot contain `|`, because `|` separates the parameters. In `CICADA_HOOKS`, a value also cannot contain `;` or a newline, because these separate the hook specs. Put such a command in a script, and such a value of `body=` or `header=` in a file (`file:<path>`). In the `hooks` list of the config file, a value may contain `;`.

### Action parameters

| Parameter                                                         | Meaning                                                                                                                                                         |
| ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`http=`](#http-send-an-http-request)                             | Send a request to a url, such as a reload endpoint or webhook.                                                                                                  |
| [`container=`](#container-restart-or-signal-containers)           | Restart container(s) named or matched by label through the container engine's API (Docker, Podman), or signal them with `signal=`.                              |
| [`rollout=`](#rollout-restart-a-kubernetes-workload)              | Roll a Kubernetes Deployment, StatefulSet, or DaemonSet, akin to `kubectl rollout restart`.                                                                     |
| [`service=`](#service-restart-or-signal-a-swarm-service)          | Restart a Docker Swarm service, the same as `docker service update --force`. With `signal=`, send a signal to the service tasks.                                |
| [`process=`](#process-signal-a-process-in-a-shared-pid-namespace) | Signal a process in a PID namespace Periphery shares, by command name, pid, or pidfile.                                                                         |
| [`exec=`](#exec-run-a-command)                                    | Run a command (no shell). Only for Periphery installs that [run directly on the host](../setup/connect-devices.mdx#run-the-binary-directly), with no container. |

### Common parameters

| Parameter   | Default                        | Meaning                                                                                                                                                                                                                                                                                                                                 |
| ----------- | ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `debounce=` | `hook_debounce_ms` (`1000` ms) | How long after a change the hook waits for further changes before running, so an application with several mounts restarts once per change wave. Capped at five times this value under constant churn. A duration: `500ms`, `2s`, `1m`; a bare number is seconds (`debounce=2` is two seconds, unlike `hook_debounce_ms`). At most `1h`. |
| `retries=`  | `3`                            | How often a failed run is retried, with backoff (1s, 2s, 4s, ...). A newer change cancels the retries and runs afresh.                                                                                                                                                                                                                  |

## `http=`: Send an http request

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

### The request body

`body=` is sent with these placeholder variables replaced with references to what changed to trigger the sync. The request receiver, such as a notification webhook, can use these values to know what change lead to the hook being triggered. `exec=` commands also get the same placeholder variables through environment variables (`CICADA_HOOK_*`). Using `body=file:<path>` uses the file's contents as the body.

| Placeholder        | Value                                                                                                                                                                                              | Example                                |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------- |
| `{{mounts}}`       | The changed mounts' names, comma separated, with the earliest changed mount listed first. A filesystem mount is named by its filesystem, an environment mount by its environments joined with `+`. | `app+prod,fs1`                         |
| `{{mountpoints}}`  | Their mountpoints, given in the same order as above.                                                                                                                                               | `/run/cicada/app-prod,/run/cicada/fs1` |
| `{{environments}}` | Every environment the mounts use, deduped, in order.                                                                                                                                               | `app,prod`                             |
| `{{trigger}}`      | `sync` after a sync pass wrote different bytes, `event` for a FUSE mount.                                                                                                                          | `sync`                                 |
| `{{now}}`          | When the request is sent, RFC 3339 in UTC up to seconds.                                                                                                                                           | `2026-10-17T12:34:56Z`                 |

### Example request body

```toml title="periphery.config.toml"
hooks = [
  'app+prod,fs1|http=https://hooks.example.com/reload|content_type=application/json|body={"mounts":"{{mounts}}","mountpoints":"{{mountpoints}}","environments":"{{environments}}","trigger":"{{trigger}}","at":"{{now}}"}',
]
```

```json title="Example request body"
{
  "mounts": "app+prod,fs1",
  "mountpoints": "/run/cicada/app-prod,/run/cicada/fs1",
  "environments": "app,prod",
  "trigger": "sync",
  "at": "2026-10-17T12:34:56Z"
}
```

### Call a unix socket

`unix=<path>` sends the request over a unix socket instead of TCP. The `http=` parameter is then the request path alone.

Most admin APIs are reached over TCP with a plain `http=` url. `unix=` is for the ones that only listen over sockets, or for an API kept off TCP on purpose, where the socket's permissions do the authentication. The socket has to be available in Periphery's filesystem when running as a container, make sure to mount it.

### Webhook urls holding a token

Periphery hides some parts of a hook spec in its log, its traces, and the Hook Runs reports. It hides the values of `bearer=` and `header=`, the user, password, and query of a url, and the credentials of `host=`. It shows the path of a url as given, and also `body=` and the command of `exec=`. A webhook url including a token in its path (eg. Slack or Discord webhook) should be passed through a file, given as `http=file:<path>`. The parameters `header=`, `bearer=`, `body=`, and `http=` itself all support `file:<path>` syntax.

You can keep the url or other value in a Cicada environment and mount it as a [secret directory](./mounts.md#secret-directory-mounts):

```toml title="periphery.config.toml"
environments = ["hooks"] # Provides /run/cicada/hooks/SLACK_WEBHOOK_URL
hooks = [
  'app+prod|http=file:/run/cicada/hooks/SLACK_WEBHOOK_URL|content_type=application/json|body={"text":"{{mounts}} changed"}',
]
```

- The value is read from the file each time the hook fires, so any rotations are picked up.
- A file that is missing or empty at startup only warns, since it may be a secret one of Periphery's own mounts.
- If the file comes from a mount, as in the example above, an invalid url in it (eg. without `https://`) also only warns at startup. The hook fails until you correct the secret in Cicada, and you do not have to restart Periphery. If the file does not come from a mount, Periphery rejects the hook spec immediately.

:::warning
Whoever can write the url file chooses where the request goes. Keep in mind that a url sourced through Cicada is controlled by that environment's writers.

- When combined with `bearer=` or `header=`, the url also receives those credentials. Anyone who controls the url file can exfiltrate them.
- With `unix=`, the file writers control the API path called on the socket. Depending on the socket, this can give significant capabilities.

For these reasons, Periphery logs a warning at startup when a url file inside a mount is combined with any of `bearer=`, `header=`, or `unix=`.
:::

## `container=`: Restart or signal container(s)

`container=` restarts the container(s) through the container engine's API. You can specify a container by name with `container=<container-name>`, or match by container label: `container=label:<key>=<value>`. The API is reached at `container_host` (`CICADA_CONTAINER_HOST`, in `DOCKER_HOST` / `CONTAINER_HOST` syntax), or the spec's own `host=`. Left unset, Periphery attempts to find the engine socket itself, see [Reach the Docker API](#reach-the-docker-api) and [Reach the Podman API](#reach-the-podman-api).

```toml title="periphery.config.toml"
hooks = [
  # Restart the container 'app' when the app+prod mount changes
  "app+prod|container=app",
  # Send SIGHUP instead, once per change wave over both mounts
  "app+prod,app-config|container=app|signal=HUP",
  # Target every container carrying that label
  "*|container=label:cicada.reload=true|signal=HUP",
]
```

### Additional parameters

| Parameter         | Default                                                                          | Meaning                                                                                                                          |
| ----------------- | -------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `signal=`         | none (restart)                                                                   | Send this signal instead of restarting (the engine's `kill -s`), for applications that can reload through signals: `signal=HUP`. |
| `timeout=` / `t=` | the container's own stop timeout (compose's `stop_grace_period`, 10s when unset) | How long a restart waits for the container to stop before killing it. Whole seconds: `45`, `45s`, `2m`.                          |
| `all=`            | `false`                                                                          | Let a label match stopped containers too, which a restart starts.                                                                |
| `host=`           | `container_host`, else the socket found                                          | Where the engine's API is, in `DOCKER_HOST` / `CONTAINER_HOST` syntax: `unix:///run/podman/podman.sock`, `tcp://proxy:2375`.     |

### Reach the Docker API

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
      CONTAINERS: 1 # Necessary for `label:` targets, and to get the start time of a container
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  cicada-periphery:
    image: ghcr.io/moghtech/cicada-periphery:0
    environment:
      CICADA_CONTAINER_HOST: tcp://docker-socket-proxy:2375
      CICADA_HOOKS: "app+prod|container=app"
```

`CICADA_DOCKER_HOST` and `docker_host` are accepted as aliases of `CICADA_CONTAINER_HOST` and `container_host`.

### Reach the Podman API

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

### Additional notes

- Compose's `env_file:` is only read when the container is _created_. A container restart never picks up a changed env file. Instead, bind mount files into the container and have the application read them directly (a `.env` loader, `*_FILE` variables with a [secret directory](./mounts.md#secret-directory-mounts)).
- A signal reaches the container's PID 1. Applications running as PID 1 must intentionally listen for and handle the signal, which applications may not handle natively. With `init: true` on the container, [`tini`](https://github.com/krallin/tini) is given PID 1 instead of the application, which handles the signals using default signal handling behavior. `HUP` then terminates an application without a handler, and the restart policy on the container brings it back.
- containerd (`nerdctl`) and CRI-O serve no such API. Under Kubernetes, use [`rollout=`](#rollout-restart-a-kubernetes-workload). On a [binary periphery install](../setup/connect-devices.mdx#run-the-binary-directly), can use [`exec=`](#exec-run-a-command) to invoke the engine's CLI: `exec=nerdctl restart app`.
- If a `label:` target finds a container that is a task of a Docker Swarm service, the hook does not restart this container. The engine starts such a container again, and Swarm also starts a new task for it. The hook gives a warning with the name of the [`service=`](#service-restart-or-signal-a-swarm-service) hook that restarts the service. A signal goes to a task the same as to other containers.

## `rollout=`: Restart a Kubernetes workload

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

- Secrets and ConfigMaps that a [workload declares in its annotations](./kubernetes.md#4-deploy-the-application) don't use a hook. Instead, give the workload the annotation `cicada.moghtech.com/restart`, and Periphery restarts it when the contents of its objects change. The annotation also accepts `debounce=`, `retries=`, and `timeout=`.

## `process=`: Signal a process in a shared PID namespace

`process=<target>|signal=<signal>` sends a signal (`HUP`, `USR1`, `TERM`, or a number) to a process Periphery shares a PID namespace with. This is possible for Periphery setups using a Kubernetes pod with `shareProcessNamespace: true`, or with a [containerless install](../setup/connect-devices.mdx#run-the-binary-directly). Compose setups generally don't work with this method. The target is named one of three ways:

| Target           | Description                                                                                                                                                                                                                                         |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nginx`          | Signals every process with this name, except those whose parent has the same name. So `process=nginx` signals the nginx master, but not its workers.                                                                                                |
| `pid:1234`       | Signal a process with this PID.                                                                                                                                                                                                                     |
| `pidfile:<path>` | Signal the process identified by a pid file. An unreadable file means the application is not running, and nothing is done. The signalled process must run as the pidfile's owner or as a `uid=` of the hook's mounts, otherwise it is not signaled. |

- Both `pid:1` and Periphery's own PID are refused. A pidfile holding either is skipped with a warning.
- Periphery needs the same uid as the process, or with `CAP_KILL`.
- A command name may match PID 1. If this is the case, the application receiving the signal must explicitly handle it in order to have any effect. You can give containers `init: true` so the application is not PID 1.

## `service=`: Restart or signal a Swarm service

`service=<service-name>` restarts a Docker Swarm service through the API of the container engine, the same as `docker service update --force`. Swarm then obeys the `update_config` of the service when it replaces the tasks. With `signal=`, the hook sends a signal to the service's tasks instead of restarting the service.

```toml title="periphery.config.toml"
hooks = [
  # Restart the service 'app' of the stack 'mystack'
  "app+prod|service=mystack_app",
  # Send SIGHUP to the tasks of the service 'web'
  "app-config|service=mystack_web|signal=HUP",
]
```

| Parameter  | Default                                              | Meaning                                                                                                                                                           |
| ---------- | ---------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `signal=`  | none (restart)                                       | Send this signal to the tasks of the service, and do not restart the service: `signal=HUP`.                                                                       |
| `timeout=` | `10s`                                                | The time limit for each API request. Write the time the same as for `http=`.                                                                                      |
| `host=`    | `container_host`, or the socket that Periphery finds | The location of the API of the engine, the same as for [`container=`](#container-restart-or-signal-containers). For a restart, this must be the API of a manager. |

- A restart is only possible through a manager node. The engine of a worker rejects the restart. The hook then gives a warning and stops. Set `container_host` or `host=` to a manager. This can be the socket of the manager or a [socket proxy on the managers](./swarm.mdx#restart-and-reload-services). The proxy must have `SERVICES=1` and `POST=1`.
- A service restarts one time for a change, also when Periphery operates on more than one node. Each Periphery starts the hook when the files of its node change. The first hook restarts the service. The other hooks find that the service restarted after their files changed, and do not restart it. If the files of a node change after the restart, the hook of that node restarts the service again. To prevent this, increase `debounce=`.
- With `signal=`, each Periphery sends the signal only to the tasks on its node. These tasks read the files that this Periphery writes. The hook must use the engine of the node where Periphery operates, which does _not_ need to be a manager. If `host=` or `container_host` is the engine of a different node, the tasks of that node get the signal. A node with no task of the service sends no signal.
- [Swarm secrets through the `cicada` driver](./swarm.mdx#swarm-secrets) don't need hooks. Instead, give the secret the label `cicada.restart`, and Periphery restarts the services on changes. The label also accepts `debounce=`, `retries=`, and `timeout=`.

Refer to [Docker Swarm](./swarm.mdx) for a full example.

## `exec=`: Run a command

:::info
`exec=` is only for Periphery installs that [run directly on the host](../setup/connect-devices.mdx#run-the-binary-directly), with no container. Container installs should use the other hook types instead. The exception is a custom image carrying the tools a command needs, which also requires `init: true` on the container.
:::

`exec=<command line>` runs a command of your choosing, such as `systemctl reload nginx` or `nginx -s reload`. The command line is split like a shell would (quotes and escapes honored), but no shell runs it, so variables are not expanded. A `|` ends the value of `exec=`, also inside quotes, so pipelines need to be run from a script. When it has not exited after `timeout=` (default `60s`), its whole process group is killed, a shell's children included.

| Parameter  | Default | Meaning                                                                |
| ---------- | ------- | ---------------------------------------------------------------------- |
| `timeout=` | `60s`   | A timeout for the execution. Accepts a duration: `500ms`, `10s`, `1m`. |

:::warning
The command and its output are logged. Any credentials belong in files the command reads rather than placed inline.
:::

The command is passed environment variables specific to the sync or event that triggered it:

| Variable                   | Value                                                                                                                                                                                              | Example                                |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------- |
| `CICADA_HOOK_MOUNTS`       | The changed mounts' names, comma separated, with the earliest changed mount listed first. A filesystem mount is named by its filesystem, an environment mount by its environments joined with `+`. | `app+prod,fs1`                         |
| `CICADA_HOOK_MOUNTPOINTS`  | Their mountpoints, given in the same order as above.                                                                                                                                               | `/run/cicada/app-prod,/run/cicada/fs1` |
| `CICADA_HOOK_ENVIRONMENTS` | Every environment the mounts use, deduped, in order.                                                                                                                                               | `app,prod`                             |
| `CICADA_HOOK_TRIGGER`      | `sync` after a sync pass wrote different bytes, `event` for a FUSE mount.                                                                                                                          | `sync`                                 |

## When hooks run

A hook runs when a there are changes to the data served through the mount. For **environment mounts**, this includes changes to any secret in the environment chain, including secrets which come from parent environments and external mappings. A mount with `keys=` changes only for the secrets that `keys=` names: refer to [Limit a hook to specific secrets](#limit-a-hook-to-specific-secrets). For **filesystem mounts**, both changes to the filesystem contents inline as well as rotations of any referenced secrets trigger a hook run. Any detected changes are coalesced per hook run with a debounce interval, so many changes made closely together won't trigger rapid fire hook runs. Failed hook runs are retried with backoff.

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
- With `clear=true` (the default), the shutdown clears each file. The first sync on the next start fills the files again. This is not a change, and only a `container=` hook can run for it. Refer to [Restart containers that started before the first sync](#restart-containers-that-started-before-the-first-sync).
- The first sync of a target which a revocation emptied runs the hooks. Periphery marks such a target with an empty `.<target>.cicada-revoked` file beside it, or with the `cicada.moghtech.com/revoked` annotation on a Kubernetes object.
- A refusal after the first sync (eg. environment deleted, permission revoked) runs the hooks if contents are cleared. A mount refused from the start with an empty target does not trigger change hooks.
- A Kubernetes Secret is left in place instead, so a restart finds it holding the current values and no hook runs.

### Restart containers that started before the first sync

When the Docker daemon starts, for example after a reboot, it starts the containers again all at the same time. It does not obey `depends_on` from compose files. As a result, an application can start before Periphery finishes populating the files, and end up reading empty files. After the first sync, a `container=` hook will restart any target containers that started while the files were empty.

```mermaid
sequenceDiagram
    participant App as application
    participant Docker
    participant Periphery
    Note over Periphery: shutdown clears the files<br/>and records the time
    Docker->>App: start, without depends_on
    Note over App: reads empty files
    Docker->>Periphery: start
    Note over Periphery: first sync fills the files
    Periphery->>Docker: get the start time<br/>of the application
    Docker-->>Periphery: started with empty files
    Periphery->>Docker: restart the application
    Docker->>App: restart
    Note over App: reads the files
```

- Periphery records the time of the clear in the file `.<target>.cicada-cleared`, in the same directory as the target. Without this file, the hook restarts each container that started before the first sync. For example, the tmpfs at `/run` does not keep the file after a reboot.
- Periphery examines each container to get its start time. If using a socket proxy, set `CONTAINERS=1` to allow Periphery to do this.
- It does not start a stopped container. If no container started while the files were empty, the hook does not run.

### Limit a hook to specific secrets

An environment mount with [`keys=`](./mounts.md#environment-spec-parameters) gets only the specified key-value pairs delivered. A change of another secret in the environment does not update anything on the mount or trigger any hooks. For environments shared by multiple applications, use this to give each application a mount naming only the secrets they need:

```toml title="periphery.config.toml"
environments = [
  "app/prod|keys=DB_PASSWORD,DB_USER|local=db-secrets", # the secrets that the database reads
  "app/prod|keys=API_KEY|local=api-secrets",            # the secret that the API reads
]
hooks = [
  "db-secrets|container=db",   # runs only for a change of DB_PASSWORD or DB_USER
  "api-secrets|container=api", # runs only for a change of API_KEY
]
```

- The two mounts have the same environment, and the selector `app/prod` would match both of them. Instead, each hook selects its mount by the [local path](#selecting-the-mounts).
- Every named key must be available in the Cicada environment or delivery fails. If you delete a secret named in `keys=`, Periphery clears the whole mount and runs the hook. The hook runs again when the secret is back.
- `keys=` has the same effect in the [annotation of a Kubernetes workload](./kubernetes.md#annotations) and in the [label of a Swarm secret](./swarm.mdx#3-use-the-secrets-in-a-stack). Periphery will restart the workload or the service only for changes to the secrets named in `keys=`.

## Run history

Periphery reports each hook run to Cicada Core immediately after it finishes. The device page lists the runs in its **Hook Runs** section, including the trigger, the changed mounts, and any outputs or errors. The reported text is redacted like Periphery's own log lines. The output of an `exec=` command is whatever the command printed, so a script that prints secret values shows them to every holder of `device:read`.

An application using the [loader](./application-loader.md) also sends hook run reports for `CICADA_EXIT_ON_CHANGE`, one for each change. Refer to [Change notifications](./application-loader.md#change-notifications).

:::warning
The output of an `exec=` command is recorded here, so a script that prints secret values shows them to every holder of `device:read`. Set `disable_hook_reports = true` on Periphery (`CICADA_DISABLE_HOOK_REPORTS`) to turn the reports off.
:::

Cicada keeps the newest 500 runs per device and drops runs older than 90 days. The Cicada config fields `device_log_retention_cap` and `device_log_retention_days` adjust these bounds, and `0` disables pruning by that dimension.
