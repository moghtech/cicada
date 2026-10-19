# Application Loader

Applications using the [`mogh_config`](https://crates.io/crates/mogh_config) library (such as [Komodo](https://komo.do/)) can read their configuration out of Cicada **directly**, acting as [Cicada Devices](./setup/connect-devices.mdx#managing-devices). They onboard with an [onboarding key or token](./setup/connect-devices.mdx#onboard-with-an-onboarding-key) and authenticate afterwards using their locally generated Ed25519 key pair. They support [key rotations](./setup/connect-devices.mdx#key-rotation), [device recovery](./setup/connect-devices.mdx#recovery-keys), and [change notifications](#change-notifications). Like all devices, they are given a name during onboarding, listed with status on the device page, and granted access via [groups](./access-control.md#groups). All of their reads are available in the [audit log](./audit-logs.md). See the [Komodo example](./intro.md#loading-komodo-configuration-from-cicada).

## Paths

A `cicada://` path can specify either a [combination of environments](./environments.md#combining-environments) or an [interpolated file](./templates.md).

| Path                                           | Description                                                                                                                                                      |
| ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cicada://.env?env=app/prod`                   | Loads the `app/prod` environment in `.env` syntax.                                                                                                               |
| `cicada://my-app/config.yaml?env=app/prod`     | Loads `config.yaml` at the root of filesystem `my-app`, interpolated with secrets from the `app/prod` environment.                                               |
| `cicada://fs_01K6.../config.yaml?env=app/prod` | The same as above, by filesystem id.                                                                                                                             |
| `cicada://my-app/config.yaml?env=app/prod+eu`  | Use `+` to layer several environments. Environments later in the list win on collisions. See [Combining environments](./environments.md#combining-environments). |

### Environments as a configuration source

`cicada://.env?env=app/prod` in a path list loads the environment from Cicada in env file syntax. `mogh_config` then parses the env file into a typed structure representing the app configuration. Beyond support for parsing basic types, it also supports parsing lists and nested structures from the environment variables.

| Env parsing rule                                                     | Example                                                                                  |
| -------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Variable names are lowercased to fill struct fields                  | `DB_PASSWORD` fills `db_password`                                                        |
| Values coerce into the field's type, ignoring surrounding whitespace | `PORT=" 8080 "` parses into the number `8080`                                            |
| Booleans match no matter the capitalization                          | `TRUE`, `False`                                                                          |
| Comma separated values can parse as lists / vectors                  | `HOSTS="a, b,"` gives `["a", "b"]`                                                       |
| Dots in secret names represent nested structures                     | `DATABASE.ADDRESS`, `DATABASE.USERNAME` and `DATABASE.PASSWORD` fill a `database` struct |

## In Rust

Enable the `cicada` feature of `mogh_config` and list `cicada://` paths next to local files. The `ConfigLoader` is be initialized from the environment variable `CONFIG_PATHS`, with each app deployment deciding what configuration to load through this variable.

```toml
# Cargo.toml
mogh_config = { version = "4", features = ["cicada"] }
```

```sh
# Local defaults, then the dev environment from cicada.
# Later paths override earlier ones.
CONFIG_PATHS=./local-defaults.toml,cicada://.env?env=app/dev
```

```rust
use std::path::PathBuf;

#[derive(serde::Deserialize)]
struct Database {
  address: String,
  password: String,
}

#[derive(serde::Deserialize)]
struct AppConfig {
  port: u16,
  // Filled by `database.address` in config.yaml and by
  // DATABASE.PASSWORD in the environment.
  database: Database,
}

let config: AppConfig = mogh_config::ConfigLoader::from_env()?.load()?;
```

`mogh_config` loads `cicada://` paths using the [`cicada_loader`](https://crates.io/crates/cicada_loader) crate. The loader connects to Core as the device and fetches the file, and `mogh_config` then parses the contents into a generic form. It selects the parsing method by the file's name, so `config.yaml` is read as yaml and `.env` as an env file. From there the source merge together, with entries appearing later in the list overriding previous ones. The final merged object is then parsed into the requested type (`AppConfig`).

#### Additional notes

- The load blocks, so call `load` before the async runtime starts, or inside a blocking task. On a runtime thread it panics in debug builds and blocks the worker in release builds.
- The first load initializes the loader from the `CICADA_*` environment. This covers key generation, onboarding, or recovery.
- While Cicada Core is unreachable or refuses the connection (device disabled, or an unknown / expired key), the load fails with the reason logged.

<details>
<summary>Using cicada_loader directly</summary>

An application can also depend on `cicada_loader` directly. It is able to load a Cicada path without a `ConfigLoader`, run the [background task](#background-task), and react to [changes](#change-notifications) with the `on_change` / `subscribe` hooks.

```rust
// A cicada:// path: the contents of the file, interpolated.
let contents = cicada_loader::load_path(
  "cicada://my-app/config.yaml?env=app/prod",
)?;

// The same read into a struct by the file's format, with the
// coercions mogh_config applies.
let config: AppConfig = cicada_loader::load_path_as(
  "cicada://my-app/config.yaml?env=app/prod",
)?;

// An environment stack as a struct, in `.env` syntax, or as
// name-value pairs. An empty list means CICADA_ENVIRONMENTS.
let config: AppConfig =
  cicada_loader::load_env_as(vec!["app/prod".into()])?;
let env_file = cicada_loader::load_env(vec!["app/prod".into()])?;
let vars = cicada_loader::load_env_vars(vec!["app/prod".into()])?;
```

</details>

## Configuration

All configuration is set through environment variables. A variable set but empty (`""`) counts as unset and falls back to the default value where one is defined.

| Variable                                                                  | Default                        | Meaning                                                                                                                                                                                                                                                                            |
| ------------------------------------------------------------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CICADA_CORE_ADDRESS` (alias `CICADA_ADDRESS`)                            | required                       | Core's address. Requests are signed for its host, so it has to be Core's `host` or one of its [`extra_hosts`](./setup/advanced.mdx#signed-request-hosts).                                                                                                                          |
| `CICADA_PRIVATE_KEY`                                                      | `file:/config/keys/cicada.key` | The device's Ed25519 key. Either a `file:` path, or inline as PKCS#8 or exactly 32 raw bytes. Mount the key directory as a volume.                                                                                                                                                 |
| `CICADA_ONBOARDING_KEY` / `_FILE`                                         | none                           | The [onboarding key](./setup/connect-devices.mdx#onboard-with-an-onboarding-key) to register with when Core does not know the device, or a file holding it.                                                                                                                        |
| `CICADA_ONBOARDING_TOKEN` / `_FILE`                                       | none                           | A platform token to onboard with instead of an onboarding key, such as the pod's service account token or a CI job's token. Requires a trusted issuer rule [bound to an onboarding key](./setup/connect-devices.mdx#onboard-with-a-platform-token).                                |
| `CICADA_DEVICE_NAME`                                                      | none                           | The device name. Only used during onboarding.                                                                                                                                                                                                                                      |
| `CICADA_DEVICE_CIDR_WHITELIST`                                            | none                           | Source IP whitelist to onboard with, comma separated. Empty inherits the onboarding key's. Only used during onboarding.                                                                                                                                                            |
| `CICADA_ENVIRONMENTS`                                                     | none                           | The environments used when a load is given none, separated with `,` or `+` as in Periphery's `env=`. Periphery reads the same variable as env file _mount_ specs, so a container running both needs separate environments.                                         |
| `CICADA_RECOVERY_KEY` / `_FILE`                                           | none                           | A single-use [recovery key](./setup/connect-devices.mdx#recovery-keys), used on the first load when Core refuses the device key, or a file holding it. Needs a `file:` key. Remove it once used.                                                                                   |
| `CICADA_KEY_ROTATION_INTERVAL`                                            | off                            | Rotate the device key once it is this old (`30d`, at least `60s`). Implies `CICADA_BACKGROUND`.                                                                                                                                                                                    |
| `CICADA_BACKGROUND`                                                       | unset                          | `true` runs the [background](#background-task) from the first load, and `false` never does. Unset runs it when `CICADA_EXIT_ON_CHANGE` or `CICADA_KEY_ROTATION_INTERVAL` needs it.                                                                                                 |
| `CICADA_EXIT_ON_CHANGE`                                                   | `false`                        | `true` exits the process with code `75` when loaded configuration changes. A number exits with that code instead (`0` included). Implies `CICADA_BACKGROUND`. See [Change notifications](#change-notifications).                                                                   |
| `CICADA_SYNC_DEBOUNCE_MS`                                                 | `500`                          | How long a burst of change notifications settles before re-fetching.                                                                                                                                                                                                               |
| `CICADA_SYNC_INTERVAL`                                                    | off                            | Re-fetch every loaded entry on this interval (`5m`) as a backstop. Each pass re-reads every file (an audited content read each), and environment stacks only when their fingerprint moved. At least `1s`. A shorter value (`0`) is raised to it, so leave it empty to turn it off. |
| `CICADA_WS_SILENCE_TIMEOUT_SECS` / `CICADA_WS_RECONNECT_MAX_BACKOFF_SECS` | `50` / `300`                   | Websocket liveness and reconnection, as for Periphery.                                                                                                                                                                                                                             |
| `CICADA_CORE_TLS_INSECURE_SKIP_VERIFY`                                    | `false`                        | Skip TLS certificate validation of Core. Testing only, since Core is then not authenticated at all.                                                                                                                                                                                |
| `CICADA_CORE_CONNECT_TIMEOUT_SECS` / `CICADA_CORE_REQUEST_TIMEOUT_SECS`   | `5` / `10`                     | Request timeouts.                                                                                                                                                                                                                                                                  |

## Background task

Load on startup alone need no background task. Each one is a signed request to Core, and the key rotates at startup when it is due. The optional **background** adds what Periphery has:

- One websocket to Core, carrying pushed change notifications and the device commands from the device page (**Rotate key**, **Force sync**).
- Scheduled [key rotation](./setup/connect-devices.mdx#key-rotation) on `CICADA_KEY_ROTATION_INTERVAL`, and before a [key max age](./setup/connect-devices.mdx#key-expiry) expires the key.
- A cache of everything loaded.

```mermaid
flowchart LR
  Load["load()"] -->|cache hit, or fetch| Cache
  BG["Background"] -->|refresh| Cache
  Events["Websocket change events"] --> BG
  Commands["Device commands: Rotate key, Force sync"] --> BG
  Rotation["Scheduled key rotation"] --> BG
  Interval["CICADA_SYNC_INTERVAL"] --> BG
  BG <-->|websocket| Core
```

### How to start it

| Start                                | Runs                                                                        | Fits                                                                 |
| ------------------------------------ | --------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `cicada_loader::spawn()`             | Its own thread (`cicada-loader`) with a small single threaded tokio runtime | Applications with and without an async runtime. Never nests runtimes |
| `cicada_loader::run(shutdown).await` | On the application's own tokio runtime, until `shutdown` resolves           | Applications that own a runtime and want the loader's tasks on it    |
| `CICADA_BACKGROUND=true`             | From the first load, with no code                                           | `mogh_config` applications                                           |

The background runs once per process. Once the environment started it, `spawn()` hands back that one, and `run` errors. Check `cicada_loader::background_running()` first. `spawn()` returns a `Handle` with `shutdown()`, `join()` and `stop()`. Dropping the handle detaches the thread, which then lives for the process.

### Cache semantics

- With the background running and connected, a path loaded before is served from the cache. A change event from Core (or a reconnect, or **Force sync**) re-fetches the entries it concerns and replaces what differs, typically within a second.
- Environment stacks are first checked against their fingerprint, so an unrelated change to a shared environment costs no content read.
- While the connection is down (Core unreachable, the device disabled), loads fetch directly again, as without the background. A refused device is refused rather than served stale secrets. The reconnect refreshes everything.
- An entry Core refuses on a refresh (its grant revoked, the file or environment deleted) leaves the cache, so loading it again returns the refusal.

<details>
<summary>The 256-entry declaration limit and failure modes</summary>

- Core subscribes the connection to the change events of what the loader declares: every loaded file and environment stack (what the device page shows under **mounts**). A declaration holds at most 256 entries. Past that it is truncated, keeping one entry per filesystem and environment first. An entry keeps at most 64 environments of its stack. An entry naming a path, filesystem or environment longer than 4096 bytes is left out.
- A process that loads more than 256 entries spread over more filesystems and environments than fit, or a stack of more than 64 environments, cannot get change events for all of them. Every load then fetches from Core.
- Should one of the background's tasks end on its own, the background stops with an error in the log, and loads fetch from Core again.
- An initialization error ends the `spawn()` thread. It is logged, comes back from `Handle::join()`, and every load reports it too. The background may then be started again.

</details>

## Change notifications

The application learns of changes in two ways. Both fire only when loaded contents really changed, or when Core now refuses an entry it served before. A reconnect that finds nothing new is silent. Calling `load` again from either returns the new contents from the cache, so a `mogh_config` reload costs no round trips.

```rust
// A callback: run on a background thread of the loader (never the
// caller's) with the changed entries and what triggered the refresh.
cicada_loader::on_change(|change| {
  println!("configuration changed: {change}");
  // => configuration changed: Event: my-app/config.yaml?env=app/prod
});

// A subscription: blocking `wait(timeout)` (`None` on timeout), or
// async `changed().await`; changes missed while busy coalesce.
let mut changes = cicada_loader::subscribe();
std::thread::spawn(move || loop {
  if let Some(change) = changes.wait(std::time::Duration::from_secs(60)) {
    println!("changed: {change}");
  }
});

let mut changes = cicada_loader::subscribe();
tokio::spawn(async move {
  loop {
    let change = changes.changed().await;
    println!("changed ({:?}): {change}", change.trigger);
  }
});
```

Applications that cannot reload at runtime exit instead, and let their restart policy bring them back with the new configuration.

| `CICADA_EXIT_ON_CHANGE` | Behavior                                                                                                                                                                                       |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `true`                  | After the callbacks ran, the loader logs the change and exits the process with code `75` (`EX_TEMPFAIL`). The code is non-zero, so `restart: on-failure` and `unless-stopped` both restart it. |
| a number                | Exits with that code instead (`0` included).                                                                                                                                                   |
| `false` (default)       | Never exits. The application reloads through `on_change` / `subscribe`.                                                                                                                        |

- The exit is immediate and flushes nothing else. Spans the application's tracing exporter still has queued are lost, unless an `on_change` callback flushes them first (with `mogh_logger`, `mogh_logger::shutdown()`).
- Callbacks run one after the other, before subscribers are notified and before the exit. A callback that panics is contained and logged, and the rest still run. Keep them quick, since a slow callback delays the next refresh.
- Applications that cannot embed the loader at all are reloaded or restarted from the outside. Periphery's [change hooks](./mounts.md#change-hooks) restart a container, call a reload endpoint, run a command or send a signal once a mount's contents changed.

## On the device page

- A connected application shows like a Periphery: connected, last seen, `cicada_loader` and its version.
- Under **mounts**, every file it loaded shows with kind `Loader`, the path inside Cicada as mountpoint (`my-app/config.yaml`, without the scheme or the query), and the filesystem and environments it uses. Every environment stack shows with kind `Loader`, `.env`, and its environments.
- **Rotate key** and **Force sync** work on it. Disabling the device closes its connection and refuses its loads.
