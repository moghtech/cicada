# Application Loader

Applications built in Rust can read their configuration out of Cicada **directly**, with no Periphery agent or mount on the host. The [`cicada_loader`](https://crates.io/crates/cicada_loader) crate loads files with their secrets interpolated, and secret environments themselves, over the Cicada API. Applications built on the [`mogh_config`](https://crates.io/crates/mogh_config) configuration library (such as [Komodo](https://komo.do/)) get the same with no code, by listing `cicada://` paths where they accept configuration files (see the [Komodo example](./intro.md#loading-komodo-configuration-from-cicada)).

- **It authenticates as a Cicada device**: an Ed25519 key pair generated on first use signs every request the way Periphery does, and an onboarding key is presented until Core knows the device.
- **It is a device like any other**: granted access through its [groups](./access-control.md#groups), listed on the device page, cut off by disabling it, recorded in the [audit log](./audit-logs.md), and with the [background](#background) running, [rotating its key](./setup/connect-devices.mdx#key-rotation) and receiving change notifications.
- **It upgrades independently of Core**, the same way Periphery does (see [Upgrading Core and devices](./setup/connect-devices.mdx#upgrading-core-and-devices)).
- **`mogh_config` applications get it with no code**: the library's `cicada` feature loads every `cicada://` path through the loader.

## Paths

A cicada path names the filesystem first (name or id), then the file inside it: `my-app/config.yaml`. In a `mogh_config` path list it carries the `cicada://` scheme, and `?env=` picks the environments to interpolate with, by id or path.

| Path                                          | Loads                                                                                                                                                                                                                                       |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cicada://my-app/config.yaml?env=app/prod`    | `config.yaml` at the root of filesystem `my-app`, interpolated with `app/prod`. A child environment [inherits](./environments.md#environments) its parents, so `app/prod` already covers `app`.                                             |
| `cicada://my-app/config.yaml?env=app/prod+eu` | The same, with `+` layering several environments. Later ones win on secret name collisions, and a child over its ancestors wherever they are listed (see [Layering several environments](./environments.md#layering-several-environments)). |
| `cicada://.env?env=app/prod`                  | The environments in `.env` syntax as Core renders it (the same content as an [environment file mount](./mounts.md#environment-file-mounts)). The path `.env` is reserved for this, and needs at least one environment specified to work.    |
| `cicada://fs_01K6.../config.yaml`             | The same file by filesystem id.                                                                                                                                                                                                             |

### Environments as a configuration source

`cicada://.env?env=app/prod` in a path list loads the environment from Cicada in env file syntax. `mogh_config` then reads the env file next to json / yaml / toml. In addition to basic types environment parsing, it also supports parsing environment variables into lists and nested structures.

| `mogh_config` env source rule                                        | Example                                                                                  |
| -------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Secret names lowercase to struct fields                              | `DB_PASSWORD` fills `db_password`                                                        |
| Values coerce into the field's type, ignoring surrounding whitespace | `PORT=" 8080 "` into a `u16`                                                             |
| Booleans match no matter the capitalization                          | `TRUE`, `False`                                                                          |
| Comma separated lists become lists / vectors                         | `HOSTS="a, b,"` gives `["a", "b"]`                                                       |
| Dots in secret names to represent nested structures                  | `DATABASE.ADDRESS`, `DATABASE.USERNAME` and `DATABASE.PASSWORD` fill a `database` struct |

:::info
Every cicada:// source is taken verbatim: no `${VAR}` or `$(command)` interpolation runs over content that Core already interpolated, so a secret value can never run a command in the application.
:::

<details>
<summary>Names that cannot nest or cause loading to fail</summary>

| `mogh_config` env source rule                                                                                     | Example                                                                                   |
| ----------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| A name with an empty segment (or more than 32 segments) cannot nest and is kept whole as one flat, lowercased key | `.dockerconfigjson`, `A..B`, `A.`: reach it with `#[serde(rename = ".dockerconfigjson")]` |
| A name that is both a value and an object fails the source with an error naming both                              | `DATABASE` next to `DATABASE.ADDRESS`                                                     |
| Two names equal once lowercased fail the source with an error naming both                                         | `DB` and `db`                                                                             |

</details>

## In Rust

```rust
// A file, interpolated with the given environments (an empty list
// means those in CICADA_ENVIRONMENTS).
let contents = cicada_loader::load(
  std::path::Path::new("my-app/config.yaml"),
  vec!["app/prod".into()],
)?;

// An environment stack, read into a struct by the env source rules
// above: names lowercased and nested on dots, values coerced.
#[derive(serde::Deserialize)]
struct Database {
  address: String,
  port: u16,
}
#[derive(serde::Deserialize)]
struct Secrets {
  db_password: String,
  #[serde(default)]
  allowed_hosts: Vec<String>,
  // DATABASE.ADDRESS and DATABASE.PORT
  database: Database,
}
let secrets: Secrets =
  cicada_loader::load_env_as(vec!["app/prod".into()])?;

// Or in `.env` syntax / as name-value pairs.
let env_file = cicada_loader::load_env(vec!["app/prod".into()])?;
let vars = cicada_loader::load_env_vars(vec!["app/prod".into()])?;
```

`load_env_as` follows the `mogh_config` env source rules above, nesting and failures included: both read Core's env file with the [`mogh_env_parser`](https://crates.io/crates/mogh_env_parser) crate, so an environment fills a struct the same way with or without `mogh_config`.

Loads are blocking, process wide, and strict about a refused device:

- Blocking, so under an async runtime they belong in a blocking task; safe to call from several threads, returning `anyhow` errors naming the failing step.
- The first load initializes the loader from the `CICADA_...` environment: key generation, onboarding or recovery, and a key rotation left half done by a previous run.
- While Core refuses the device itself (disabled, an unknown or expired key), a load fails with what Core answered.

<details>
<summary>The bundled blocking client and the 15-second refusal backoff</summary>

- The loader brings `cicada_client`'s blocking client (`cicada_client::sync::CicadaClient`, feature `sync`) and not the async one. The client's features are additive, so an application that also calls Cicada through the async `cicada_client::CicadaClient` keeps awaiting it.
- While Core refuses the device, Core is asked again 15 seconds later at the earliest, however often the application loads: Core counts every refused request against the device's IP.

</details>

## Configuration

Everything is configured through environment variables. A variable set but empty counts as unset, whatever its type, so a compose `VAR: ${VAR}` with the host variable unset keeps the default. The switches (`CICADA_BACKGROUND`, `CICADA_CORE_TLS_INSECURE_SKIP_VERIFY`) take `true` / `false`, `1` / `0`, `yes` / `no` or `on` / `off`, while `CICADA_EXIT_ON_CHANGE` takes `true` / `false` (or `yes` / `no`, `on` / `off`) or an exit code, so `0` and `1` there are exit codes, not off and on.

| Variable                                                                  | Default                        | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ------------------------------------------------------------------------- | ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CICADA_CORE_ADDRESS` (alias `CICADA_ADDRESS`)                            | required                       | Core's address. Requests are signed for its host, so it has to be Core's `host` or one of its [`extra_hosts`](./setup/advanced.mdx#signed-request-hosts).                                                                                                                                                                                                                                                                                                                                                       |
| `CICADA_PRIVATE_KEY`                                                      | `file:/config/keys/cicada.key` | The device's Ed25519 key: a `file:` path (generated when missing, the only kind that can rotate) or an inline key, PKCS#8 (PEM or base64 DER) or exactly 32 raw bytes. The default is not Periphery's `cperiphery.key`, so an application sharing a keys volume with a Periphery is a device of its own. `CICADA_PRIVATE_KEY_FILE=<path>` is the same as `file:<path>`, and wins when both are set, as every `_FILE` variable does. Mount the key directory as a volume so the device persists across restarts. |
| `CICADA_ONBOARDING_KEY` / `_FILE`                                         | none                           | The [onboarding key](./setup/connect-devices.mdx#onboard-with-an-onboarding-key) to register with when Core does not know the device, or a file holding it (the file wins when both are set).                                                                                                                                                                                                                                                                                                                         |
| `CICADA_ONBOARDING_TOKEN` / `_FILE`                                       | none                           | A platform token to onboard with instead of an onboarding key (the pod's service account token, a CI job's), accepted by a trusted issuer rule an onboarding key is [bound to](./setup/connect-devices.mdx#onboard-with-a-platform-token): the token itself, or `file:<path>` read at every onboarding, which the `_FILE` form names the same way. One of the two. |
| `CICADA_DEVICE_NAME`                                                      | none                           | The device name to onboard as.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `CICADA_DEVICE_CIDR_WHITELIST`                                            | none                           | Source ip whitelist to onboard with, comma separated; empty inherits the onboarding key's.                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `CICADA_ENVIRONMENTS`                                                     | none                           | The environments (by id or path) used when a load is given none, separated with `,` or `+` as in Periphery's `env=`. Periphery reads the same name as env file _mount_ specs, so a container running both needs separate environments.                                                                                                                                                                                                                                                                          |
| `CICADA_RECOVERY_KEY` / `_FILE`                                           | none                           | A single-use [recovery key](./setup/connect-devices.mdx#recovery-keys), used on the first load when Core refuses the device key, or a file holding it (the file wins when both are set). Needs a `file:` key. Remove it once used.                                                                                                                                                                                                                                                                              |
| `CICADA_KEY_ROTATION_INTERVAL`                                            | off                            | Rotate the device key once it is this old (`30d`, at least `60s`). Implies `CICADA_BACKGROUND`.                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `CICADA_BACKGROUND`                                                       | unset                          | `true` runs the [background](#background) from the first load, `false` never does; unset runs it when `CICADA_EXIT_ON_CHANGE` or `CICADA_KEY_ROTATION_INTERVAL` needs it.                                                                                                                                                                                                                                                                                                                                       |
| `CICADA_EXIT_ON_CHANGE`                                                   | `false`                        | `true` exits the process with code `75` when loaded configuration changes, a number with that code (`0` included: it exits too). Implies `CICADA_BACKGROUND`. See [Change notifications](#change-notifications).                                                                                                                                                                                                                                                                                                |
| `CICADA_SYNC_DEBOUNCE_MS`                                                 | `500`                          | How long a burst of change notifications settles before re-fetching.                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `CICADA_SYNC_INTERVAL`                                                    | off                            | Re-fetch every loaded entry on this interval (`5m`) as a backstop. Each pass re-reads every file (an audited content read each), and environment stacks only when their fingerprint moved. At least `1s`: a shorter one (`0`) is raised to it, so leave it empty to turn it off.                                                                                                                                                                                                                                |
| `CICADA_WS_SILENCE_TIMEOUT_SECS` / `CICADA_WS_RECONNECT_MAX_BACKOFF_SECS` | `50` / `300`                   | Websocket liveness and reconnection, as for Periphery.                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `CICADA_CORE_TLS_INSECURE_SKIP_VERIFY`                                    | `false`                        | Skip TLS certificate validation of Core. Testing only: Core is then not authenticated at all.                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `CICADA_CORE_CONNECT_TIMEOUT_SECS` / `CICADA_CORE_REQUEST_TIMEOUT_SECS`   | `5` / `10`                     | Request timeouts.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |

<details>
<summary>Private key values that fail the load</summary>

- A raw `CICADA_PRIVATE_KEY` shorter than 32 bytes, which anyone could find from the public key, fails the load.
- An existing empty key file fails the load rather than standing in for the all-zero key everyone knows.

</details>

## Background

Loads alone need no background: each one is a signed request to Core, and the key rotates at startup when it is due. The optional **background** adds what Periphery has: one websocket to Core carrying pushed change notifications and the device commands from the device page (**Rotate key**, **Force sync**), scheduled [key rotation](./setup/connect-devices.mdx#key-rotation) on `CICADA_KEY_ROTATION_INTERVAL` and before a [key max age](./setup/connect-devices.mdx#key-expiry) expires the key, and a cache of everything loaded.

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
| `cicada_loader::spawn()`             | Its own thread (`cicada-loader`) with a small single threaded tokio runtime | Applications with and without an async runtime; never nests runtimes |
| `cicada_loader::run(shutdown).await` | On the application's own tokio runtime, until `shutdown` resolves           | Applications that own a runtime and want the loader's tasks on it    |
| `CICADA_BACKGROUND=true`             | From the first load, with no code                                           | `mogh_config` applications                                           |

It runs once per process: once the environment started it, `spawn()` hands back that one, and `run` errors (check `cicada_loader::background_running()` first). `spawn()` returns a `Handle` with `shutdown()`, `join()` and `stop()`; dropping it detaches the thread, which then lives for the process.

### Cache semantics

- With the background running and connected, a path loaded before is served from the cache; a change event from Core (or a reconnect, or **Force sync**) re-fetches the entries it concerns and replaces what differs, typically within a second.
- Environment stacks are first checked against their fingerprint, so an unrelated change to a shared environment costs no content read.
- While the connection is down (Core unreachable, the device disabled) loads fetch directly again, as without the background, so a refused device is refused rather than served stale secrets; the reconnect refreshes everything.
- An entry Core refuses on a refresh (its grant revoked, the file or environment deleted) leaves the cache, so loading it again returns the refusal.

<details>
<summary>The 256-entry declaration limit and failure modes</summary>

- Core subscribes the connection to the change events of what the loader declares: every loaded file and environment stack (what the device page shows under **mounts**). A declaration holds at most 256 entries; past that it is truncated, keeping one entry per filesystem and environment first. An entry keeps at most 64 environments of its stack, and one naming a path, filesystem or environment longer than 4096 bytes is left out of it.
- A process that loads more than 256 entries spread over more filesystems and environments than fit, or a stack of more than 64 environments, cannot get change events for all of them, and then every load fetches from Core.
- Should one of the background's tasks end on its own, the background stops with an error in the log and loads fetch from Core again.
- An initialization error ends the `spawn()` thread, is logged, comes back from `Handle::join()`, and every load reports it too; the background may then be started again.

</details>

## Change notifications

The application learns of changes two ways, both firing only when loaded contents really changed, or Core now refuses an entry it served before (a reconnect that finds nothing new is silent). Calling `load` again from either returns the new contents from the cache, so a `mogh_config` reload costs no round trips.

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

Applications that cannot reload at runtime exit instead and let their restart policy bring them back with the new configuration.

| `CICADA_EXIT_ON_CHANGE` | Behavior                                                                                                                                                                          |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `true`                  | After the callbacks ran, the loader logs the change and exits the process with code `75` (`EX_TEMPFAIL`, non-zero so `restart: on-failure` and `unless-stopped` both restart it). |
| a number                | Exits with that code instead (`0` included).                                                                                                                                      |
| `false` (default)       | Never exits: the application reloads through `on_change` / `subscribe`.                                                                                                           |

- The exit is immediate and flushes nothing else, so spans the application's tracing exporter still has queued are lost unless an `on_change` callback flushes them first (with `mogh_logger`, `mogh_logger::shutdown()`).
- Callbacks run one after the other, before subscribers are notified and before the exit; a callback that panics is contained and logged, and the rest still run. Keep them quick: a slow callback delays the next refresh.
- Applications that cannot embed the loader at all are reloaded or restarted from the outside: Periphery's [change hooks](./mounts.md#change-hooks) restart a container, call a reload endpoint, run a command or send a signal once a mount's contents changed.

## On the device page

- A connected application shows like a Periphery: connected, last seen, `cicada_loader` and its version.
- Under **mounts**, every file it loaded (kind `Loader`, the cicada path as mountpoint, the filesystem and environments it uses) and every environment stack (kind `Loader`, `.env`, the environments).
- **Rotate key** and **Force sync** work on it, and disabling the device closes its connection and refuses its loads.
