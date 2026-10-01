# Application Loader

Applications built in Rust can read their configuration out of Cicada **directly**, with no Periphery agent or mount on the host: the [`cicada_loader`](https://crates.io/crates/cicada_loader) crate loads files with their secrets interpolated, and secret environments themselves, over the Cicada API. Applications built on the [`mogh_config`](https://crates.io/crates/mogh_config) configuration library (such as [Komodo](https://komo.do/)) get the same with no code, by listing `cicada://` paths where they accept configuration files (see the [Komodo example](../intro.md#loading-komodo-configuration-from-cicada)). Cicada's own Core and Periphery build `mogh_config` without its `cicada` feature, so they do not take `cicada://` configuration paths.

The process authenticates as a Cicada **device**, with an Ed25519 key pair it generates on first use and an onboarding key it presents until Core knows it. From there it is a device like any other: granted access by [policy](../access-control.md) through its groups, listed on the device page, cut off by disabling it, recorded in the [audit log](../audit-logs.md), and, with the background running, [rotating its key](./connect-devices.mdx#key-rotation) and receiving change notifications. It signs its requests the way Periphery does, and upgrades independently of Core the same way (see [Upgrading Core and devices](./connect-devices.mdx#upgrading-core-and-devices)). An application loading through `mogh_config` gets the loader from it.

## Paths

A cicada path names the filesystem first (name or id), then the file inside it: `my-app/config.yaml`. In a `mogh_config` path list it is `cicada://my-app/config.yaml?env=app/prod`, where `?env=` picks the environments to interpolate with, by id or path. A child environment [inherits](../secrets.md#environments) its parents, so `app/prod` already covers `app`; `+` layers several environments (later ones win on secret name collisions).

The path `.env` is reserved: it loads the given environments themselves, merged in order, in `.env` syntax as Core renders it (see [environment file mounts](../mounts.md#environment-file-mounts) for the same content on disk). mogh_config takes every cicada source verbatim: no `${VAR}` or `$(command)` interpolation runs over content that Core already interpolated, so a secret value can never run a command in the application. `cicada://.env?env=app/prod` in a path list is an environment stack as a configuration source: mogh_config reads env file syntax next to json / yaml / toml with envy-like rules, a little more lenient (secret names lowercase to struct fields, values coerce into the field's type with surrounding whitespace ignored and booleans matched in any case, comma separated lists become vectors with entries trimmed and empty ones dropped), and dots in secret names nest, so `DATABASE.ADDRESS`, `DATABASE.USERNAME` and `DATABASE.PASSWORD` fill a `database` struct. A name that cannot nest because it has an empty segment (`.dockerconfigjson`, `A..B`, `A.`) is kept whole as one flat, lowercased key (reach it with `#[serde(rename = ".dockerconfigjson")]`), while a name that is both a value and an object (`DATABASE` next to `DATABASE.ADDRESS`) or two names equal once lowercased (`DB` and `db`) fail the source with an error naming both. That nesting is the `mogh_config` source's: `load_env_as` in Rust (below) stays flat. Secret names may contain dots (Core only refuses what env syntax cannot carry), but tools reading the same environment as a real `.env` file, compose `env_file:` or systemd, do not accept them. A filesystem that happens to be called `.env` stays addressable by its id.

## In Rust

```rust
// A file, interpolated with the given environments (an empty list
// means those in CICADA_ENVIRONMENTS).
let contents = cicada_loader::load(
  std::path::Path::new("my-app/config.yaml"),
  vec!["app/prod".into()],
)?;

// An environment stack, deserialized the way `envy` reads the
// process environment.
#[derive(serde::Deserialize)]
struct Secrets {
  db_password: String,
  port: u16,
  #[serde(default)]
  allowed_hosts: Vec<String>,
}
let secrets: Secrets =
  cicada_loader::load_env_as(vec!["app/prod".into()])?;

// Or in `.env` syntax / as name-value pairs.
let env_file = cicada_loader::load_env(vec!["app/prod".into()])?;
let vars = cicada_loader::load_env_vars(vec!["app/prod".into()])?;
```

`load_env_as` is plain `envy`: list entries are not trimmed and empty ones are kept, booleans must be lowercase `true` / `false`, and names do not nest on dots (`DATABASE.PASSWORD` stays one flat name), unlike the `cicada://.env` source of `mogh_config` above.

Loads are blocking (under an async runtime they belong in a blocking task), safe to call from several threads, and return `anyhow` errors naming the failing step. The first load initializes the loader from the `CICADA_...` environment: key generation, onboarding or recovery, and a key rotation left half done by a previous run. While Core refuses the device itself (disabled, an unknown or expired key), a load fails with what Core answered and Core is asked again 15 seconds later at the earliest, however often the application loads: Core counts every refused request against the device's IP.

## Configuration

Everything is configured through environment variables. A variable set but empty counts as unset, whatever its type, so a compose `VAR: ${VAR}` with the host variable unset keeps the default. The switches (`CICADA_BACKGROUND`, `CICADA_CORE_TLS_INSECURE_SKIP_VERIFY`) take `true` / `false`, `1` / `0`, `yes` / `no` or `on` / `off`. `CICADA_EXIT_ON_CHANGE` takes `true` / `false` (or `yes` / `no`, `on` / `off`) or an exit code, so `0` and `1` there are exit codes, not off and on.

| Variable | Default | Meaning |
|---|---|---|
| `CICADA_CORE_ADDRESS` (alias `CICADA_ADDRESS`) | required | The address of Core. Requests are signed for its host, so it has to be an address Core is configured with: its `host`, or one of its [`extra_hosts`](./advanced.mdx#signed-request-hosts). |
| `CICADA_PRIVATE_KEY` | `file:/config/keys/cperiphery.key` | The device key, an Ed25519 key: a `file:` path (generated when missing, the only kind that can rotate) or an inline key. `CICADA_PRIVATE_KEY_FILE=<path>` is the same as `file:<path>`. An existing empty key file makes loading fail, rather than standing in for the all-zero key everyone knows. Mount the key directory as a volume so the device persists across restarts. |
| `CICADA_ONBOARDING_KEY` / `_FILE` | none | The [onboarding key](./connect-devices.mdx#create-an-onboarding-key) to register with when Core does not know the device, or a file holding it (the key wins when both are set). |
| `CICADA_DEVICE_NAME` | none | The device name to onboard as. |
| `CICADA_DEVICE_CIDR_WHITELIST` | none | Source ip whitelist to onboard with, comma separated; empty inherits the onboarding key's. |
| `CICADA_ENVIRONMENTS` | none | The environments (by id or path) used when a load is given none, separated with `,` or `+` as in Periphery's `env=`. Periphery reads the same name as env file *mount* specs, so a container running both needs separate environments. |
| `CICADA_RECOVERY_KEY` / `_FILE` | none | A single-use [recovery key](./connect-devices.mdx#recovery-keys), used on the first load when Core refuses the device key, or a file holding it (the key wins when both are set). Remove it once used. |
| `CICADA_KEY_ROTATION_INTERVAL` | off | Rotate the device key once it is this old (`30d`, at least `60s`). Implies `CICADA_BACKGROUND`. |
| `CICADA_BACKGROUND` | unset | `true` runs the [background](#background) from the first load, `false` never does; unset runs it when `CICADA_EXIT_ON_CHANGE` or `CICADA_KEY_ROTATION_INTERVAL` needs it. |
| `CICADA_EXIT_ON_CHANGE` | `false` | `true` exits the process with code `75` when loaded configuration changes, a number with that code (`0` included: it exits too). Implies `CICADA_BACKGROUND`. |
| `CICADA_SYNC_DEBOUNCE_MS` | `500` | How long a burst of change notifications settles before re-fetching. |
| `CICADA_SYNC_INTERVAL` | off | Re-fetch every loaded entry on this interval (`5m`) as a backstop; each pass re-reads every file (an audited content read each), and environment stacks only when their fingerprint moved. |
| `CICADA_WS_SILENCE_TIMEOUT_SECS` / `CICADA_WS_RECONNECT_MAX_BACKOFF_SECS` | `50` / `300` | Websocket liveness and reconnection, as for Periphery. |
| `CICADA_CORE_TLS_INSECURE_SKIP_VERIFY` | `false` | Skip TLS certificate validation of Core. Testing only: Core is then not authenticated at all. |
| `CICADA_CORE_CONNECT_TIMEOUT_SECS` / `CICADA_CORE_REQUEST_TIMEOUT_SECS` | `5` / `10` | Request timeouts. |

## Background

Loads alone need no background: each one is a signed request to Core, and the key rotates at startup when it is due. The optional **background** adds what Periphery has: one websocket to Core carrying pushed change notifications and the device commands from the device page (**Rotate key**, **Force sync**), scheduled [key rotation](./connect-devices.mdx#key-rotation) on `CICADA_KEY_ROTATION_INTERVAL` and before a [key max age](./connect-devices.mdx#key-expiry) expires the key, and a cache of everything loaded.

It starts with `cicada_loader::spawn()` (its own thread with a small tokio runtime, so it fits applications with and without an async runtime), with `cicada_loader::run(shutdown).await` on the application's own tokio runtime, or with `CICADA_BACKGROUND=true` from the first load, which is how a `mogh_config` application gets it with no code. It runs once per process: once the environment started it, `spawn()` hands back that one, and `run` errors (check `cicada_loader::background_running()` first). Should one of its tasks end on its own, the background stops with an error in the log and loads fetch from Core again.

With the background running and connected, a path loaded before is served from the cache, which the background keeps current: a change event from Core (or a reconnect, or **Force sync**) re-fetches the entries it concerns and replaces what differs, typically within a second. Environment stacks are first checked against their fingerprint, so an unrelated change to a shared environment costs no content read. While the connection is down (Core unreachable, the device disabled) loads fetch directly again, as without the background, so a refused device is refused rather than served stale secrets; the reconnect refreshes everything. An entry Core refuses on a refresh (its grant revoked, the file or environment deleted) leaves the cache, so loading it again returns the refusal. A process that loads more than 256 entries spread over more filesystems and environments than fit in its declaration to Core cannot get change events for all of them, and then every load fetches.

## Change notifications

The application learns of changes two ways, both firing only when loaded contents really changed, or Core now refuses an entry it served before (a reconnect that finds nothing new is silent):

- `cicada_loader::on_change(|change| ...)` registers a callback, run on a background thread of the loader (never the caller's), naming the changed entries and what triggered the refresh.
- `cicada_loader::subscribe()` returns a subscription with a blocking `wait(timeout)` and an async `changed().await`, coalescing what it missed while busy.

Calling `load` again from either returns the new contents from the cache, so a `mogh_config` reload costs no round trips.

Applications that cannot reload at runtime set `CICADA_EXIT_ON_CHANGE=true`: after the callbacks ran, the loader logs the change and exits the process with code `75` (`EX_TEMPFAIL`, non-zero so `restart: on-failure` and `unless-stopped` both restart it), and the container comes back with the new configuration. A number instead of `true` picks the exit code. The exit is immediate and flushes nothing else, so spans the application's tracing exporter still has queued are lost unless an `on_change` callback flushes them first (with `mogh_logger`, `mogh_logger::shutdown()`).

Applications that cannot embed the loader at all are reloaded or restarted from the outside: Periphery's [change hooks](../mounts.md#reload-and-restart-hooks) restart a container, call a reload endpoint, run a command or send a signal once a mount's contents changed.

## On the device page

A connected application shows on its device page like a Periphery: connected, last seen, `cicada_loader` and its version, and under **mounts** every file it loaded (kind `Loader`, the cicada path as mountpoint, the filesystem and environments it uses) and every environment stack (kind `Loader`, `.env`, the environments). **Rotate key** and **Force sync** work on it, and disabling the device closes its connection and refuses its loads.
