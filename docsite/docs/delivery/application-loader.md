# Application Loader

Applications using the [`mogh_config`](https://crates.io/crates/mogh_config) library (such as [Komodo](https://komo.do/)) can read their configuration out of Cicada **directly**, acting as [Cicada Devices](../setup/connect-devices.mdx#managing-devices). They onboard with an [onboarding key or token](../setup/connect-devices.mdx#onboard-with-an-onboarding-key) and authenticate afterwards using their locally generated Ed25519 key pair. They support [key rotations](../setup/connect-devices.mdx#key-rotation), [device recovery](../setup/connect-devices.mdx#recovery-keys), and [change notifications](#change-notifications). Like all devices, they are given a name during onboarding, listed with status on the device page, and granted access via [groups](../access-control/index.md#implied-access). All of their reads are available in the [audit log](../access-control/audit-logs.md). See the [Komodo example](../intro.md#loading-komodo-configuration-from-cicada).

## Paths

A `cicada://` path can specify either a [combination of environments](../environments.md#combining-environments) or an [interpolated file](../filesystems.md#templating).

| Path                                                  | Description                                                                                                                                                                                                                                                                                                             |
| ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cicada://.env?env=app/prod`                          | Loads the `app/prod` environment in `.env` syntax.                                                                                                                                                                                                                                                                      |
| `cicada://my-app/config.yaml?env=app/prod`            | Loads `config.yaml` at the root of filesystem `my-app`, interpolated with secrets from the `app/prod` environment.                                                                                                                                                                                                      |
| `cicada://fs_01K6.../config.yaml?env=app/prod`        | The same as above, by filesystem id.                                                                                                                                                                                                                                                                                    |
| `cicada://my-app/config.yaml?env=app/prod+eu`         | Use `+` to layer several environments. Environments later in the list win on collisions. See [Combining environments](../environments.md#combining-environments).                                                                                                                                                       |
| `cicada://.env?env=app/prod&keys=DB_PASSWORD+DB_USER` | Loads only the secrets `DB_PASSWORD` and `DB_USER` of `app/prod`. Only changes to secrets given here trigger a change notification. If `app/prod` does not have a secret matching all keys, the load gives an error. `keys=` is used with `.env` paths (cicada environments). Use `+` to separate multiple secret keys. |

### Environments as a configuration source

`cicada://.env?env=app/prod` in a path list loads the environment from Cicada in env file syntax. `mogh_config` then parses the env file into a typed structure representing the app configuration. Beyond support for parsing basic types, it also supports parsing lists and nested structures from the environment variables.

| Env parsing rule                                                     | Example                                                                                   |
| -------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Variable names are lowercased to fill struct fields                  | `DB_PASSWORD` fills `db_password`                                                         |
| Values coerce into the field's type, ignoring surrounding whitespace | `PORT=" 8080 "` parses into the number `8080`                                             |
| Booleans match no matter the capitalization                          | `TRUE`, `False`                                                                           |
| Comma separated values can parse as lists / vectors                  | `HOSTS="a, b,"` gives `["a", "b"]`                                                        |
| Dots in secret names represent nested structures                     | `DATABASE.ADDRESS`, `DATABASE.USERNAME`, and `DATABASE.PASSWORD` fill a `database` struct |

## Rust example

Enable the `cicada` feature of `mogh_config` and list `cicada://` paths next to local files. The `ConfigLoader` is initialized from the environment variable `CONFIG_PATHS`, with each app deployment deciding what configuration to load through this variable.

```toml
# Cargo.toml
mogh_config = { version = "5", features = ["cicada"] }
```

```sh
# Local defaults, then the dev environment from cicada.
# Later paths override earlier ones.
CONFIG_PATHS=./local-defaults.toml,cicada://.env?env=app/dev
```

```rust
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

`mogh_config` loads `cicada://` paths using the [`cicada_loader`](https://crates.io/crates/cicada_loader) crate. The loader connects to Cicada as the device and fetches the file, and `mogh_config` then parses the contents into a generic form. It selects the parsing method by the file's name, so `config.yaml` is read as yaml and `.env` as an env file. From there the sources are merged together, with entries appearing later in the list overriding previous ones. The final merged object is then parsed into the requested type (`AppConfig`).

#### Additional notes

- The load blocks, so call `load` before the async runtime starts, or inside a blocking task. On a runtime thread it panics in debug builds and blocks the worker in release builds.
- The first load initializes the loader from the `CICADA_*` environment. This covers key generation, onboarding, or recovery.
- While Cicada Core is unreachable or refuses the connection (device disabled, or an unknown / expired key), the load fails with the reason logged.

## Configuration

All configuration is set through environment variables. A variable set but empty (`""`) counts as unset and falls back to the default value where one is defined.

| Variable                                                                  | Default                        | Meaning                                                                                                                                                                                                                                                                                                             |
| ------------------------------------------------------------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CICADA_ADDRESS`                                                          | required                       | Cicada's address. Requests are signed for its host, so it has to match Cicada's `host` or one of its [`extra_hosts`](../setup/advanced.mdx#signed-request-hosts).                                                                                                                                                   |
| `CICADA_PRIVATE_KEY` / `_FILE`                                            | `file:/config/keys/cicada.key` | The device's Ed25519 key. Either a `file:` path, or inline as PKCS#8 or exactly 32 raw bytes. Mount the key directory as a volume. `CICADA_PRIVATE_KEY_FILE` just gives the path of the key file.                                                                                                                   |
| `CICADA_ONBOARDING_KEY` / `_FILE`                                         | none                           | The [onboarding key](../setup/connect-devices.mdx#onboard-with-an-onboarding-key) to register with when Cicada does not know the device, or a file holding it.                                                                                                                                                      |
| `CICADA_ONBOARDING_TOKEN` / `_FILE`                                       | none                           | A platform token to onboard with instead of an onboarding key, such as the pod's service account token or a CI job's token. Requires a trusted issuer rule [bound to an onboarding key](../setup/connect-devices.mdx#onboard-with-a-platform-token).                                                                |
| `CICADA_DEVICE_NAME`                                                      | none                           | The device name. Only used during onboarding.                                                                                                                                                                                                                                                                       |
| `CICADA_DEVICE_CIDR_WHITELIST`                                            | none                           | Source IP whitelist to onboard with, comma separated. Empty inherits the onboarding key's. Only used during onboarding.                                                                                                                                                                                             |
| `CICADA_RECOVERY_KEY` / `_FILE`                                           | none                           | A single-use [recovery key](../setup/connect-devices.mdx#recovery-keys), used on the first load when Cicada refuses the device key. Requires a `file:` type private key. The loader does not use it with a key file in `/run/secrets/`.                                                                             |
| `CICADA_KEY_ROTATION_INTERVAL`                                            | off                            | Rotate the device key once it is this old (`30d`, at least `60s`). Requires a `file:` key. The loader does not rotate a key file in `/run/secrets/` (refer to [Key rotation](../setup/connect-devices.mdx#key-rotation)). Starts the [background task](#background-task).                                           |
| `CICADA_EXIT_ON_CHANGE`                                                   | `false`                        | `true` shuts the process down when loaded configuration changes: `SIGTERM` when the application handles it, else an exit with code `75`. A number exits with that code instead. A signal name sends that signal. Starts the [background task](#background-task). See [Change notifications](#change-notifications). |
| `CICADA_SIGNAL_ON_CHANGE`                                                 | none                           | The same setting under the name that reads naturally for other signals such as `SIGHUP`. Set one of the two.                                                                                                                                                                                                        |
| `CICADA_EXIT_GRACE_SECS`                                                  | `30`                           | How long a graceful shutdown may take before the loader exits the process with the code itself. `0` skips the signal and exits at once.                                                                                                                                                                             |
| `CICADA_DISABLE_HOOK_REPORTS`                                             | `false`                        | Set to `true` to stop the reports to Cicada about `CICADA_EXIT_ON_CHANGE`. Refer to [Change notifications](#change-notifications).                                                                                                                                                                                  |
| `CICADA_SYNC_DEBOUNCE_MS`                                                 | `500`                          | How long a burst of change notifications settles before re-fetching.                                                                                                                                                                                                                                                |
| `CICADA_SYNC_INTERVAL`                                                    | off                            | Re-check every loaded entry on this interval (`5m`) as a backstop. A pass reads contents only for entries whose metadata or fingerprint moved. At least `1s`. A shorter value (`0`) is raised to it, so leave it empty to turn it off.                                                                              |
| `CICADA_WS_SILENCE_TIMEOUT_SECS` / `CICADA_WS_RECONNECT_MAX_BACKOFF_SECS` | `50` / `300`                   | Websocket liveness and reconnection, as for Periphery.                                                                                                                                                                                                                                                              |
| `CICADA_TLS_INSECURE_SKIP_VERIFY`                                         | `false`                        | Skip TLS certificate validation of Cicada. Testing only.                                                                                                                                                                                                                                                            |
| `CICADA_CONNECT_TIMEOUT_SECS` / `CICADA_REQUEST_TIMEOUT_SECS`             | `5` / `10`                     | Request timeouts.                                                                                                                                                                                                                                                                                                   |

## Background task

Just loading configuration on application startup doesn't require the background task, only a few signed requests to Cicada to onboard and pull the configuration. The optional **background task** adds additional features:

- Holds a websocket to Cicada carrying [change notifications](#change-notifications), shows up as `Connected` on the device page.
- Scheduled [key rotation](../setup/connect-devices.mdx#key-rotation) on `CICADA_KEY_ROTATION_INTERVAL` (and before a [key max age](../setup/connect-devices.mdx#key-expiry) expires the key).

The background task starts on its own the first time something needs it. That is a change hook, `CICADA_EXIT_ON_CHANGE`, `CICADA_KEY_ROTATION_INTERVAL`, or a device key that expires under a max age. An application that wants it for its own sake calls `mogh_config::cicada_loader::spawn()`.

```mermaid
flowchart LR
  Startup["Configuration at startup"]
  Events["Websocket change events"]
  Rotation["Scheduled key rotation"]
  subgraph App
    Config["App Config"]
    Keys["Device Keys"]
    Load["load()"] -->|one time| Config
    BG["Background task"] -->|restart / change hooks| Config
    BG -->|rotate keys| Keys
  end
  Startup --> Load
  Events --> BG
  Rotation --> BG
```

## Change notifications

With the background task running, a `mogh_config` application hears of changes from Cicada over the websocket.

The simplest way to handle changes is for the application to shut down gracefully, allowing the runtime restart policy to bring it back up. `mogh_config` applications support `CICADA_EXIT_ON_CHANGE` without any additional code changes or setup:

| `CICADA_EXIT_ON_CHANGE` | Behavior                                                                                                                                                                                                                                                                                            |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `true`                  | Changes trigger a graceful shutdown. The loader sends the process `SIGTERM` or `SIGINT`, so its regular shutdown process runs. An application that handles neither signal will exit immediately with code `75`. A process still running after `CICADA_EXIT_GRACE_SECS` is exited with `75` as well. |
| A signal name           | The loader sends the process this signal on changes. `SIGHUP`, `SIGUSR1`, or `SIGUSR2` suit an application that reloads on a signal. `SIGTERM`, `SIGINT`, or `SIGQUIT` trigger a shutdown as above.                                                                                                 |
| `false` (default)       | Changes do not trigger any signals or process exits. The application can still [handle changes without restarting](#custom-change-handlers), or be restarted manually.                                                                                                                              |

- The exit code decides whether the restart policy brings the application back. After a graceful shutdown, the code comes from the application and is often `0`. Docker's `restart: on-failure` does not restart on `0`, so use `unless-stopped` or `always`. Kubernetes restarts a Deployment's container whatever the code. systemd needs `Restart=always`.
- An application that reloads on a signal will call `ConfigLoader::load` again from its handler. With the background task running the loader already holds the new contents in its cache, so the reload costs no round trips.
- The reason is logged before the loader sends the change signal or exits the process.
- The loader sends a report to Cicada before it sends the signal or exits the process. The device page shows the reports in the **Hook Runs** section, the same as the reports of the Periphery [change hooks](./change-hooks.md#run-history). If the application continues to operate after `CICADA_EXIT_GRACE_SECS`, the loader sends one more report with an error.

### Custom change handlers

An application learns of each change by adding change hooks or subscribing to the change stream, both of which enable the background task. Applications can use these to handle changes as required, such as by applying the new configuration.

A change notification only names what changed, but does not carry the updated contents inline. The application gets them by invoking the `ConfigLoader` again, which merges the configuration again with the updated contents already contained within its cache.

```rust
// Add a callback, run on a background thread of the loader with the
// changed entries. A callback that panics is contained and logged,
// while the rest still run.
mogh_config::cicada_loader::on_change(|change| {
  println!("configuration changed: {change}");
  match reload() {
    Ok(()) => println!("loaded and applied new configuration"),
    Err(e) => eprintln!("failed to load new configuration: {e}"),
  }
});

// Handle the change stream in sync contexts with .wait(timeout)
let mut changes = mogh_config::cicada_loader::subscribe();
std::thread::spawn(move || loop {
  if let Some(change) = changes.wait(std::time::Duration::from_secs(60)) {
    println!("changed: {change}");
    match reload() {
      Ok(()) => println!("loaded and applied new configuration"),
      Err(e) => eprintln!("failed to load new configuration: {e}"),
    }
  }
});

// Handle the change stream in async contexts with .changed(). A load
// blocks, so give it a blocking task.
let mut changes = mogh_config::cicada_loader::subscribe();
tokio::spawn(async move {
  loop {
    let change = changes.changed().await;
    println!("changed ({:?}): {change}", change.trigger);
    match tokio::task::spawn_blocking(reload).await {
      Ok(Ok(())) => println!("loaded and applied new configuration"),
      Ok(Err(e)) => eprintln!("failed to load new configuration: {e}"),
      // Should handle other cases but its not important
      // for this example
      _ => {}
    }
  }
});

/// Loads and applies the new configuration
fn reload() -> Result<(), mogh_config::Error> {
  // The loader keeps every loaded entry current in its cache,
  // so calling the loader again after a change doesn't
  // make any additional reads to Cicada.
  let config: AppConfig = mogh_config::ConfigLoader::from_env()?.load()?;

  // Apply the new configuration here. Swap it into a shared value (eg ArcSwap),
  // or send it over a channel.

  Ok(())
}
```
