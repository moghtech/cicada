# Cicada Loader

Enable applications to load their configuration straight from
[Cicada](https://github.com/moghtech/cicada): files interpolated
with secrets, and secret environments themselves. The process
authenticates as a Cicada **device** with its own key pair, and is a
device like any other: granted access through its groups, listed on
the device page, rotating its key, recovering with a recovery key,
notified of changes.

What to load is a `cicada://` path, this crate's syntax:
`cicada://my-app/config.yaml?env=app/prod` is a file (the filesystem
first, by name or id, then the file inside it) interpolated with the
environment `app/prod`, and `cicada://.env?env=app/prod` the
environment itself as an env file. Environments are addressed by id
or path (`app/prod`): they form a tree and a child inherits its
parents, so `app/prod` alone covers `app`. `+` layers several
(`env=app/prod+app2/prod`), later wins on collisions, and a child
always wins over its ancestors. See [Paths](#paths).

Through `mogh_config` (feature `cicada`), the same paths do the same
with no code: listed wherever the application takes config files,
each is handed to this crate as written.

## Example

```rust
#[derive(serde::Deserialize)]
struct Env {
  /// A `cicada://` path, eg. `cicada://my-app/config.yaml?env=app/prod`.
  cicada_path: String,
}
let env = envy::from_env::<Env>()?;

// The contents of the file, interpolated with the environments of
// its `?env=` query. Parses the `CICADA_...` env vars for config on
// the first call, onboarding the device when Core does not know it
// yet.
let contents = cicada_loader::load_path(&env.cicada_path)?;

// Or read into a struct by the file's format (toml, yaml, json or
// an env file), with the coercions `mogh_config` applies to every
// source (a `port = "8080"` fills a `u16`), so the struct fills the
// same whether the path is listed with `mogh_config` or loaded here.
let config: AppConfig = cicada_loader::load_path_as(&env.cicada_path)?;

// The environments themselves, deserialized into a struct the way
// `mogh_config` reads a `cicada://.env` source (both parse Core's
// env file with `mogh_env_parser`): names lowercased to match
// fields, dots nesting (`DATABASE.PORT` fills a `database` struct),
// values coerced (numbers, booleans in any case, comma separated
// lists trimmed, `Option`, unit enum variants).
#[derive(serde::Deserialize)]
struct Secrets {
  db_password: String,
  port: u16,
}
let secrets: Secrets =
  cicada_loader::load_path_as("cicada://.env?env=app/prod")?;

// A parsed path, to look at or load more than once.
let path = cicada_loader::CicadaPath::parse(&env.cicada_path)?;
println!("loading {} from {:?}", path.path().display(), path.environments());
let contents = path.load()?;

// The path inside Cicada and the environments apart: a file (an
// empty list loads it as written, with no environment), the
// environments in `.env` syntax, as a struct, or as name / value
// pairs.
let contents = cicada_loader::load(
  std::path::Path::new("my-app/config.yaml"),
  vec!["app/prod".into()],
)?;
let env_file = cicada_loader::load_env(vec!["app/prod".into()])?;
let secrets: Secrets = cicada_loader::load_env_as(vec!["app/prod".into()])?;
let vars = cicada_loader::load_env_vars(vec!["app/prod".into()])?;

// Change hooks. Registering one starts the background thread, which
// holds the websocket to Core (change notifications, device
// commands) and rotates the key on schedule; `spawn` hands back a
// handle to it, to stop or join.
cicada_loader::on_change(|change| {
  println!("configuration changed: {change}");
});
// Or wait for changes where it suits the application.
let mut changes = cicada_loader::subscribe();
if let Some(change) = changes.wait(std::time::Duration::from_secs(60)) {
  // reload: `load` now returns the new contents from the cache
}
```

Loads return `anyhow::Result`s and are blocking: under an async
runtime they belong in a blocking task. They are safe to call from
several threads at once. The background starts on its own, once per
process, the first time something needs it: a change hook,
`CICADA_EXIT_ON_CHANGE` / `CICADA_SIGNAL_ON_CHANGE`,
`CICADA_KEY_ROTATION_INTERVAL`, or a device key which expires under a
max age; `cicada_loader::spawn()` starts it for anything else and
hands back the running one. Should a task of the background end on
its own, the background stops (logged, and `Handle::join` returns
the error) and loads fetch from Core again.

Without the background, every load is a request to Core. With it
running and connected, a path loaded before is served from a cache
the background keeps current: changes on Core arrive over the
websocket, the entries they concern are refreshed and compared, so
`on_change` / `subscribe` fire only when contents really changed
(typically within a second). A refresh reads contents (an audited
read) only when what they depend on moved, as Periphery's mounts
do: a file's node, the filesystem's interpolation mode and the
environments' fingerprint, or an environment stack's fingerprint. While the link is down (Core
unreachable, the device disabled) loads fetch directly again, so a
refused device is refused, not served stale secrets. An entry Core
refuses on a refresh (its grant revoked, the file or environment
gone) leaves the cache and is reported as changed, so loading it
again returns the refusal; one Core refuses on a load which asked
it leaves the cache too, so it isn't served once the link is back.
Core refusing the device itself (disabled, or not taken from its
address) refuses every entry: all leave the cache at once, one
change. Only Core's own answer counts: what answers in its place
while it restarts (a reverse proxy's `404` page, a firewall's
`403`) leaves the cache as it is, and the refresh is retried. Callbacks run on a background thread of
the loader, never the caller's; a subscriber that fell far behind is
told every loaded entry changed. Everything else loaded stays cached
for the process lifetime.

## Env

```sh
# The address of the Cicada API. Requests are signed for its host,
# so it has to be an address Cicada
# is configured with: its `host`, or one of its `extra_hosts`.
CICADA_ADDRESS=https://cicada.example.com
# The device key (Ed25519), generated when the file is missing.
# Mount /config/keys to the app container for auth persistence.
# Only a `file:` key can rotate. An existing key file is never
# replaced: one holding no Ed25519 key is an error.
# Default: file:/config/keys/cicada.key (not Periphery's
# cperiphery.key: an app sharing a keys volume with a Periphery is a
# device of its own).
CICADA_PRIVATE_KEY=file:/config/keys/cicada.key
# The same as CICADA_PRIVATE_KEY=file:<path>, and wins over
# CICADA_PRIVATE_KEY when both are set, as every `_FILE` variable
# wins over its plain one.
CICADA_PRIVATE_KEY_FILE=/config/keys/cicada.key
# Only required on first auth onboard (and persisted keys).
# Either the key itself, or a file holding it (the file wins when
# both are set).
CICADA_ONBOARDING_KEY=O_..._O
CICADA_ONBOARDING_KEY_FILE=/run/secrets/onboarding_key
CICADA_DEVICE_NAME=My-App
# The source ip whitelist to onboard with (CIDR ranges / bare ips,
# comma separated). Empty inherits the onboarding key's. Default: none.
CICADA_DEVICE_CIDR_WHITELIST=
# A single-use recovery key from the device page, for when Core
# refuses the device key (expired, replaced, or a device created
# without a key). Used on the first load; remove it once used.
# Either the key, or a file holding it (the file wins when both are
# set).
CICADA_RECOVERY_KEY=R_..._R
CICADA_RECOVERY_KEY_FILE=/run/secrets/recovery_key
# Rotate the device key once it is this old (30d, 12h; at least 60s).
# Empty disables scheduled rotation. The key still rotates before it
# expires under a max age and on request from the device page (with
# the background running), and a rotation interrupted by a crash
# finishes on the next load. The background checks the key on a
# schedule (hourly, at least six times across a max age); without it
# a load checks when such a check is due, so the key rotates as long
# as the app loads; a key which expires under a max age starts the
# background on its own, so it rotates in time. Starts the background
# thread. Default: empty.
CICADA_KEY_ROTATION_INTERVAL=30d
# What to do when loaded configuration changes on Core, so a
# restart-managed container comes back with the new configuration.
# `true`: a graceful shutdown, SIGTERM (or SIGINT) sent to the process
# when the app handles it, so its own shutdown runs and the exit code
# is its own; an exit with 75 (EX_TEMPFAIL, non-zero so `restart:
# on-failure` restarts too) at once when it handles neither, or after
# CICADA_EXIT_GRACE_SECS should it still run. A number: the same with
# that code (not a switch, so 0 and 1 are exit codes here; yes / no,
# on / off still work). A signal name (SIGHUP, SIGUSR1, SIGUSR2, or
# SIGTERM, SIGINT, SIGQUIT, with or without SIG): that signal when the
# app handles it, else the exit with 75; a reload signal has no
# backstop exit, the app carries on. A shutdown signal is sent once (a
# change found while the app shuts down only logs), a reload signal
# for every change. The loader logs what it does before it does it,
# with the entries which changed: a warning under the `cicada_loader`
# target, or a line on stderr when the app's logger does not take it
# (none installed yet, or the target left out). Starts the background
# thread.
# Default: false
CICADA_EXIT_ON_CHANGE=true
# The same setting under the name that reads naturally for a signal.
# Set one of the two.
CICADA_SIGNAL_ON_CHANGE=SIGHUP
# How long a graceful shutdown may take before the loader exits the
# process with the code itself. 0 skips the signal and exits at once.
# Default: 30
CICADA_EXIT_GRACE_SECS=30
# The loader sends a report to Cicada about what CICADA_EXIT_ON_CHANGE
# does for each change. The device page shows the reports in the Hook
# Runs section. The report goes out before the signal or the exit. As
# a result, the restart also waits for the response of Cicada. Set to
# true to stop the reports.
# Default: false
CICADA_DISABLE_HOOK_REPORTS=false
# How long a burst of change notifications settles before the loaded
# entries are re-fetched, in milliseconds. Default: 500
CICADA_SYNC_DEBOUNCE_MS=500
# Re-check every loaded entry on this interval (5m, 1h) as a backstop
# against a missed notification. A pass reads contents (an audited
# read) only for entries whose metadata or fingerprint moved, as
# Periphery's mounts do. At least 1s: a shorter one (0) is raised to
# it, so leave it empty to turn it off. Default: empty (off)
CICADA_SYNC_INTERVAL=
# Websocket liveness and reconnection, in seconds. Defaults: 50, 300
CICADA_WS_SILENCE_TIMEOUT_SECS=50
CICADA_WS_RECONNECT_MAX_BACKOFF_SECS=300
# Skip TLS certificate validation of Cicada. Testing only: Cicada is
# then not authenticated at all. The switch also takes 1 / 0, yes / no
# and on / off. Set but empty counts as unset, for every variable here.
# Default: false
CICADA_TLS_INSECURE_SKIP_VERIFY=false
# Request timeouts, in seconds, at least 1 (0 is refused: it would time
# out every request at once). Defaults: 5 to connect, 10 per request.
CICADA_CONNECT_TIMEOUT_SECS=5
CICADA_REQUEST_TIMEOUT_SECS=10
```

Loads, and the background's websocket, reach Core through the proxy
the standard variables name, as most http clients do: `HTTPS_PROXY`
for an https Core, `HTTP_PROXY` for an http one, `ALL_PROXY` for
either, unless `NO_PROXY` names Core's host (lowercase names too).
The websocket takes an `http://` proxy only (a `CONNECT` tunnel):
behind an `https://` or socks proxy, name Core in `NO_PROXY`, or the
background's link can't connect (loads still go through the proxy).

## The client

The loader runs on `cicada_client`'s device runtime (feature
`device`), which signs with the blocking client,
`cicada_client::sync::CicadaClient` (feature `sync`), and nothing
else: the async `cicada_client::CicadaClient` is not compiled for
the loader. The client's features are additive, so an application
loading its configuration through the loader (or `mogh_config`'s
`cicada` feature) which also calls Cicada with the async client
keeps it async, `.await`ed as usual.

`cicada_loader::cicada()` hands out the loader's own client, the
blocking one: under an async runtime, use it inside
`tokio::task::spawn_blocking`.

## Paths

A `cicada://` path is one string naming what to load and the
environments to load it with, the form `load_path` / `load_path_as`
take and a `mogh_config` path list spells (`cicada_loader::CicadaPath`
parses it, `cicada_loader::is_cicada_path` tells one by its scheme):

```text
cicada://my-app/config.yaml?env=app/prod+eu
cicada://.env?env=app/prod
cicada://.env?env=app/prod&keys=DB_PASSWORD+DB_USER
cicada://fs_01K6.../config.yaml
```

- The scheme is `cicada:` followed by any number of `/`:
  `cicada://my-app/config.yaml`, `cicada:/my-app/config.yaml` and
  `cicada:my-app/config.yaml` are one path.
- The first component names the filesystem (name or id), the rest is
  the file inside it: `my-app/config.yaml` and `/my-app/config.yaml`
  both load `config.yaml` at the root of filesystem `my-app`. The
  path `.env` is reserved: it loads the environments themselves in
  `.env` syntax (a filesystem called `.env` stays addressable by its
  id). A path is taken as it is written: one holding `..` is refused,
  as is one which is not valid unicode.
- The query holds the environments under `env` (`envs`,
  `environment` and `environments` are accepted too), each by id or
  path, `+` layering several in order (a second `env=` layers too):
  later wins on collisions. A file without one loads as written, and
  `.env` needs at least one. Any other parameter is an error, as is a
  path which doesn't hold up, before anything is asked of Core.
- For `.env`, `keys=` selects the secrets to load, with `+` between
  their names (`key=` is a second spelling). Cicada sends only these
  secrets. A change of a different secret does not change the entry
  and does not give a change notification. If the environments do
  not have a named secret, the load gives an error. A refresh then
  drops the entry, and the change notification lists it. `keys=` on
  a file is an error, because Cicada interpolates a file with all
  secrets of its environments. A secret with `+`, `,` or `&` in its
  name cannot be in the list.
- `,` between the names works too, as in the `keys=` of a Periphery
  mount spec, but not in a comma separated path list such as
  `CONFIG_PATHS`: the list cuts the path at the `,` (`mogh_config`
  refuses such a list since 5.1). Write `+` there.
- Surrounding whitespace is ignored. Core refuses `?`, `+`, `&` and
  `=` in environment names and `?` in filesystem names, so those need
  no escaping. A file or folder may hold a `?` in its name though,
  and the path is cut at its first `?`: such a file can't be named
  in a `cicada://` path. Load it with `load(path, environments)`.

`load` and the `load_env*` functions take the path inside Cicada and
the environments apart.

## Example binary

`cargo run -p cicada_loader --example watch -- app/config.yaml .env --env app/prod`
loads the given paths (a `cicada://app/config.yaml?env=app/prod`
argument carries its own environments), starts the background and
prints every change with the reloaded hashes; the `CICADA_...`
variables come from the environment.
