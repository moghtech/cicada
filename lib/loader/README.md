# Cicada Loader

Enable applications to load configurations remotely from Cicada.

## Example

```rust
#[derive(Deserialize)]
struct Env {
  /// Filesystem name or id, then the path inside it,
  /// eg. `my-app/config.yaml`.
  cicada_path: PathBuf,
}

let env = envy::from_env::<Env>()?;

// Load contents from cicada, interpolated with the given secret
// environments (in order, later wins on collisions). Parses the
// `CICADA_...` env vars for config on the first call.
let contents = cicada_loader::load(
  &env.cicada_path,
  vec!["base".into(), "prod".into()],
)?;

// Or with the environments in `CICADA_ENVIRONMENTS`
// (the same as passing an empty list).
let contents = cicada_loader::load_from_env(&env.cicada_path)?;

// Parse the file into app configuration
let config = serde_yaml_ng::from_str::<AppConfig>(&contents)?;
```

Both return `anyhow::Result<String>`; initialization must not run
concurrently, and under an async runtime belongs in a blocking task.

## Env

```sh
# The address of Cicada Core API. `CICADA_ADDRESS` is an accepted
# alias; when both are set, `CICADA_CORE_ADDRESS` wins (with a warning).
CICADA_ADDRESS=https://cicada.example.com
# Mount /config/keys to app container for auth persistence.
# Default: file:/config/keys/cperiphery.key
CICADA_PRIVATE_KEY=file:/config/keys/cperiphery.key
# Only required on first auth onboard (and persisted keys).
# Either the key itself, or a file holding it.
CICADA_ONBOARDING_KEY=O_..._O
CICADA_ONBOARDING_KEY_FILE=/run/secrets/onboarding_key
CICADA_DEVICE_NAME=My-App
# Secret environments to interpolate with when `load` is given none
# (`load_from_env`), in order (later wins on collisions), comma
# separated. Default: none.
# The device must be granted these environments by policy.
CICADA_ENVIRONMENTS=base,prod
# Core's public key, to skip fetching it from Core's /public_key.
# Default: fetched.
CICADA_CORE_PUBLIC_KEY=
# Skip TLS certificate validation of Core. Default: false
CICADA_CORE_TLS_INSECURE_SKIP_VERIFY=false
# Request timeouts, in seconds. Defaults: 5 to connect, 10 per request.
CICADA_CORE_CONNECT_TIMEOUT_SECS=5
CICADA_CORE_REQUEST_TIMEOUT_SECS=10
```
