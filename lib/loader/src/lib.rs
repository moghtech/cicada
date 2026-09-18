//! # Cicada Loader
//!
//! Lets an application load its configuration files straight from
//! Cicada at startup, with secrets interpolated: no Periphery agent
//! or mount needed. The process authenticates as a Cicada device
//! with its own key pair (generated on first use), onboarding
//! itself with an onboarding key when Core does not know it yet.
//!
//! Everything is configured through `CICADA_...` environment
//! variables, see [config::Env]; the client is initialized once per
//! process on the first call and reused after that.
//!
//! ```no_run
//! # fn main() -> anyhow::Result<()> {
//! // Filesystem name or id first, then the path inside it;
//! // interpolated with the given secret environments (an empty
//! // list means those in `CICADA_ENVIRONMENTS`).
//! let contents = cicada_loader::load(
//!   std::path::Path::new("my-app/config.yaml"),
//!   vec!["base".into(), "prod".into()],
//! )?;
//! # Ok(()) }
//! ```
//!
//! Errors are [anyhow::Error]s carrying the failing step as
//! context (an unreachable Core, a device Core does not know and
//! no onboarding key, a missing file); the crate never panics on
//! a bad environment.

use std::{
  path::{Component, Path, PathBuf},
  sync::OnceLock,
  time::Duration,
};

use anyhow::{Context as _, anyhow};
use cicada_client::{
  CicadaClient, CicadaClientState,
  api::{
    read::{FindNodeWithPath, GetFilesystem},
    write::CreateDevice,
  },
  entities::ClientType,
};
use mogh_pki::Pkcs8PrivateKey;
use tracing::info;

pub mod config;

use crate::config::{Env, core_public_key, cperiphery_keys};

/// The process wide client plus what [load] needs from the env.
struct Loader {
  cicada: CicadaClient,
  environments: Vec<String>,
}

static LOADER: OnceLock<Loader> = OnceLock::new();

/// Loads the file at `path` from Cicada, interpolated with the
/// given secret environments (in order, later ones winning on
/// secret name collisions). An empty list means the environments
/// configured in `CICADA_ENVIRONMENTS` (none by default), see
/// [load_from_env].
///
/// The first component of `path` names the filesystem (name or
/// id), the rest is the file's path inside it: `my-app/config.yaml`
/// and `/my-app/config.yaml` both load `config.yaml` at the root of
/// filesystem `my-app`.
///
/// If needed, performs the one time initialization of the Cicada
/// client from the environment (see [cicada]).
///
/// Ensure this method is **not** called more than once concurrently.
/// Async runtimes like tokio must run this in blocking task / thread.
pub fn load(
  path: &Path,
  environments: Vec<String>,
) -> anyhow::Result<String> {
  let loader = loader()?;
  let environments = if environments.is_empty() {
    loader.environments.clone()
  } else {
    environments
  };
  load_with(&loader.cicada, path, environments)
}

/// [load] with the environments configured in `CICADA_ENVIRONMENTS`.
pub fn load_from_env(path: &Path) -> anyhow::Result<String> {
  load(path, Vec::new())
}

fn load_with(
  cicada: &CicadaClient,
  path: &Path,
  environments: Vec<String>,
) -> anyhow::Result<String> {
  // A leading `/` or `./` is not a filesystem name.
  let mut components = path.components().filter(|component| {
    !matches!(component, Component::RootDir | Component::CurDir)
  });

  let filesystem = match components.next() {
    Some(Component::Normal(name)) => name
      .to_str()
      .context("Filesystem name is not valid unicode")?
      .to_string(),
    Some(other) => {
      return Err(anyhow!(
        "Invalid path {path:?}: expected a filesystem name or id, found {other:?}"
      ));
    }
    None => {
      return Err(anyhow!(
        "Invalid path {path:?}: missing the filesystem name or id"
      ));
    }
  };

  let filesystem = cicada
    .read(GetFilesystem { id: filesystem })
    .context("Failed to get filesystem")?;

  // The rest of the components are the path under filesystem
  let path = components.collect::<PathBuf>();

  cicada
    .read(FindNodeWithPath {
      filesystem: filesystem.id,
      path,
      interpolated: true,
      environments,
    })
    .context("Failed to find file")?
    .data
    .context("Node has no data available")
}

/// The process wide Cicada client, initialized on the first call
/// from the environment ([config::Env]). This includes the key
/// generation, the authentication check and the device onboarding
/// when necessary.
///
/// Ensure this method is **not** called more than once concurrently.
pub fn cicada() -> anyhow::Result<&'static CicadaClient> {
  Ok(&loader()?.cicada)
}

fn loader() -> anyhow::Result<&'static Loader> {
  // Early return if already init.
  // Just make sure this fn isn't called multiple times concurrently
  if let Some(loader) = LOADER.get() {
    return Ok(loader);
  }

  let mut env = envy::from_env::<Env>()
    .context("Failed to parse the CICADA_... environment")?;

  if env.cicada_onboarding_key.is_none()
    && let Some(path) = &env.cicada_onboarding_key_file
  {
    env.cicada_onboarding_key = Some(
      std::fs::read_to_string(path)
        .with_context(|| {
          format!(
            "Failed to read CICADA_ONBOARDING_KEY_FILE at {}",
            path.display()
          )
        })?
        .trim()
        .to_string(),
    );
  }

  let cicada = CicadaClient::builder(
    env.core_address()?.to_string(),
    ClientType::Device,
    &cperiphery_keys(&env.cicada_private_key)?.load().private,
  )
  .core_public_key(core_public_key(&env.cicada_core_public_key)?)
  .reqwest(reqwest_client(&env)?)
  .build()
  .context("Failed to build the Cicada client")?;

  ensure_onboarded(&cicada, &env)?;

  // A concurrent initializer may have won, in which case this
  // client is simply dropped in favor of the stored one.
  Ok(LOADER.get_or_init(|| Loader {
    cicada,
    environments: env.cicada_environments,
  }))
}

/// Bounded: a library caller must never hang on an unreachable
/// Core.
fn reqwest_client(
  env: &Env,
) -> anyhow::Result<cicada_client::reqwest::blocking::Client> {
  cicada_client::reqwest::blocking::Client::builder()
    .connect_timeout(Duration::from_secs(
      env.cicada_core_connect_timeout_secs,
    ))
    .timeout(Duration::from_secs(
      env.cicada_core_request_timeout_secs,
    ))
    .danger_accept_invalid_certs(
      env.cicada_core_tls_insecure_skip_verify,
    )
    .build()
    .context("Failed to build http client")
}

/// Probes authentication and onboards the device when Core does
/// not know it. Only an unauthenticated (401) probe triggers
/// onboarding: an unreachable Core, a rate limit or a disabled
/// device are reported as such rather than retried as a new
/// device.
fn ensure_onboarded(
  cicada: &CicadaClient,
  env: &Env,
) -> anyhow::Result<()> {
  match cicada.get_client_state() {
    CicadaClientState::Ok => {
      info!("Authenticated with Cicada Core");
      return Ok(());
    }
    CicadaClientState::NotAuthenticated => {}
    CicadaClientState::RateLimited => {
      return Err(anyhow!(
        "Cicada Core is rate limiting this client, retry later"
      ));
    }
    CicadaClientState::OtherError(e) => {
      let disabled = e
        .downcast_ref::<cicada_client::reqwest::StatusCode>()
        == Some(&cicada_client::reqwest::StatusCode::FORBIDDEN);
      return Err(if disabled {
        e.context("This device is disabled on Cicada Core")
      } else {
        e.context("Failed to reach Cicada Core")
      });
    }
  }

  info!(
    "Not authenticated with Cicada Core, attempting onboarding..."
  );

  let Some(onboarding_key) = &env.cicada_onboarding_key else {
    return Err(anyhow!(
      "Unable to authenticate with Cicada and no CICADA_ONBOARDING_KEY is configured."
    ));
  };

  let Some(device_name) = &env.cicada_device_name else {
    return Err(anyhow!(
      "Unable to authenticate with Cicada and no CICADA_DEVICE_NAME is configured."
    ));
  };

  let onboarding_key =
    Pkcs8PrivateKey::from_maybe_raw_bytes(onboarding_key)
      .context("Invalid CICADA_ONBOARDING_KEY")?;
  let onboarding_client = CicadaClient::builder(
    env.core_address()?,
    ClientType::OnboardingKey,
    &onboarding_key,
  )
  .core_public_key(core_public_key(&env.cicada_core_public_key)?)
  .reqwest(reqwest_client(env)?)
  .build()
  .context("Failed to build the onboarding client")?;

  match onboarding_client.write(CreateDevice {
    name: device_name.to_string(),
    enabled: true,
    public_keys: vec![
      cperiphery_keys(&env.cicada_private_key)?
        .load()
        .public
        .clone()
        .into_inner(),
    ],
    groups: Vec::new(),
    // Empty inherits the onboarding key's whitelist on Core.
    cidr_whitelist: env.cicada_device_cidr_whitelist.clone(),
    // Core applies the onboarding key's device_key_max_age_secs.
    key_max_age_secs: 0,
  }) {
    Ok(_) => {
      info!(
        device_name = env.cicada_device_name,
        "Device onboarded successfully"
      );
      Ok(())
    }
    // Conflict: the device already exists — a concurrent first
    // [load] from another thread onboarded it (the caller's
    // contract asks for one at a time, but the loser of the race
    // must not fail), or the name is taken by a different key. Not
    // an error either way: the stored client's requests resolve
    // which (they authenticate, or 401 again).
    Err(e)
      if e.downcast_ref::<cicada_client::reqwest::StatusCode>()
        == Some(&cicada_client::reqwest::StatusCode::CONFLICT) =>
    {
      info!(
        device_name = env.cicada_device_name,
        "Device already exists on Cicada Core (onboarded concurrently, or the name is taken)"
      );
      Ok(())
    }
    Err(e) => Err(e.context("Failed to create device")),
  }
}
