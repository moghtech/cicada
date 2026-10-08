//! A new install has no user, and whoever signs up first becomes the
//! super admin. This means a race to the sign up form on any instance
//! others can reach, and a form to fill in for every install an automation
//! deploys. `init_admin_username` (with `init_admin_password`) has Core
//! create that user itself when it starts, before it takes
//! requests. It is created only while no user who can sign in exists,
//! so a restart, or a second Core on the same database, never makes another.
//! It is a regular user afterwards: rename it, change its password, delete
//! it once other admins exist. Nothing here fails the startup: an
//! install Core could not give its admin is in the state every
//! install was in before, with the reason in the log and the sign
//! up form still there.

use cicada_client::entities::{
  config::core::DEFAULT_INIT_ADMIN_PASSWORD, log::LogOperation,
};
use mogh_auth_server::AuthImpl as _;
use mogh_error::anyhow::Context as _;
use tracing::{info, warn};

use crate::{
  auth::{CicadaAuthImpl, audit},
  config::core_config,
  db::{query, records::UserRecord},
};

/// The audit method the creation is recorded under, by the
/// `System` actor.
const METHOD: &str = "CreateInitAdmin";

/// Gives a new install its init admin (see the module docs), from
/// the config: nothing without `init_admin_username`, or once a
/// user exists. Never fails the startup.
pub async fn create_init_admin_on_startup() {
  let config = core_config();
  let Some(username) = config.init_admin_username.as_deref() else {
    return;
  };
  // The user logs in with its password, which takes local auth:
  // created without it, it could not log in at all.
  if !config.local_auth {
    warn!(
      "'init_admin_username' is set, but 'local_auth' is off, so \
      the init admin user '{username}' is not created: it would log \
      in with its password. Set 'local_auth' (CICADA_LOCAL_AUTH) to \
      have it created"
    );
    return;
  }
  match create_init_admin(username, &config.init_admin_password).await
  {
    Ok(Some(user)) => {
      info!(
        "Created the init admin user '{}' (enabled super admin) \
        from the config",
        user.username
      );
      if config.init_admin_password == DEFAULT_INIT_ADMIN_PASSWORD {
        warn!(
          "The init admin user '{}' has the default password \
          ('init_admin_password' / CICADA_INIT_ADMIN_PASSWORD is \
          not set): change it after the first login",
          user.username
        );
      }
    }
    Ok(None) => {}
    Err(e) => warn!(
      "Failed to create the init admin user '{username}': sign up \
      through the UI instead, or fix 'init_admin_username' / \
      'init_admin_password' (CICADA_INIT_ADMIN_USERNAME / \
      CICADA_INIT_ADMIN_PASSWORD) and restart | {:#}",
      e.error
    ),
  }
}

/// Creates the init admin (an enabled super admin named `username`,
/// logging in with `password`) when no user who can sign in exists.
/// `None` when one does, or when one was created in between. The
/// username and password are validated as a sign up's are (400),
/// and the creation is recorded against the `System` actor.
///
/// The check for an existing user is the insert's own
/// ([query::user::create_first_user]); a check up front only spares
/// the password hash when users exist, the usual start.
pub async fn create_init_admin(
  username: &str,
  password: &str,
) -> mogh_error::Result<Option<UserRecord>> {
  if !query::user::no_users_exist().await? {
    return Ok(None);
  }
  CicadaAuthImpl.validate_username(username)?;
  CicadaAuthImpl.validate_password(password)?;
  // bcrypt takes tens of milliseconds by design: off the runtime's
  // threads, like the auth server hashes a sign up's password.
  let hashed_password = {
    let password = password.to_string();
    let cost = CicadaAuthImpl.local_auth_bcrypt_cost();
    tokio::task::spawn_blocking(move || {
      bcrypt::hash(password.as_bytes(), cost)
    })
    .await
    .context("Failed to hash the init admin's password")?
    .context("Failed to hash the init admin's password")?
  };
  audit::system_scoped(METHOD, async {
    let Some(user) = query::user::create_first_user(
      username.to_string(),
      hashed_password,
    )
    .await?
    else {
      info!(
        "A user signed up meanwhile, so the init admin user \
        '{username}' was not created"
      );
      return Ok(None);
    };
    if let Some(target) = audit::user_target(&user.id.0) {
      audit::record_targets(
        LogOperation::Create,
        vec![target.named(&user.username)],
      );
    }
    Ok(Some(user))
  })
  .await
}
