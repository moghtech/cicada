use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    capability::Capability,
    provider::{ProviderKind, ProviderRecord},
    secret_mapping::{SecretMappingMode, SecretMappingRecord},
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::{
    requirement::mapping_update,
    write::{
      WriteArgs, in_request_order, provider_rules, same_id, trimmed,
    },
  },
  db::{
    query::{self, secret_mapping::CreateSecretMappingQuery},
    sql::{i64_field, id_uuid, new_id},
  },
  permission::{Access, permitted_environment},
  secret_providers::{provider_cache, test_mapping},
};

/// Kind / mode specific requirements on the final (merged)
/// values, applied at both create and update time, so an update
/// cannot flip `mode` or blank `path` into a broken config. Returns
/// the path to store (normalized for Cicada providers).
///
/// A Vault provider's `kv_mount` (`kv_mount`: whether it has one)
/// makes the path the location under that mount, which a Path mode
/// mapping may leave empty (its names directly under the mount);
/// without one, the path's first segment names the mount.
fn validate_mapping_config(
  kind: ProviderKind,
  kv_mount: bool,
  mode: SecretMappingMode,
  path: &str,
  field: Option<&str>,
) -> mogh_error::Result<String> {
  match kind {
    ProviderKind::OvhKms | ProviderKind::Git => {
      return Err(
        anyhow!(
          "{kind} providers serve no secrets: a mapping needs a Vault, \
          Barbican or Cicada provider"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    ProviderKind::Vault => {
      let location = path.trim_matches('/');
      if location.is_empty() {
        if kv_mount && matches!(mode, SecretMappingMode::Path) {
          return Ok(String::new());
        }
        return Err(
          anyhow!(
            "Vault providers require 'path' (KV v2 location: \
            `mount/sub/path`, or `sub/path` under the provider's \
            `kv_mount`)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      // The path reaches the KV url, where the url parser resolves
      // dot segments: `kv/../../sys/...` would aim the provider's
      // stored token at any Vault api path. It stays under its
      // mount, like a Vault key's location and the Path mode names.
      if !crate::clients::vault::valid_path_mode_name(location) {
        return Err(
          anyhow!(
            "Invalid Vault 'path': it must not contain {}",
            crate::clients::vault::PATH_RULE
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    ProviderKind::Barbican => {
      if field.is_some() {
        return Err(
          anyhow!(
            "'field' only applies to mappings on 'Vault' kind providers"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      if matches!(mode, SecretMappingMode::Map) && path.is_empty() {
        return Err(
          anyhow!(
            "Barbican Map mode requires 'path' (the name of the secret holding the map)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    // The mapping serves a whole remote environment: its full
    // resolved view (ancestors, own secrets, its mappings' values).
    ProviderKind::Cicada => {
      if matches!(mode, SecretMappingMode::Path) {
        return Err(
          anyhow!(
            "Cicada mappings resolve a whole remote environment: \
            use Map mode"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      if field.is_some() {
        return Err(
          anyhow!(
            "'field' only applies to mappings on 'Vault' kind providers"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      return crate::names::normalize_environment_reference(
        "path", path,
      );
    }
  }
  Ok(path.to_string())
}

/// The mapping's provider, required active for config changes
/// (an archived provider does not resolve, so a mapping pointed
/// at one could not be verified), see
/// [provider_rules::active_provider].
async fn active_provider(
  id: &cicada_client::entities::provider::ProviderId,
) -> mogh_error::Result<ProviderRecord> {
  provider_rules::active_provider(&id.0, "pointing mappings at it")
    .await
}

/// Proves the mapping against the remote store (Map mode reads the
/// map; Path mode verifies auth), at create and whenever an update
/// changes what the remote serves: any failure is a 400 — except
/// the hop guard's 508. That answer proves a reachable Cicada
/// surface; the loop itself is a runtime property every read
/// refuses (two Cores can close one no write could see, so the
/// write does not refuse the one case it could — the e2e pins the
/// self-mapping setup, [crate::clients::vault::Vault::probe] says
/// the same for providers).
async fn verify_mapping(
  mapping: &SecretMappingRecord,
  provider: &ProviderRecord,
) -> mogh_error::Result<()> {
  match test_mapping(mapping, provider).await {
    Err(e) if crate::clients::cicada::is_hop_limit(&e.error) => {
      Ok(())
    }
    result => {
      result
        .map_err(|e| {
          e.error.context("Secret mapping verification failed")
        })
        .status_code(StatusCode::BAD_REQUEST)?;
      Ok(())
    }
  }
}

impl Resolve<WriteArgs> for CreateSecretMapping {
  #[instrument(
    "CreateSecretMapping",
    skip_all,
    fields(
      operator = %client,
      secret_mapping = super::span::text(&self.name),
      environment = super::span::id(&self.environment),
      provider = super::span::id(&self.provider),
      position = self.position,
      mode = ?self.mode,
      path = super::span::opt_text(&self.path),
      field = super::span::opt_text(&self.field),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::MappingCreate)?;
    let name = crate::names::validate_mapping_name(&self.name)?;
    // The environment must exist and be active, and the client hold
    // `mapping:create` there (a missing one is the 403 of an
    // ungranted one to a client holding it on some alone, see
    // permitted_environment). The provider is attached.
    let environment = permitted_environment(
      &access,
      Capability::MappingCreate,
      &self.environment.0,
    )
    .await
    .map_err(|e| {
      let status = if e.status == StatusCode::NOT_FOUND {
        StatusCode::BAD_REQUEST
      } else {
        e.status
      };
      e.error.context("Environment not found").status_code(status)
    })?;
    access.ensure(Capability::ProviderAttach, &self.provider)?;
    let position =
      i64_field(self.position.unwrap_or_default(), "position")?;
    let provider = active_provider(&self.provider).await?;
    let mode = self.mode.unwrap_or_default();
    let field = trimmed(self.field);
    let path = validate_mapping_config(
      provider.kind,
      provider.kv_mount.is_some(),
      mode,
      &trimmed(self.path).unwrap_or_default(),
      field.as_deref(),
    )?;

    // Prove the mapping against the remote store before it is
    // created (Map mode reads the map; Path mode verifies auth).
    let id = new_id();
    let candidate = SecretMappingRecord {
      id:
        cicada_client::entities::secret_mapping::SecretMappingId::from_u128(
          id.as_u128(),
        ),
      name: name.clone(),
      environment: environment.id.clone(),
      environment_name: environment.path.clone(),
      provider: provider.id.clone(),
      provider_name: provider.name.clone(),
      position: self.position.unwrap_or_default(),
      mode,
      path: path.clone(),
      field: field.clone(),
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    verify_mapping(&candidate, &provider).await?;

    query::secret_mapping::create_secret_mapping(
      CreateSecretMappingQuery {
        id,
        name,
        environment: id_uuid(&environment.id)?,
        provider: id_uuid(&provider.id)?,
        position,
        mode,
        path,
        field,
      },
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecretMapping {
  #[instrument(
    "UpdateSecretMapping",
    skip_all,
    fields(
      operator = %client,
      secret_mapping = super::span::id(&self.id),
      name = super::span::opt_text(&self.name),
      environment = super::span::opt_id(&self.environment),
      provider = super::span::opt_id(&self.provider),
      position = self.position,
      mode = ?self.mode,
      path = super::span::opt_text(&self.path),
      field = super::span::opt_text(&self.field),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Moving the mapping out to another environment takes
    // `mapping:move`, its other fields `mapping:update`: the request
    // opens with one (see mapping_update) and takes each part it
    // sets.
    let access = Access::of(client).await?;
    let parts = mapping_update(&self);
    access.require_any(&parts)?;
    let mapping =
      query::secret_mapping::get_secret_mapping(&self.id.0).await?;
    access.ensure_any(&parts, &mapping.environment)?;
    if self.name.is_some()
      || self.provider.is_some()
      || self.position.is_some()
      || self.mode.is_some()
      || self.path.is_some()
      || self.field.is_some()
    {
      access
        .ensure(Capability::MappingUpdate, &mapping.environment)?;
    }
    if let Some(provider) = &self.provider
      && !same_id(provider, &mapping.provider)
    {
      access.ensure(Capability::ProviderAttach, provider)?;
    }
    if let Some(position) = self.position {
      i64_field(position, "position")?;
    }
    // A name is required: an empty one is refused, not a clear.
    if let Some(name) = &self.name {
      self.name = Some(crate::names::validate_mapping_name(name)?);
    }
    // A destination environment must exist and be active, by id or
    // path: the mapping moves to its id, which takes
    // `mapping:create` there.
    if let Some(environment) = &self.environment
      && !same_id(environment, &mapping.environment)
    {
      let destination = permitted_environment(
        &access,
        Capability::MappingCreate,
        &environment.0,
      )
      .await
      .map_err(|e| {
        let status = if e.status == StatusCode::NOT_FOUND {
          StatusCode::BAD_REQUEST
        } else {
          e.status
        };
        e.error.context("Environment not found").status_code(status)
      })?;
      self.environment = Some(destination.id);
    }
    let provider = active_provider(
      self.provider.as_ref().unwrap_or(&mapping.provider),
    )
    .await?;
    self.path = self.path.map(|p| p.trim().to_string());
    self.field = self.field.map(|f| f.trim().to_string());
    let mode = self.mode.unwrap_or(mapping.mode);
    // An empty string clears the field.
    let field = match &self.field {
      Some(field) => Some(field.clone()).filter(|f| !f.is_empty()),
      None => mapping.field.clone(),
    };
    // Validate the merged config, so the update cannot flip mode
    // or blank fields into a combination create would reject.
    let path = validate_mapping_config(
      provider.kind,
      provider.kv_mount.is_some(),
      mode,
      self.path.as_deref().unwrap_or(&mapping.path),
      field.as_deref(),
    )?;
    // Fetching something else, or serving it to another
    // environment's readers, references the provider anew, like a
    // create: `provider:attach` on it (the attach rule). Before the
    // remote is reached. A rename or a new position fetches nothing
    // new, and neither do fields sent unchanged.
    // The destination is resolved to its id by now: a move by value.
    // Moving the mapping out takes `mapping:move` here.
    let moved =
      self.environment.as_ref().is_some_and(|environment| {
        !same_id(environment, &mapping.environment)
      });
    if moved {
      access.ensure(Capability::MappingMove, &mapping.environment)?;
    }
    let attached = provider.id.0 != mapping.provider.0
      || mode != mapping.mode
      || path != mapping.path
      || field != mapping.field
      || moved;
    if attached {
      access.ensure(Capability::ProviderAttach, &provider.id)?;
    }
    // A changed provider, mode or path is verified against the
    // remote store before it is stored, as at create (fields left
    // null, or sent unchanged, never reach the remote).
    if provider.id.0 != mapping.provider.0
      || mode != mapping.mode
      || path != mapping.path
    {
      let candidate = SecretMappingRecord {
        provider: provider.id.clone(),
        mode,
        path: path.clone(),
        field,
        ..mapping.clone()
      };
      verify_mapping(&candidate, &provider).await?;
    }
    // Store the normalized path: a sent one always (even when it
    // normalizes to the stored one), a stored one when a move to a
    // Cicada provider normalizes it.
    if self.path.is_some() || path != mapping.path {
      self.path = Some(path);
    }
    // Only while the mapping is still as checked here: in its
    // environment, and on the remote config the attach rule and the
    // verification decided on (409 otherwise, see
    // update_secret_mapping_checked).
    let updated =
      query::secret_mapping::update_secret_mapping_checked(
        &self, &mapping, attached,
      )
      .await?;
    // Drop cached values so config changes apply immediately.
    provider_cache().invalidate(&updated.id.0);
    Ok(updated)
  }
}

//

impl Resolve<WriteArgs> for TestSecretMapping {
  #[instrument(
    "TestSecretMapping",
    skip_all,
    fields(
      operator = %client,
      secret_mapping = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::MappingUpdate)?;
    let mapping =
      query::secret_mapping::get_secret_mapping(&self.id.0).await?;
    access.ensure(Capability::MappingUpdate, &mapping.environment)?;
    // The test answers the names the provider serves under the
    // mapping: reaching the provider's content takes
    // `provider:attach` on it (the attach rule), as the update does.
    access.ensure(Capability::ProviderAttach, &mapping.provider)?;
    let provider =
      query::provider::get_provider(&mapping.provider.0).await?;
    // A Test reaches the remote even right after a refusal: the
    // remote side may have been fixed since.
    crate::clients::cicada::clear_backoff(&provider.id.0);
    let names =
      test_mapping(&mapping, &provider).await.map_err(|e| {
        provider_rules::test_failed(
          e,
          format!(
            "Secret mapping '{}' verification failed",
            mapping.name
          ),
        )
      })?;
    Ok(TestSecretMappingResponse { names })
  }
}

//

impl Resolve<WriteArgs> for DeleteSecretMapping {
  #[instrument(
    "DeleteSecretMapping",
    skip_all,
    fields(
      operator = %client,
      secret_mapping = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::MappingDelete)?;
    let mapping =
      query::secret_mapping::get_secret_mapping(&self.id.0).await?;
    access.ensure(Capability::MappingDelete, &mapping.environment)?;
    // Only while it stays in the environment checked.
    let deleted =
      query::secret_mapping::batch_delete_secret_mappings_in(
        vec![mapping.id],
        Some(std::slice::from_ref(&mapping.environment)),
      )
      .await?
      .pop()
      .context("Secret mapping moved concurrently, retry")
      .status_code(StatusCode::CONFLICT)?;
    provider_cache().invalidate(&deleted.id.0);
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteSecretMappings {
  #[instrument(
    "BatchDeleteSecretMappings",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::MappingDelete)?;
    // The mappings in the environments the client deletes them in:
    // the others are left out (the batch rule).
    let mut deleted =
      query::secret_mapping::batch_delete_secret_mappings_in(
        self.ids.clone(),
        access.granted(Capability::MappingDelete).as_deref(),
      )
      .await?;
    for mapping in &deleted {
      provider_cache().invalidate(&mapping.id.0);
    }
    in_request_order(&mut deleted, &self.ids, |mapping| &mapping.id);
    Ok(deleted)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A Vault mapping's path stays under its KV mount: a dot segment,
  /// an empty component or a character the url parser would
  /// re-interpret is refused, like a Vault key's location. Nested
  /// locations and surrounding slashes are fine.
  #[test]
  fn vault_mapping_paths_stay_under_their_mount() {
    let validate = |path: &str| {
      validate_mapping_config(
        ProviderKind::Vault,
        false,
        SecretMappingMode::Map,
        path,
        None,
      )
    };
    for path in ["kv/app", "/kv/app/", "secret/team/db", "kv"] {
      assert_eq!(validate(path).unwrap(), path, "{path}");
    }
    for path in [
      "kv/../../sys/policies/acl/admin",
      "../auth/token/lookup-self",
      "kv/./app",
      "kv//app",
      "kv/app%2f..",
      "kv/app?list=true",
      "kv/app#x",
      "kv\\..\\sys",
      "kv/a\tb",
      "",
      "/",
    ] {
      assert_eq!(
        validate(path).unwrap_err().status,
        StatusCode::BAD_REQUEST,
        "{path:?}"
      );
    }
  }

  /// Under a provider's `kv_mount`, the path is the location under
  /// it: a Path mode mapping may leave it empty (its names directly
  /// under the mount), a Map mode one may not (the map is a secret
  /// at a location), and the location rule holds as without one.
  #[test]
  fn vault_mapping_paths_under_a_configured_mount() {
    let validate = |kv_mount: bool, mode, path: &str| {
      validate_mapping_config(
        ProviderKind::Vault,
        kv_mount,
        mode,
        path,
        None,
      )
    };
    use SecretMappingMode::{Map, Path};
    assert_eq!(validate(true, Path, "").unwrap(), "");
    assert_eq!(validate(true, Path, "/").unwrap(), "");
    assert_eq!(validate(true, Map, "app").unwrap(), "app");
    for (kv_mount, mode, path) in [
      (true, Map, ""),
      (false, Path, ""),
      (true, Path, "app/../x"),
      (true, Map, "app?x"),
    ] {
      assert_eq!(
        validate(kv_mount, mode, path).unwrap_err().status,
        StatusCode::BAD_REQUEST,
        "{kv_mount} {mode:?} {path:?}"
      );
    }
  }
}
