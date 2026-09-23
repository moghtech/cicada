use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    filesystem_provider::{
      FilesystemProviderId, FilesystemProviderRecord,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, restore_all_in_tx, trimmed},
  clients::ensure_endpoint_no_userinfo,
  db::{
    query::{
      self,
      filesystem_provider::{
        CreateFilesystemProviderQuery, UpdateCredential,
        UpdateFilesystemProviderQuery,
      },
    },
    sql::{id_uuid, new_id},
  },
  encryption::{
    encrypt_data, rotate_encryption_key, rotate_envelope_key,
  },
  filesystem_providers::{
    probe_repo, remove_cache, sync_lock, sync_provider,
  },
};

/// The default automatic sync interval, in seconds.
const DEFAULT_POLL_INTERVAL_SECS: u64 = 300;

use super::credential_encryption_key;

/// Cleartext http would send the token as plaintext basic auth;
/// https and local paths (`file://`, mainly for tests) are fine.
fn ensure_endpoint_not_http(
  endpoint: &str,
) -> mogh_error::Result<()> {
  if endpoint.to_ascii_lowercase().starts_with("http://") {
    return Err(
      anyhow!(
        "Cleartext 'http://' endpoints are not supported: \
        the token would be sent unencrypted. Use https."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

impl Resolve<WriteArgs> for CreateFilesystemProvider {
  #[instrument(
    "CreateFilesystemProvider",
    skip_all,
    fields(
      operator = %client,
      filesystem_provider = self.name,
      kind = ?self.kind,
      endpoint = self.endpoint,
      poll_interval_secs = self.poll_interval_secs,
      inline_credential = self.credential.is_some(),
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;

    let kind = self.kind.unwrap_or(
      cicada_client::entities::filesystem_provider::FilesystemProviderKind::Git,
    );
    let endpoint = trimmed(Some(self.endpoint))
      .context("Filesystem provider requires 'endpoint'")
      .status_code(StatusCode::BAD_REQUEST)?;
    let endpoint = endpoint.trim_end_matches('/').to_string();
    ensure_endpoint_not_http(&endpoint)?;
    ensure_endpoint_no_userinfo(&endpoint)?;
    let credential = self.credential.filter(|c| !c.is_empty());
    let token_path = trimmed(self.token_path);
    if credential.is_some() && token_path.is_some() {
      return Err(
        anyhow!("Provide only one of 'credential' / 'token_path'")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if self.encryption_key.is_some() && credential.is_none() {
      return Err(
        anyhow!(
          "'encryption_key' only applies to an inline 'credential'"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let poll_interval_secs = self
      .poll_interval_secs
      .unwrap_or(DEFAULT_POLL_INTERVAL_SECS);

    // The provider names no repository, so there is nothing to
    // probe yet: the endpoint / credential are verified when a
    // filesystem sources a repository (or via
    // TestFilesystemProvider). The id is generated up front so
    // the inline credential can be encrypted (with the id as
    // associated data) and inserted atomically.
    let id = new_id();
    let provider_id =
      cicada_client::entities::filesystem_provider::FilesystemProviderId::from_u128(
        id.as_u128(),
      );
    let (encryption_key, credential) = match credential {
      Some(credential) => {
        let encryption_key =
          credential_encryption_key(self.encryption_key, None)
            .await?;
        let encrypted = encrypt_data(
          &encryption_key.0,
          credential.as_bytes(),
          &provider_id.0,
        )
        .await?;
        (Some(id_uuid(&encryption_key)?), Some(encrypted))
      }
      None => (None, None),
    };

    query::filesystem_provider::create_filesystem_provider(
      CreateFilesystemProviderQuery {
        id,
        name: self.name,
        kind,
        endpoint,
        poll_interval_secs: poll_interval_secs as i64,
        token_path,
        encryption_key,
        credential,
      },
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for UpdateFilesystemProvider {
  #[instrument(
    "UpdateFilesystemProvider",
    skip_all,
    fields(
      operator = %client,
      filesystem_provider = self.id.0,
      name = self.name,
      endpoint = self.endpoint,
      poll_interval_secs = self.poll_interval_secs,
      credential_updated = self.credential.is_some(),
      clear_credential = self.clear_credential,
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?;
    let credential = self.credential.take().filter(|c| !c.is_empty());
    self.endpoint = trimmed(self.endpoint)
      .map(|endpoint| endpoint.trim_end_matches('/').to_string());
    self.token_path = trimmed(self.token_path);
    let clear_credential =
      self.clear_credential.take().unwrap_or_default();
    if credential.is_some() && self.token_path.is_some() {
      return Err(
        anyhow!("Provide only one of 'credential' / 'token_path'")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if clear_credential
      && (credential.is_some() || self.token_path.is_some())
    {
      return Err(
        anyhow!(
          "'clear_credential' cannot be combined with 'credential' / 'token_path'"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let encryption_key = self.encryption_key.take();
    if encryption_key.is_some() && credential.is_none() {
      return Err(
        anyhow!(
          "'encryption_key' only applies alongside 'credential'; \
          use UpdateFilesystemProviderEncryptionKey to move the stored credential to another key"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let credential = match credential {
      Some(credential) => {
        let encryption_key = credential_encryption_key(
          encryption_key,
          provider.encryption_key.clone(),
        )
        .await?;
        let encrypted = encrypt_data(
          &encryption_key.0,
          credential.as_bytes(),
          &provider.id.0,
        )
        .await?;
        UpdateCredential::Inline(encryption_key, encrypted)
      }
      None if clear_credential => UpdateCredential::Clear,
      None if self.token_path.is_some() => UpdateCredential::File,
      None => UpdateCredential::Keep,
    };
    if let Some(endpoint) = &self.endpoint {
      ensure_endpoint_not_http(endpoint)?;
      ensure_endpoint_no_userinfo(endpoint)?;
    }
    // Anything that changes how the repositories are reached
    // warrants an immediate sync of the sourced filesystems, and
    // nothing else does: a rename (or an update resending the
    // current endpoint) must not sync every sourced filesystem
    // inline. Compared against the stored record; the inline
    // credential is write-only, so a new one counts as a change.
    let resync = resync_needed(
      &provider,
      self.endpoint.as_deref(),
      self.token_path.as_deref(),
      &credential,
    );
    let updated =
      query::filesystem_provider::update_filesystem_provider(
        UpdateFilesystemProviderQuery {
          id: self.id,
          name: self.name,
          endpoint: self.endpoint,
          poll_interval_secs: self
            .poll_interval_secs
            .map(|secs| secs as i64),
          token_path: self.token_path,
        },
        credential,
      )
      .await?;
    if resync && updated.archived.is_none() {
      // Best effort: failures land in the source statuses instead
      // of failing the update.
      let _ = sync_provider(&updated.id).await;
      return query::filesystem_provider::get_filesystem_provider(
        &updated.id.0,
      )
      .await;
    }
    Ok(updated)
  }
}

/// Whether an update changes how the provider's repositories are
/// reached (see UpdateFilesystemProvider): a different endpoint,
/// a new inline credential, a different token file, or dropping
/// the credential that is set. `endpoint` / `token_path` are the
/// update's normalized values (None = unchanged).
fn resync_needed(
  provider: &FilesystemProviderRecord,
  endpoint: Option<&str>,
  token_path: Option<&str>,
  credential: &UpdateCredential,
) -> bool {
  let credential_changed = match credential {
    UpdateCredential::Keep => false,
    UpdateCredential::Inline(..) => true,
    // Switching to a token file: from an inline credential, or
    // from another file.
    UpdateCredential::File => {
      provider.credential_set
        || provider.token_path.as_deref() != token_path
    }
    UpdateCredential::Clear => {
      provider.credential_set || provider.token_path.is_some()
    }
  };
  credential_changed
    || endpoint.is_some_and(|endpoint| endpoint != provider.endpoint)
}

//

/// Write a re-wrapped credential back, compare-and-swap on the
/// envelope it was read from (`expected_key`, the wrapped DEK).
/// It's the same guard `encryption::rotation` uses for every other
/// envelope move.
///
/// Without it an UpdateFilesystemProvider committing a fresh
/// credential between this handler's read and its write would be
/// silently reverted to the old one, and the syncs would keep
/// working until the old token is revoked remotely.
pub(crate) async fn store_moved_credential(
  id: &FilesystemProviderId,
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
  expected_key: &str,
) -> mogh_error::Result<FilesystemProviderRecord> {
  if !query::filesystem_provider::update_filesystem_provider_credential_if(
    id,
    encryption_key,
    data,
    expected_key,
  )
  .await?
  {
    return Err(
      anyhow!(
        "Filesystem provider credential changed concurrently, retry"
      )
      .status_code(StatusCode::CONFLICT),
    );
  }
  query::filesystem_provider::get_filesystem_provider(&id.0).await
}

impl Resolve<WriteArgs> for UpdateFilesystemProviderEncryptionKey {
  #[instrument(
    "UpdateFilesystemProviderEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      filesystem_provider = self.id.0,
      encryption_key = self.encryption_key.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?;
    let Some(data) =
      query::filesystem_provider::get_filesystem_provider_credential(
        &provider.id,
      )
      .await?
    else {
      // Nothing stored to move.
      return Ok(provider);
    };
    let encryption_key = provider.encryption_key.as_ref().context(
      "Filesystem provider has a credential but no encryption key",
    )?;
    let expected_key = data.key.clone();
    // Re encrypt the envelope key with the new master key.
    let data = rotate_encryption_key(
      &encryption_key.0,
      data,
      &provider.id.0,
      &self.encryption_key.0,
    )
    .await?;
    store_moved_credential(
      &provider.id,
      &self.encryption_key,
      data,
      &expected_key,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for RotateFilesystemProviderEnvelopeKey {
  #[instrument(
    "RotateFilesystemProviderEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      filesystem_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?;
    let Some(data) =
      query::filesystem_provider::get_filesystem_provider_credential(
        &provider.id,
      )
      .await?
    else {
      // Nothing stored to rotate.
      return Ok(provider);
    };
    let encryption_key = provider.encryption_key.as_ref().context(
      "Filesystem provider has a credential but no encryption key",
    )?;
    let expected_key = data.key.clone();
    // Re encrypt the credential with a fresh envelope key.
    let data =
      rotate_envelope_key(&encryption_key.0, data, &provider.id.0)
        .await?;
    store_moved_credential(
      &provider.id,
      encryption_key,
      data,
      &expected_key,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for RefreshFilesystemProvider {
  #[instrument(
    "RefreshFilesystemProvider",
    skip_all,
    fields(
      operator = %client,
      filesystem_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?;
    if provider.archived.is_some() {
      return Err(
        anyhow!(
          "Filesystem provider is archived. Restore it to resume syncing."
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    sync_provider(&provider.id).await.map_err(|e| {
      e.error.context(format!(
        "Filesystem provider '{}' refresh failed",
        provider.name
      ))
    })?;
    query::filesystem_provider::get_filesystem_provider(
      &provider.id.0,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for TestFilesystemProvider {
  #[instrument(
    "TestFilesystemProvider",
    skip_all,
    fields(
      operator = %client,
      filesystem_provider = self.id.0,
      repo = self.repo,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?;
    let repo =
      crate::filesystem_providers::validate_repo(&self.repo)?;
    let refs = probe_repo(&provider, &repo).await.map_err(|e| {
      e.error.context(format!(
        "Filesystem provider '{}' verification failed for \
          repository '{repo}'",
        provider.name
      ))
    })?;
    Ok(TestFilesystemProviderResponse {
      refs: refs.into_iter().map(|(name, _)| name).collect(),
    })
  }
}

//

impl Resolve<WriteArgs> for DeleteFilesystemProvider {
  #[instrument(
    "DeleteFilesystemProvider",
    skip_all,
    fields(
      operator = %client,
      filesystem_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?;
    if provider.archived.is_none() {
      // First delete archives; sources (and the cache) are kept.
      return query::filesystem_provider::delete_filesystem_provider(
        self.id.0,
      )
      .await;
    }
    // Purge: release the sources under the sync lock (an in-flight
    // sync must not write to the released filesystems), then drop
    // the repository cache.
    let lock = sync_lock(&provider.id.0);
    let guard = lock.lock().await;
    let purged =
      query::filesystem_provider::delete_filesystem_provider(
        self.id.0,
      )
      .await?;
    drop(guard);
    remove_cache(&purged.id.0).await;
    Ok(purged)
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteFilesystemProviders {
  #[instrument(
    "BatchDeleteFilesystemProviders",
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
    client.admin_only()?;
    // Already-archived ids get purged: take their sync locks (so
    // in-flight syncs finish before the sources release) and drop
    // their repository caches afterwards.
    let mut purging = Vec::new();
    for id in &self.ids {
      if let Ok(provider) =
        query::filesystem_provider::get_filesystem_provider(&id.0)
          .await
        && provider.archived.is_some()
      {
        purging.push(id.0.clone());
      }
    }
    let mut guards = Vec::with_capacity(purging.len());
    for id in &purging {
      guards.push(sync_lock(id).lock_owned().await);
    }
    let deleted =
      query::filesystem_provider::batch_delete_filesystem_providers(
        self.ids,
      )
      .await?;
    drop(guards);
    for id in &purging {
      remove_cache(id).await;
    }
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for RestoreFilesystemProvider {
  #[instrument(
    "RestoreFilesystemProvider",
    skip_all,
    fields(
      operator = %client,
      filesystem_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::filesystem_provider::restore_filesystem_provider(self.id)
      .await
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreFilesystemProviders {
  #[instrument(
    "BatchRestoreFilesystemProviders",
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
    client.admin_only()?;
    restore_all_in_tx(self.ids, |tx, id| {
      Box::pin(
        query::filesystem_provider::restore_filesystem_provider_on(
          tx, id,
        ),
      )
    })
    .await
  }
}
