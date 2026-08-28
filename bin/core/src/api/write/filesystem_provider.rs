use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    encryption_key::EncryptionKeyId,
    filesystem_provider::{FilesystemClaim, FilesystemProviderId},
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, trimmed},
  clients::git::GitRef,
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
    cache_dir, git_client, remove_cache, resolve_token, sync_lock,
    sync_provider,
  },
};

/// The default automatic sync interval, in seconds.
const DEFAULT_POLL_INTERVAL_SECS: u64 = 300;

/// The encryption key for an inline credential: the requested key
/// (checked to exist and be active), the provider's current key,
/// or the most recently created key.
async fn credential_encryption_key(
  requested: Option<EncryptionKeyId>,
  current: Option<EncryptionKeyId>,
) -> mogh_error::Result<EncryptionKeyId> {
  if let Some(id) = requested {
    let key =
      query::encryption_key::get_encryption_key(&id.0).await?;
    if key.archived.is_some() {
      return Err(
        anyhow!(
          "Encryption key '{}' is archived. Restore it before use.",
          key.name
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    return Ok(key.id);
  }
  if let Some(id) = current {
    return Ok(id);
  }
  Ok(query::encryption_key::default_encryption_key().await?.id)
}

/// Normalize and validate the claims: subpaths trimmed of slashes
/// with no `.` / `..` / empty components, refs trimmed, no
/// filesystem listed twice, and every filesystem existing and
/// active. Status fields are cleared (they are read-only).
async fn fix_claims(
  claims: Vec<FilesystemClaim>,
) -> mogh_error::Result<Vec<FilesystemClaim>> {
  let mut fixed = Vec::<FilesystemClaim>::new();
  for mut claim in claims {
    claim.subpath =
      claim.subpath.trim().trim_matches('/').to_string();
    if claim.subpath.split('/').any(|component| {
      !claim.subpath.is_empty()
        && (component.is_empty()
          || component == "."
          || component == "..")
    }) {
      return Err(
        anyhow!(
          "Invalid claim subpath '{}': no empty, '.' or '..' components",
          claim.subpath
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    claim.git_ref = trimmed(claim.git_ref);
    claim.synced_commit = None;
    claim.last_sync = None;
    claim.last_error = None;
    if fixed
      .iter()
      .any(|other| other.filesystem.0 == claim.filesystem.0)
    {
      return Err(
        anyhow!(
          "Filesystem '{}' is listed more than once",
          claim.filesystem.0
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Ensure the filesystem exists and is active.
    query::filesystem::get_filesystem(claim.filesystem.0.clone())
      .await
      .map_err(|e| {
        e.error.context(format!(
          "Claimed filesystem '{}' not found (or archived)",
          claim.filesystem.0
        ))
      })?;
    fixed.push(claim);
  }
  Ok(fixed)
}

/// Verify every claim's effective ref exists on the remote.
fn ensure_refs_exist(
  remote_refs: &[(String, String)],
  provider_ref: Option<&str>,
  claims: &[FilesystemClaim],
) -> mogh_error::Result<()> {
  let has_ref = |reference: &GitRef| match reference {
    GitRef::Head => {
      remote_refs.iter().any(|(name, _)| name == "HEAD")
    }
    GitRef::Named(name) => {
      let head = format!("refs/heads/{name}");
      let tag = format!("refs/tags/{name}");
      remote_refs
        .iter()
        .any(|(name, _)| *name == head || *name == tag)
    }
  };
  // The provider level ref is the default for future claims, so
  // it must exist even when no current claim uses it.
  let provider_reference = GitRef::of(provider_ref);
  if !has_ref(&provider_reference) {
    return Err(
      anyhow!(
        "The remote has no branch or tag named \
        '{provider_reference}'"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  for claim in claims {
    let reference =
      GitRef::of(claim.git_ref.as_deref().or(provider_ref));
    if !has_ref(&reference) {
      return Err(
        anyhow!(
          "The remote has no branch or tag named '{reference}' \
          (needed by the claim on filesystem '{}')",
          claim.filesystem.0
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  Ok(())
}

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
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;

    let kind = self.kind.unwrap_or(
      cicada_client::entities::filesystem_provider::FilesystemProviderKind::Git,
    );
    let endpoint = trimmed(Some(self.endpoint))
      .context("Filesystem provider requires 'endpoint'")
      .status_code(StatusCode::BAD_REQUEST)?;
    ensure_endpoint_not_http(&endpoint)?;
    let git_ref = trimmed(self.git_ref);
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
    let claims = fix_claims(self.filesystems).await?;
    let poll_interval_secs = self
      .poll_interval_secs
      .unwrap_or(DEFAULT_POLL_INTERVAL_SECS);

    // Prove the endpoint / credentials (and each claim's ref)
    // against the remote before the provider is created. The id
    // is generated up front so the inline credential can be
    // encrypted (with the id as associated data) and inserted
    // atomically, and so the probe uses the final cache location.
    let id = new_id();
    let provider_id = FilesystemProviderId::from_u128(id.as_u128());
    let probe_token = match (&credential, &token_path) {
      (Some(credential), _) => Some(credential.clone()),
      (None, Some(token_path)) => Some(
        crate::clients::ProviderCredential::File(token_path.clone())
          .value()
          .await
          .map_err(mogh_error::Error::from)?,
      ),
      (None, None) => None,
    };
    let git = crate::clients::git::Git::new(
      &endpoint,
      probe_token,
      cache_dir(&provider_id.0),
    );
    let remote_refs = git
      .ls_remote()
      .await
      .context("Filesystem provider verification failed")
      .status_code(StatusCode::BAD_REQUEST)?;
    ensure_refs_exist(&remote_refs, git_ref.as_deref(), &claims)?;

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

    let provider =
      match query::filesystem_provider::create_filesystem_provider(
        CreateFilesystemProviderQuery {
          id,
          name: self.name,
          kind,
          endpoint,
          git_ref,
          poll_interval_secs: poll_interval_secs as i64,
          token_path,
          encryption_key,
          credential,
          filesystems: claims,
        },
      )
      .await
      {
        Ok(provider) => provider,
        Err(e) => {
          // The probe already initialized this provider's cache;
          // don't leave it orphaned (eg. on a duplicate name).
          remove_cache(&provider_id.0).await;
          return Err(e);
        }
      };

    // Populate the claimed filesystems right away. Failures land
    // in the provider / claim statuses of the returned record
    // rather than failing the (already verified) create.
    if !provider.filesystems.is_empty() {
      let _ = sync_provider(&provider.id).await;
      return query::filesystem_provider::get_filesystem_provider(
        &provider.id.0,
      )
      .await;
    }
    Ok(provider)
  }
}

//

impl Resolve<WriteArgs> for UpdateFilesystemProvider {
  async fn resolve(
    mut self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?;
    let credential = self.credential.take().filter(|c| !c.is_empty());
    self.endpoint = trimmed(self.endpoint);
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
    let filesystems = match self.filesystems {
      Some(claims) => Some(fix_claims(claims).await?),
      None => None,
    };
    if let Some(endpoint) = &self.endpoint {
      ensure_endpoint_not_http(endpoint)?;
    }
    // `git_ref: Some("")` clears the ref (back to the remote
    // HEAD).
    let git_ref = self.git_ref.map(|git_ref| trimmed(Some(git_ref)));
    // Anything that changes what a sync would produce (or how the
    // repo is reached) warrants an immediate sync afterwards.
    let resync = self.endpoint.is_some()
      || git_ref.is_some()
      || filesystems.is_some()
      || !matches!(credential, UpdateCredential::Keep);
    // The claim replacement happens under the provider's sync
    // lock, so an in-flight sync never writes to just-released
    // filesystems (a queued sync re-reads the record and sees the
    // new claims).
    let lock = sync_lock(&provider.id.0);
    let guard = lock.lock().await;
    let updated =
      query::filesystem_provider::update_filesystem_provider(
        UpdateFilesystemProviderQuery {
          id: self.id,
          name: self.name,
          endpoint: self.endpoint,
          git_ref,
          poll_interval_secs: self
            .poll_interval_secs
            .map(|secs| secs as i64),
          token_path: self.token_path,
          filesystems,
        },
        credential,
      )
      .await?;
    drop(guard);
    if resync && updated.archived.is_none() {
      // Best effort, like the create's initial sync: failures land
      // in the fetch / claim statuses instead of failing the
      // update.
      let _ = sync_provider(&updated.id).await;
      return query::filesystem_provider::get_filesystem_provider(
        &updated.id.0,
      )
      .await;
    }
    Ok(updated)
  }
}

//

impl Resolve<WriteArgs> for UpdateFilesystemProviderEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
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
    // Re encrypt the envelope key with the new master key.
    let data = rotate_encryption_key(
      &encryption_key.0,
      data,
      &provider.id.0,
      &self.encryption_key.0,
    )
    .await?;
    query::filesystem_provider::update_filesystem_provider_credential(
      &provider.id,
      &self.encryption_key,
      data,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for RotateFilesystemProviderEnvelopeKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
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
    // Re encrypt the credential with a fresh envelope key.
    let data =
      rotate_envelope_key(&encryption_key.0, data, &provider.id.0)
        .await?;
    query::filesystem_provider::update_filesystem_provider_credential(
      &provider.id,
      encryption_key,
      data,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for RefreshFilesystemProvider {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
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
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?;
    let token = resolve_token(&provider).await?;
    let refs = git_client(&provider, token)
      .ls_remote()
      .await
      .map_err(|e| {
        mogh_error::Error::from(e.context(format!(
          "Filesystem provider '{}' verification failed",
          provider.name
        )))
      })?;
    Ok(TestFilesystemProviderResponse {
      refs: refs.into_iter().map(|(name, _)| name).collect(),
    })
  }
}

//

impl Resolve<WriteArgs> for DeleteFilesystemProvider {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?;
    if provider.archived.is_none() {
      // First delete archives; claims (and the cache) are kept.
      return query::filesystem_provider::delete_filesystem_provider(
        self.id.0,
      )
      .await;
    }
    // Purge: release the claims under the sync lock (an in-flight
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
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // Already-archived ids get purged: take their sync locks (so
    // in-flight syncs finish before the claims release) and drop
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
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::filesystem_provider::restore_filesystem_provider(self.id)
      .await
  }
}
