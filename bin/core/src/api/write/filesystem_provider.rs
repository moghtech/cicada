use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    filesystem_provider::{
      FilesystemProviderId, FilesystemProviderKind,
      FilesystemProviderRecord,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::{
    WriteArgs,
    encryption_key::is_super_admin,
    ensure_host_path_allowed,
    provider_rules::{
      CicadaIdentityUpdate, canonical_cicada_credential,
      credential_id_moved, endpoint_moved, ensure_cicada_connection,
      ensure_cicada_identity_unchanged,
      ensure_credential_id_reentered, ensure_credential_reentered,
      merged_credential_id, seal_provider_credential,
    },
    restore_all_in_tx, trimmed,
  },
  clients::{
    ProviderCredential,
    cicada::{self as cicada_client_rules, forget_tokens},
    ensure_endpoint_no_userinfo,
  },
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
  encryption::move_provider_credential,
  filesystem_providers::{cicada, git, sync_locks, sync_provider},
  names::validate_plain_name,
};

/// The endpoint rule of a provider kind: Cicada endpoints are
/// http(s) urls of another Core (never a local path, even for a
/// super admin; http allowed like for Cicada secret providers, with
/// a warning); git endpoints refuse http, and those that are not
/// https take a super admin.
fn ensure_kind_endpoint(
  client: &crate::auth::middleware::Client,
  kind: FilesystemProviderKind,
  endpoint: &str,
  current: Option<&str>,
) -> mogh_error::Result<()> {
  ensure_endpoint_no_userinfo(endpoint)?;
  match kind {
    FilesystemProviderKind::Git => {
      ensure_endpoint_not_http(endpoint)?;
      ensure_endpoint_allowed(client, endpoint, current)
    }
    FilesystemProviderKind::Cicada => {
      ensure_cicada_connection(Some(endpoint), None)
    }
  }
}

/// A `credential_id` on a provider kind: the remote api key of a
/// Cicada provider; git carries none (400).
fn ensure_kind_credential_id(
  kind: FilesystemProviderKind,
  credential_id: Option<&str>,
) -> mogh_error::Result<()> {
  let Some(credential_id) = credential_id else {
    return Ok(());
  };
  match kind {
    FilesystemProviderKind::Git => Err(
      anyhow!("'credential_id' only applies to Cicada providers")
        .status_code(StatusCode::BAD_REQUEST),
    ),
    FilesystemProviderKind::Cicada => {
      ensure_cicada_connection(None, Some(credential_id))
    }
  }
}

/// The default automatic sync interval, in seconds.
const DEFAULT_POLL_INTERVAL_SECS: u64 = 300;

use super::provider_rules::credential_encryption_key;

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

/// A filesystem provider endpoint that is not an https url (http is
/// refused outright): a local path or a `file://` url (git clones
/// from the Core host's own filesystem), or another transport
/// (`ssh://`, which authenticates with the Core host's own keys).
/// Either reaches what the Core host holds rather than a remote
/// the admin names, so it is a super admin's to set, like the
/// credential file paths ([ensure_host_path_allowed]).
fn ensure_endpoint_allowed(
  client: &crate::auth::middleware::Client,
  endpoint: &str,
  current: Option<&str>,
) -> mogh_error::Result<()> {
  if endpoint.to_ascii_lowercase().starts_with("https://")
    || current == Some(endpoint)
    || client.as_user().is_ok_and(|user| user.super_admin)
  {
    return Ok(());
  }
  Err(
    anyhow!(
      "Only a super admin can set a filesystem provider 'endpoint' \
      that is not an https:// url: a local path or file:// url \
      clones from the Core host's own filesystem"
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// The endpoint re-entry rule ([ensure_credential_reentered]) for
/// an update of `stored` moving `endpoint` (the normalized request
/// value, None = left out). `reentered`: the request carries an
/// inline credential or a super admin's `token_path`, or drops the
/// credential (`clear_credential`: nothing stored reaches the new
/// endpoint either).
fn ensure_repoint_allowed(
  stored: &FilesystemProviderRecord,
  endpoint: Option<&str>,
  reentered: bool,
) -> mogh_error::Result<()> {
  ensure_credential_reentered(
    endpoint_moved(endpoint, Some(&stored.endpoint)),
    stored.credential_set || stored.token_path.is_some(),
    reentered,
  )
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
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    self.name =
      validate_plain_name("filesystem provider", &self.name)?;

    let kind = self.kind.unwrap_or(FilesystemProviderKind::Git);
    let endpoint = trimmed(Some(self.endpoint))
      .context("Filesystem provider requires 'endpoint'")
      .status_code(StatusCode::BAD_REQUEST)?;
    let endpoint = endpoint.trim_end_matches('/').to_string();
    ensure_kind_endpoint(client, kind, &endpoint, None)?;
    let credential_id = trimmed(self.credential_id);
    ensure_kind_credential_id(kind, credential_id.as_deref())?;
    let credential = trimmed(self.credential);
    let token_path = trimmed(self.token_path);
    ensure_host_path_allowed(
      client,
      "token_path",
      token_path.as_deref(),
      None,
    )?;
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
    let poll_interval_secs =
      query::filesystem_provider::validate_poll_interval(
        self
          .poll_interval_secs
          .unwrap_or(DEFAULT_POLL_INTERVAL_SECS),
      )?;
    let credential = match kind {
      FilesystemProviderKind::Git => credential,
      FilesystemProviderKind::Cicada => {
        let credential = match (credential, &token_path) {
          (Some(credential), _) => Some(
            canonical_cicada_credential(
              credential_id.as_deref(),
              &credential,
            )?
            .to_string(),
          ),
          (None, Some(_)) => None,
          (None, None) => {
            return Err(
              anyhow!(
                "Cicada filesystem providers require a credential: \
                'credential' (stored encrypted on the database) or \
                'token_path' (credential file on the Core host)"
              )
              .status_code(StatusCode::BAD_REQUEST),
            );
          }
        };
        // The remote Core names every source, so the connection is
        // verified now: another Core (not this one), and the
        // credential authenticates there.
        cicada::probe_candidate(
          &endpoint,
          credential_id.as_deref(),
          match (&credential, &token_path) {
            (Some(credential), _) => ProviderCredential::Inline(
              secrecy::SecretString::from(credential.clone()),
            ),
            (None, token_path) => ProviderCredential::File(
              token_path.clone().unwrap_or_default(),
            ),
          },
        )
        .await
        .map_err(|e| {
          e.error.context("Filesystem provider verification failed")
        })
        .status_code(StatusCode::BAD_REQUEST)?;
        cicada_client_rules::warn_http(
          &format!("Cicada filesystem provider '{}'", self.name),
          &endpoint,
          credential_id.as_deref(),
          "file contents",
        );
        credential
      }
    };

    // A git provider names no repository, so there is nothing to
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
        let (encryption_key, encrypted) = seal_provider_credential(
          self.encryption_key,
          None,
          &credential,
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
        credential_id,
        poll_interval_secs,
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
    self.name = self
      .name
      .map(|name| validate_plain_name("filesystem provider", &name))
      .transpose()?;
    let poll_interval_secs = self
      .poll_interval_secs
      .map(query::filesystem_provider::validate_poll_interval)
      .transpose()?;
    let credential = trimmed(self.credential.take());
    self.endpoint = trimmed(self.endpoint)
      .map(|endpoint| endpoint.trim_end_matches('/').to_string());
    self.token_path = trimmed(self.token_path);
    ensure_host_path_allowed(
      client,
      "token_path",
      self.token_path.as_deref(),
      provider.token_path.as_deref(),
    )?;
    let clear_credential =
      self.clear_credential.take().unwrap_or_default();
    let cicada_kind = provider.kind == FilesystemProviderKind::Cicada;
    if cicada_kind && clear_credential {
      return Err(
        anyhow!(
          "Cicada filesystem providers always hold a credential: \
          'clear_credential' does not apply"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // An empty string clears the credential id (an absent field
    // leaves it unchanged); on a git provider, where none is ever
    // set, that is a no-op.
    let clear_credential_id = cicada_kind
      && self
        .credential_id
        .as_deref()
        .is_some_and(|id| id.trim().is_empty());
    self.credential_id = trimmed(self.credential_id);
    ensure_kind_credential_id(
      provider.kind,
      self.credential_id.as_deref(),
    )?;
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
    if let Some(endpoint) = &self.endpoint {
      ensure_kind_endpoint(
        client,
        provider.kind,
        endpoint,
        Some(provider.endpoint.as_str()),
      )?;
    }
    // A plain admin's `token_path` can only be the stored one (the
    // host path gate above): that does not enter the credential.
    let reentered = credential.is_some()
      || clear_credential
      || (is_super_admin(client) && self.token_path.is_some());
    ensure_repoint_allowed(
      &provider,
      self.endpoint.as_deref(),
      reentered,
    )?;
    let merged_id = merged_credential_id(
      provider.credential_id.as_deref(),
      self.credential_id.as_deref(),
      clear_credential_id,
    )
    .map(str::to_string);
    let credential_id_changed = cicada_kind
      && credential_id_moved(
        provider.credential_id.as_deref(),
        self.credential_id.as_deref(),
        clear_credential_id,
      );
    ensure_credential_id_reentered(credential_id_changed, reentered)?;
    // An inline Cicada credential is parsed against the merged
    // credential id (the auth mode), and stored canonical. The
    // locked row must still merge to that id.
    let validated_credential_id =
      (cicada_kind && reentered).then(|| merged_id.clone());
    let credential = match credential {
      Some(credential) if cicada_kind => Some(
        canonical_cicada_credential(
          merged_id.as_deref(),
          &credential,
        )?
        .to_string(),
      ),
      credential => credential,
    };
    // A Cicada provider moving to another endpoint or credential is
    // verified like at create, before anything is stored. Whenever
    // the probe fires, the rules above guarantee the request carries
    // the credential (inline, or a super admin's token_path): a
    // stored credential is never probed against a new endpoint.
    let mut probed_endpoint = None;
    if cicada_kind
      && (endpoint_moved(
        self.endpoint.as_deref(),
        Some(&provider.endpoint),
      ) || reentered
        || credential_id_changed)
    {
      let probe_credential = match (&credential, &self.token_path) {
        (Some(credential), _) => ProviderCredential::Inline(
          secrecy::SecretString::from(credential.clone()),
        ),
        (None, Some(token_path)) => {
          ProviderCredential::File(token_path.clone())
        }
        (None, None) => {
          return Err(
            anyhow!(
              "A Cicada filesystem provider is verified with the \
              credential the update carries"
            )
            .into(),
          );
        }
      };
      let endpoint =
        self.endpoint.as_deref().unwrap_or(&provider.endpoint);
      probed_endpoint = Some(endpoint.to_string());
      cicada_client_rules::warn_http(
        &format!("Cicada filesystem provider '{}'", provider.name),
        endpoint,
        merged_id.as_deref(),
        "file contents",
      );
      cicada::probe_candidate(
        endpoint,
        merged_id.as_deref(),
        probe_credential,
      )
      .await
      .map_err(|e| {
        e.error.context("Filesystem provider verification failed")
      })
      .status_code(StatusCode::BAD_REQUEST)?;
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
        let (encryption_key, encrypted) = seal_provider_credential(
          encryption_key,
          provider.encryption_key.clone(),
          &credential,
          &provider.id.0,
        )
        .await?;
        UpdateCredential::Inline(encryption_key, encrypted)
      }
      None if clear_credential => UpdateCredential::Clear,
      None if self.token_path.is_some() => UpdateCredential::File,
      None => UpdateCredential::Keep,
    };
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
    ) || credential_id_changed;
    let (endpoint, token_path, credential_id) = (
      self.endpoint.clone(),
      self.token_path.clone(),
      self.credential_id.clone(),
    );
    let updated =
      query::filesystem_provider::update_filesystem_provider(
        UpdateFilesystemProviderQuery {
          id: self.id,
          name: self.name,
          endpoint: self.endpoint,
          credential_id: self.credential_id,
          clear_credential_id,
          poll_interval_secs,
          token_path: self.token_path,
        },
        credential,
        // Decisive: the gates comparing with the stored values,
        // again on the locked row.
        |stored| {
          ensure_host_path_allowed(
            client,
            "token_path",
            token_path.as_deref(),
            stored.token_path.as_deref(),
          )?;
          if let Some(endpoint) = &endpoint {
            ensure_kind_endpoint(
              client,
              stored.kind,
              endpoint,
              Some(stored.endpoint.as_str()),
            )?;
          }
          ensure_repoint_allowed(
            stored,
            endpoint.as_deref(),
            reentered,
          )?;
          if cicada_kind {
            ensure_cicada_identity_unchanged(
              stored.credential_id.as_deref(),
              &stored.endpoint,
              &CicadaIdentityUpdate {
                credential_id: credential_id.as_deref(),
                clear_credential_id,
                reentered,
                validated_credential_id: validated_credential_id
                  .as_ref()
                  .map(|validated| validated.as_deref()),
                probed_endpoint: probed_endpoint.as_deref(),
                endpoint: endpoint.as_deref(),
              },
            )?;
          }
          Ok(())
        },
      )
      .await?;
    // Before the resync: its remote calls must not reuse a token of
    // the old endpoint / credential.
    forget_tokens(&updated.id.0);
    // The repository caches are keyed by clone url: those of the old
    // endpoint are no source's any more.
    if updated.kind == FilesystemProviderKind::Git
      && updated.endpoint != provider.endpoint
    {
      git::collect_caches(&updated.id.0).await;
    }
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
    // Nothing stored to move.
    if !provider.credential_set {
      return Ok(provider);
    }
    // Read from the database, like at create: the process key map
    // still serves a key archived on another instance (400).
    let to =
      credential_encryption_key(Some(self.encryption_key), None)
        .await?;
    // Only the wrapped data key is re-encrypted, under the new key.
    move_provider_credential(provider, Some(&to)).await?;
    query::filesystem_provider::get_filesystem_provider(&self.id.0)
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
    // A fresh data key under the same key (nothing stored: no-op).
    move_provider_credential(provider, None).await?;
    query::filesystem_provider::get_filesystem_provider(&self.id.0)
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
    if provider.kind == FilesystemProviderKind::Cicada {
      cicada::test_provider(&provider, &self.repo).await.map_err(
        |e| {
          e.error.context(format!(
            "Filesystem provider '{}' verification failed",
            provider.name
          ))
        },
      )?;
      return Ok(TestFilesystemProviderResponse { refs: Vec::new() });
    }
    let repo = git::validate_repo(&self.repo)?;
    let refs =
      git::probe_repo(&provider, &repo).await.map_err(|e| {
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
    forget_tokens(&self.id.0);
    delete_providers(vec![self.id])
      .await?
      .pop()
      .context("No FilesystemProvider matching given ID")
      .status_code(StatusCode::NOT_FOUND)
  }
}

/// The delete of [DeleteFilesystemProvider] /
/// [BatchDeleteFilesystemProviders]: the first delete archives
/// (sources and repository cache kept), a delete of an archived
/// provider purges it, releasing its sources, then drops its cache.
/// Which one is decided on the rows the query locks, so the sync
/// locks of every provider named are held around it (an in-flight
/// sync must not write to the released filesystems): a purge never
/// runs beside a sync, whatever a concurrent delete or restore did
/// since the request arrived.
async fn delete_providers(
  ids: Vec<FilesystemProviderId>,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  let guards = sync_locks(ids.iter().map(|id| id.0.as_str())).await;
  let deletes =
    query::filesystem_provider::batch_delete_filesystem_providers(
      ids,
    )
    .await?;
  drop(guards);
  for id in &deletes.purged {
    git::remove_cache(&id.0).await;
  }
  Ok(deletes.deleted)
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
    for id in &self.ids {
      forget_tokens(&id.0);
    }
    delete_providers(self.ids).await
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
    forget_tokens(&self.id.0);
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
    for id in &self.ids {
      forget_tokens(&id.0);
    }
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
