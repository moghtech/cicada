use axum::http::StatusCode;
use cicada_client::{
  api::write::{
    BatchDeleteFilesystems, BatchRestoreFilesystems,
    CreateFilesystem, DeleteFilesystem, RefreshFilesystem,
    RestoreFilesystem, UpdateFilesystem,
  },
  entities::{
    CheckpointingMode, InterpolationMode,
    capability::{Capability, ScopeKind},
    filesystem::{FilesystemId, FilesystemRecord},
    provider::{ProviderId, ProviderKind, ProviderRecord},
  },
};
use mogh_error::anyhow::anyhow;
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::{
    requirement::filesystem_update,
    write::{
      WriteArgs,
      checkpoint::{
        checked_retention, checked_retention_update,
        created_retention_removes, retention_refused,
        retention_removes,
      },
      ensure_may_attach_key, in_request_order, provider_rules,
      restore_all_in_tx, trimmed,
    },
  },
  db::query::{
    self, filesystem::SourceChange, filesystem_source::Source,
  },
  filesystem_providers::{
    cicada, git, sync_filesystem, sync_locks, validate_subpath,
  },
  names::validate_filesystem_name,
  permission::{Access, delete_mode, ensure_naming, may_name},
  ws::events::AccessChange,
};

/// The source's provider, which must be active to source from (see
/// [provider_rules::active_provider]).
async fn active_provider(
  provider: &ProviderId,
) -> mogh_error::Result<ProviderRecord> {
  provider_rules::active_provider(
    &provider.0,
    "sourcing filesystems from it",
  )
  .await
}

/// Normalize a merged source's fields by its provider's kind.
/// `explicit_git_ref` / `explicit_environments`: whether the request
/// sent them (an inherited value of the other kind is dropped, an
/// explicit one is a 400).
fn normalize_source(
  kind: ProviderKind,
  source: &mut Source,
  explicit_git_ref: bool,
  explicit_environments: bool,
) -> mogh_error::Result<()> {
  source.subpath = validate_subpath(&source.subpath)?;
  match kind {
    ProviderKind::OvhKms
    | ProviderKind::Barbican
    | ProviderKind::Vault => {
      return Err(
        anyhow!("{kind} providers serve no filesystems")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    ProviderKind::Git => {
      source.repo = git::validate_repo(&source.repo)?;
      if !source.environments.is_empty() {
        if explicit_environments {
          return Err(
            anyhow!(
              "'source_environments' only applies to Cicada \
              filesystem providers: git files sync as stored and \
              interpolate locally"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
        source.environments.clear();
      }
    }
    ProviderKind::Cicada => {
      source.repo = cicada::validate_remote_filesystem(&source.repo)?;
      if source.git_ref.is_some() {
        if explicit_git_ref {
          return Err(
            anyhow!(
              "'git_ref' only applies to filesystems sourced from a Git provider"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
        source.git_ref = None;
      }
      source.environments = cicada::validate_source_environments(
        std::mem::take(&mut source.environments),
      )?;
    }
  }
  Ok(())
}

/// Prove a (normalized) source against the remote: git, the ref
/// exists on the repository (which also verifies the endpoint and
/// credential reach it); Cicada, the remote filesystem, subpath and
/// environments are readable by the remote user. Returns the remote
/// filesystem's interpolation mode (Cicada).
async fn verify_source(
  provider: &ProviderRecord,
  source: &Source,
) -> mogh_error::Result<Option<InterpolationMode>> {
  match provider.kind {
    ProviderKind::OvhKms
    | ProviderKind::Barbican
    | ProviderKind::Vault => Err(
      anyhow!(
        "Provider '{}' is a {} provider: it serves no filesystems",
        provider.name,
        provider.kind
      )
      .status_code(StatusCode::BAD_REQUEST),
    ),
    ProviderKind::Git => {
      git::verify_source(
        provider,
        &source.repo,
        source.git_ref.as_deref(),
      )
      .await?;
      Ok(None)
    }
    ProviderKind::Cicada => cicada::verify_source(
      provider,
      &source.repo,
      &source.subpath,
      &source.environments,
    )
    .await
    .map_err(|e| {
      e.error.context(format!(
        "Failed to verify remote filesystem '{}' on filesystem \
        provider '{}'",
        source.repo, provider.name
      ))
    })
    .status_code(StatusCode::BAD_REQUEST),
  }
}

/// A filesystem's modes are the defaults its nodes' `Inherit`
/// resolves to, so the filesystem itself cannot inherit: 400 (the
/// `filesystems` CHECKs refuse it too, as a generic 400 without
/// this reason).
fn ensure_concrete_modes(
  checkpointing: Option<CheckpointingMode>,
  interpolation: Option<InterpolationMode>,
) -> mogh_error::Result<()> {
  let field = if checkpointing == Some(CheckpointingMode::Inherit) {
    "checkpointing"
  } else if interpolation == Some(InterpolationMode::Inherit) {
    "interpolation"
  } else {
    return Ok(());
  };
  Err(
    anyhow!(
      "A filesystem's '{field}' cannot be 'Inherit': it is the \
      default its nodes inherit. Pick a concrete mode."
    )
    .status_code(StatusCode::BAD_REQUEST),
  )
}

/// Take the sync locks of the providers involved in a source
/// change (the previous and the new one, when they differ), in
/// id order so concurrent updates cannot deadlock. While held,
/// no in-flight sync can write through a source that is being
/// replaced or released.
async fn source_change_guards(
  providers: [Option<&str>; 2],
) -> Vec<tokio::sync::OwnedMutexGuard<()>> {
  sync_locks(providers.into_iter().flatten()).await
}

/// The sync lock of the filesystem's source provider (none for a
/// filesystem without a source), re-read inside the lock in case
/// the source moved to another provider while waiting for it.
async fn source_sync_guard(
  filesystem: &FilesystemId,
) -> mogh_error::Result<Vec<tokio::sync::OwnedMutexGuard<()>>> {
  loop {
    let provider = query::filesystem_source::get_source(filesystem)
      .await?
      .map(|source| source.provider.0);
    let guards = sync_locks(provider.as_deref()).await;
    let now = query::filesystem_source::get_source(filesystem)
      .await?
      .map(|source| source.provider.0);
    if now == provider {
      return Ok(guards);
    }
  }
}

impl Resolve<WriteArgs> for CreateFilesystem {
  #[instrument(
    "CreateFilesystem",
    skip_all,
    fields(
      operator = %client,
      filesystem = super::span::text(&self.name),
      checkpointing = ?self.checkpointing,
      interpolation = ?self.interpolation,
      encryption_key = super::span::opt_id(&self.encryption_key),
      provider = super::span::opt_id(&self.provider),
      repo = super::span::opt_text(&self.repo),
      git_ref = super::span::opt_text(&self.git_ref),
      subpath = super::span::opt_text(&self.subpath),
      source_environments = super::span::debug(&self.source_environments),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::FilesystemCreate)?;
    self.name = validate_filesystem_name(&self.name)?;
    // A group of its name reads it (implied access), its source's
    // files included: the reach of `provider:attach`, which a
    // source takes. A new filesystem holds nothing else a name
    // could grant, so no naming rule. A chosen key needs attaching,
    // the default key does not (see CreateEnvironment).
    if let Some(key) = &self.encryption_key {
      ensure_may_attach_key(&access, key, None)?;
    }
    if let Some(provider) = &self.provider {
      access.ensure(Capability::ProviderAttach, provider)?;
    }
    // An empty list is no source field (the raw default).
    if self
      .source_environments
      .as_ref()
      .is_some_and(|environments| environments.is_empty())
    {
      self.source_environments = None;
    }
    ensure_concrete_modes(self.checkpointing, self.interpolation)?;
    checked_retention(self.checkpoint_retention)?;
    // A finite retention removes the checkpoints of the files the
    // filesystem will hold: `checkpoint:delete` on it, which only a
    // holder on every filesystem has on a new one (see
    // retention_removes).
    if created_retention_removes(self.checkpoint_retention)
      && !access
        .every(Capability::CheckpointDelete, ScopeKind::Filesystem)
    {
      return Err(retention_refused("every filesystem"));
    }
    // The in-use encryption key is filesystem-wide: resolve the
    // default at creation so every filesystem carries a concrete
    // key. A filesystem created before any key exists stays
    // keyless and adopts the default on its first file write.
    if self.encryption_key.is_none() {
      self.encryption_key =
        query::encryption_key::maybe_default_encryption_key()
          .await?
          .map(|key| key.id);
    }
    // A chosen key must be usable before it is adopted (like
    // CreateEnvironment): an archived key, or one awaiting
    // initialization or failing to load, would leave a filesystem
    // no file can be written to. Before the source is verified, so
    // a doomed create pays for no remote probe.
    if let Some(key) = &self.encryption_key {
      crate::encryption::usable_encryption_key(&key.0).await?;
    }
    // Normalize and verify the source fields: a source is the
    // provider + repo pair, optionally with a ref / subpath.
    let sourced = self.provider.is_some()
      || self.repo.is_some()
      || self.git_ref.is_some()
      || self.subpath.is_some()
      || self.source_environments.is_some();
    if sourced {
      let (Some(provider), Some(repo)) = (&self.provider, &self.repo)
      else {
        return Err(
          anyhow!(
            "A source requires both 'provider' and 'repo' \
            (git_ref / subpath / source_environments only refine \
            them)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      };
      let provider = active_provider(provider).await?;
      let git_ref = trimmed(self.git_ref.take());
      let mut source = Source {
        filesystem: FilesystemId::default(),
        provider: provider.id.clone(),
        repo: repo.clone(),
        git_ref,
        subpath: self.subpath.take().unwrap_or_default(),
        environments: self
          .source_environments
          .take()
          .unwrap_or_default(),
        synced_commit: None,
      };
      normalize_source(provider.kind, &mut source, true, true)?;
      let remote_mode = verify_source(&provider, &source).await?;
      // A Cicada source's files interpolate like on the remote.
      if self.interpolation.is_none() {
        self.interpolation = remote_mode;
      }
      self.repo = Some(source.repo);
      self.git_ref = source.git_ref;
      self.subpath = Some(source.subpath);
      self.source_environments = (!source.environments.is_empty())
        .then_some(source.environments);
    }
    // No lock needed around the insert: a provider sync running
    // concurrently read its sources before this filesystem
    // existed, and the immediate sync below serializes normally.
    let mut created =
      query::filesystem::create_filesystem(self).await?;
    if sourced {
      // Populate right away. Failures land in the source status
      // of the returned record rather than failing the (already
      // verified) create.
      let _ = sync_filesystem(&created.id).await;
      created =
        query::filesystem::get_filesystem(created.id.0).await?;
    }
    // A group of its name reads it (implied access): after the first
    // sync, so its devices find the files in place.
    AccessChange::implied_moved(vec![created.name.clone()]);
    Ok(written(&access, created))
  }
}

//

impl Resolve<WriteArgs> for UpdateFilesystem {
  #[instrument(
    "UpdateFilesystem",
    skip_all,
    fields(
      operator = %client,
      filesystem = super::span::id(&self.id),
      name = super::span::opt_text(&self.name),
      checkpointing = ?self.checkpointing,
      checkpoint_retention = self.checkpoint_retention,
      clear_checkpoint_retention = self.clear_checkpoint_retention,
      interpolation = ?self.interpolation,
      encryption_key = super::span::opt_id(&self.encryption_key),
      provider = super::span::opt_id(&self.provider),
      repo = super::span::opt_text(&self.repo),
      git_ref = super::span::opt_text(&self.git_ref),
      subpath = super::span::opt_text(&self.subpath),
      source_environments = super::span::debug(&self.source_environments),
      clear_source = self.clear_source,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let clear_source = self.clear_source.unwrap_or_default();
    // An empty list alone, on a filesystem without a source, is no
    // source field (the raw default): a no-op, not a source to set.
    if self
      .source_environments
      .as_ref()
      .is_some_and(|environments| environments.is_empty())
      && self.provider.is_none()
      && self.repo.is_none()
      && self.git_ref.is_none()
      && self.subpath.is_none()
      && query::filesystem_source::get_source(&self.id)
        .await?
        .is_none()
    {
      self.source_environments = None;
    }
    let source_fields = self.provider.is_some()
      || self.repo.is_some()
      || self.git_ref.is_some()
      || self.subpath.is_some()
      || self.source_environments.is_some();
    if clear_source && source_fields {
      return Err(
        anyhow!(
          "'clear_source' cannot be combined with the source \
          fields (provider / repo / git_ref / subpath / \
          source_environments)"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Source changes control repository access and lock / unlock
    // the node tree, and a key change rotates every node and
    // checkpoint onto the chosen key (like the environment-wide
    // key): they take their own capabilities, not just filesystem
    // write permission.
    // A rename takes `filesystem:rename`, the source
    // `filesystem:source`, the other settings `filesystem:update`:
    // the request opens with one (see filesystem_update) and takes
    // each part it sets.
    let access = Access::of(client).await?;
    access.ensure_any(&filesystem_update(&self), &self.id)?;
    if self.checkpointing.is_some()
      || self.checkpoint_retention.is_some()
      || self.clear_checkpoint_retention == Some(true)
      || self.interpolation.is_some()
      || self.encryption_key.is_some()
    {
      access.ensure(Capability::FilesystemUpdate, &self.id)?;
    }
    if clear_source || source_fields {
      access.ensure(Capability::FilesystemSource, &self.id)?;
    }
    if self.encryption_key.is_some() || self.name.is_some() {
      let current = query::filesystem::fetch_any(&self.id).await?;
      if let Some(key) = &self.encryption_key {
        ensure_may_attach_key(
          &access,
          key,
          current.encryption_key.as_ref(),
        )?;
      }
      // A name equal to the stored one is no rename, and is not
      // validated: a filesystem named before a name rule (a control
      // character, say) keeps working with its name re-sent.
      if let Some(name) = &self.name
        && *name != current.name
      {
        let name = validate_filesystem_name(name)?;
        // Devices mount it by name: a rename takes
        // `filesystem:rename`. A group of its name reads it (implied
        // access): a rename needs what that hands out on it, the
        // naming rule (re-sending the current name is no rename).
        if current.name != name {
          access.ensure(Capability::FilesystemRename, &self.id)?;
          ensure_naming(&access, Capability::FileRead, &self.id)?;
        }
        self.name = Some(name);
      }
    }
    ensure_concrete_modes(self.checkpointing, self.interpolation)?;
    if checked_retention_update(
      self.checkpoint_retention,
      self.clear_checkpoint_retention,
    )? {
      // A finite retention, or a clear, removes the checkpoints of
      // the filesystem's files: `checkpoint:delete` on all of it (see
      // retention_removes).
      let current = query::filesystem::fetch_any(&self.id).await?;
      if retention_removes(
        current.checkpoint_retention,
        self.checkpoint_retention,
        self.clear_checkpoint_retention,
      ) && !access
        .allows(Capability::CheckpointDelete, &current.id)
      {
        return Err(retention_refused("the whole filesystem"));
      }
    }

    // The filesystem-wide key must be usable before it is
    // adopted: every node rotates onto it below.
    if let Some(key) = &self.encryption_key {
      crate::encryption::usable_encryption_key(&key.0).await?;
    }

    // Resolve the requested source change: merge the given fields
    // with the current source, and skip both the remote probe and
    // the resync when the merge changes nothing (idempotent).
    let change = if clear_source {
      SourceChange::Clear
    } else if source_fields {
      let current =
        query::filesystem_source::get_source(&self.id).await?;
      let no_source = || {
        anyhow!(
          "Filesystem has no source: provide both 'provider' and \
          'repo' to set one"
        )
        .status_code(StatusCode::BAD_REQUEST)
      };
      let explicit_git_ref = self
        .git_ref
        .as_deref()
        .is_some_and(|git_ref| !git_ref.trim().is_empty());
      let explicit_environments = self
        .source_environments
        .as_ref()
        .is_some_and(|environments| !environments.is_empty());
      let mut merged = Source {
        filesystem: self.id.clone(),
        provider: match self.provider.take() {
          Some(provider) => provider,
          None => current
            .as_ref()
            .map(|current| current.provider.clone())
            .ok_or_else(no_source)?,
        },
        repo: match self.repo.take() {
          Some(repo) => repo,
          None => current
            .as_ref()
            .map(|current| current.repo.clone())
            .ok_or_else(no_source)?,
        },
        // An empty string clears the ref (back to the remote
        // HEAD); absent keeps the current one.
        git_ref: match self.git_ref.take() {
          Some(git_ref) => trimmed(Some(git_ref)),
          None => current.as_ref().and_then(|c| c.git_ref.clone()),
        },
        subpath: match self.subpath.take() {
          Some(subpath) => subpath,
          None => current
            .as_ref()
            .map(|current| current.subpath.clone())
            .unwrap_or_default(),
        },
        // An empty list resets to raw contents; absent keeps the
        // current one.
        environments: match self.source_environments.take() {
          Some(environments) => environments,
          None => current
            .as_ref()
            .map(|current| current.environments.clone())
            .unwrap_or_default(),
        },
        synced_commit: None,
      };
      // Every source field reaches through the provider.
      access.ensure(Capability::ProviderAttach, &merged.provider)?;
      let provider = active_provider(&merged.provider).await?;
      normalize_source(
        provider.kind,
        &mut merged,
        explicit_git_ref,
        explicit_environments,
      )?;
      if current
        .as_ref()
        .is_some_and(|current| merged.same_mapping(current))
      {
        SourceChange::Keep
      } else {
        verify_source(&provider, &merged).await?;
        // A move from a Cicada provider (which set the synced
        // files' interpolation modes) to a git one (which leaves
        // per-node modes alone) resets them.
        let from_cicada = match &current {
          Some(current) if current.provider != merged.provider => {
            query::provider::get_provider(&current.provider.0)
              .await
              .is_ok_and(|previous| {
                previous.kind == ProviderKind::Cicada
              })
          }
          _ => false,
        };
        if from_cicada && provider.kind == ProviderKind::Git {
          SourceChange::SetResetModes(merged)
        } else {
          SourceChange::Set(merged)
        }
      }
    } else {
      SourceChange::Keep
    };
    // A rename moves which group reads the filesystem (implied
    // access, a group of its name).
    let access_change = match &self.name {
      Some(_) => {
        Some(AccessChange::before_filesystem(&self.id).await)
      }
      None => None,
    };
    let updated = if matches!(change, SourceChange::Keep)
      && !clear_source
    {
      query::filesystem::update_filesystem(&self, SourceChange::Keep)
        .await?
    } else {
      // The current source's provider also serializes: its
      // in-flight sync must not write through the source being
      // replaced / released. Which provider that is can change
      // while waiting for the locks, so re-read inside them and
      // retry with the right lock set if it did.
      let new_provider = match &change {
        SourceChange::Set(source)
        | SourceChange::SetResetModes(source) => {
          Some(source.provider.0.clone())
        }
        _ => None,
      };
      let (guards, previous_provider) = loop {
        let previous_provider =
          query::filesystem_source::get_source(&self.id)
            .await?
            .map(|source| source.provider.0);
        let guards = source_change_guards([
          previous_provider.as_deref(),
          new_provider.as_deref(),
        ])
        .await;
        let now = query::filesystem_source::get_source(&self.id)
          .await?
          .map(|source| source.provider.0);
        if now == previous_provider {
          break (guards, previous_provider);
        }
      };
      let resync = matches!(
        change,
        SourceChange::Set(_) | SourceChange::SetResetModes(_)
      );
      let updated =
        query::filesystem::update_filesystem(&self, change).await?;
      // The repository cache of the source just replaced / released
      // goes when no other source uses it, still under the previous
      // provider's sync lock.
      if let Some(previous) = &previous_provider {
        git::collect_caches_locked(previous).await;
      }
      drop(guards);
      if resync {
        // Best effort, like the create's initial sync: failures
        // land in the source status instead of failing the update.
        let _ = sync_filesystem(&self.id).await;
        query::filesystem::fetch_any(&self.id).await?
      } else {
        updated
      }
    };
    // Committed (the update, a source change's resync): announced
    // even when the rotation below fails.
    super::committed();
    if let Some(change) = access_change {
      change.publish_with(vec![updated.name.clone()]);
    }
    // Setting the filesystem-wide encryption key — even to its
    // current value — rotates every node still on another key,
    // which also finishes a previously failed partial rotation.
    // The key column is already updated: a failure here leaves
    // the remainder on their old keys, surfaced by the record's
    // `unrotated_nodes` count.
    if let Some(key) = &self.encryption_key {
      // Under the source's sync lock: a sync writes its files under
      // the keys it read when it started, so one running alongside
      // the rotation would put the files it writes afterwards back
      // on the old key. The rotation waits for an in-flight sync
      // and then converges what it wrote; a later sync reads the
      // new key.
      let _guard = source_sync_guard(&self.id).await?;
      crate::encryption::rotate_filesystem_encryption_key(
        &self.id, key,
      )
      .await?;
      return query::filesystem::fetch_any(&self.id)
        .await
        .map(|filesystem| written(&access, filesystem));
    }
    Ok(written(&access, updated))
  }
}

//

impl Resolve<WriteArgs> for RefreshFilesystem {
  #[instrument(
    "RefreshFilesystem",
    skip_all,
    fields(
      operator = %client,
      filesystem = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.ensure(Capability::FilesystemSource, &self.id)?;
    let filesystem =
      query::filesystem::get_filesystem(self.id.0.clone()).await?;
    // The sync's status is kept: a filesystem without a source is
    // the request's (400), a credential under a key awaiting
    // initialization a 409, not a 500 like a failure of Core's.
    sync_filesystem(&filesystem.id).await.map_err(|e| {
      let status = e.status;
      e.error
        .context(format!(
          "Filesystem '{}' refresh failed",
          filesystem.name
        ))
        .status_code(status)
    })?;
    query::filesystem::get_filesystem(self.id.0)
      .await
      .map(|filesystem| written(&access, filesystem))
  }
}

//

impl Resolve<WriteArgs> for DeleteFilesystem {
  #[instrument(
    "DeleteFilesystem",
    skip_all,
    fields(
      operator = %client,
      filesystem = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    // `:delete` archives an active one, `:purge` deletes an archived
    // one for good (see delete_mode).
    access.ensure_any(
      &[Capability::FilesystemDelete, Capability::FilesystemPurge],
      &self.id,
    )?;
    // An archived filesystem is purged by a client holding
    // `filesystem:purge` on it only (403 otherwise, see delete_mode).
    let purge = delete_mode(
      &access,
      Capability::FilesystemDelete,
      Capability::FilesystemPurge,
      &self.id,
      false,
    );
    let deleted =
      query::filesystem::delete_filesystem_with(self.id, purge)
        .await?;
    collect_source_caches(std::slice::from_ref(&deleted));
    Ok(written(&access, deleted))
  }
}

/// After filesystem deletes: a purge drops its source, and the
/// repository cache the source used goes when no other source uses
/// it. In the background, under each provider's sync lock (a sync
/// in flight finishes first); a delete that only archived leaves
/// the source, and its cache, in place.
fn collect_source_caches(deleted: &[FilesystemRecord]) {
  let mut providers = deleted
    .iter()
    .filter_map(|filesystem| filesystem.provider.as_ref())
    .map(|provider| provider.0.clone())
    .collect::<Vec<_>>();
  providers.sort_unstable();
  providers.dedup();
  for provider in providers {
    tokio::spawn(async move { git::collect_caches(&provider).await });
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteFilesystems {
  #[instrument(
    "BatchDeleteFilesystems",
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
    access.require_any(&[
      Capability::FilesystemDelete,
      Capability::FilesystemPurge,
    ])?;
    let ids = access.permitted_any(
      &[Capability::FilesystemDelete, Capability::FilesystemPurge],
      self.ids,
    )?;
    // Archived filesystems are purged where the client holds
    // `filesystem:purge` only: elsewhere they are left out like the
    // ids the client may not delete (see delete_mode).
    let deleted = query::filesystem::batch_delete_filesystems_with(
      ids
        .iter()
        .map(|id| {
          let purge = delete_mode(
            &access,
            Capability::FilesystemDelete,
            Capability::FilesystemPurge,
            id,
            true,
          );
          (id.clone(), purge)
        })
        .collect(),
    )
    .await?;
    collect_source_caches(&deleted);
    let mut deleted = all_written(&access, deleted);
    in_request_order(&mut deleted, &ids, |filesystem| &filesystem.id);
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for RestoreFilesystem {
  #[instrument(
    "RestoreFilesystem",
    skip_all,
    fields(
      operator = %client,
      filesystem = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.ensure(Capability::FilesystemRestore, &self.id)?;
    // Its name comes back, and with it a group's implied access.
    ensure_naming(&access, Capability::FileRead, &self.id)?;
    let restored =
      query::filesystem::restore_filesystem(self.id).await?;
    // A group of its name reads it again (implied access), under
    // its restored name.
    AccessChange::implied_moved(vec![restored.name.clone()]);
    Ok(written(&access, restored))
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreFilesystems {
  #[instrument(
    "BatchRestoreFilesystems",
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
    access.require(Capability::FilesystemRestore)?;
    let ids = access
      .permitted(Capability::FilesystemRestore, self.ids)?
      .into_iter()
      .filter(|id| {
        let may = may_name(&access, Capability::FileRead, id);
        if !may {
          crate::audit::refused_in_batch(id);
        }
        may
      })
      .collect::<Vec<_>>();
    let restored = restore_all_in_tx(ids.clone(), |tx, id| {
      Box::pin(query::filesystem::restore_filesystem_on(tx, id))
    })
    .await?;
    AccessChange::implied_moved(
      restored
        .iter()
        .map(|filesystem| filesystem.name.clone())
        .collect(),
    );
    let mut restored = all_written(&access, restored);
    in_request_order(&mut restored, &ids, |filesystem| {
      &filesystem.id
    });
    Ok(restored)
  }
}

/// A filesystem record answered to the client that just wrote it,
/// with the client's capabilities on it (see
/// [FilesystemRecord::capabilities]).
fn written(
  access: &Access,
  mut filesystem: FilesystemRecord,
) -> FilesystemRecord {
  access.mark_filesystems([&mut filesystem]);
  filesystem
}

/// [written] for the batch writes.
fn all_written(
  access: &Access,
  mut filesystems: Vec<FilesystemRecord>,
) -> Vec<FilesystemRecord> {
  access.mark_filesystems(&mut filesystems);
  filesystems
}
