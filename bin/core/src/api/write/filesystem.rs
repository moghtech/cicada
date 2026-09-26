use axum::http::StatusCode;
use cicada_client::{
  api::write::{
    BatchDeleteFilesystems, BatchRestoreFilesystems,
    CreateFilesystem, DeleteFilesystem, RefreshFilesystem,
    RestoreFilesystem, UpdateFilesystem,
  },
  entities::{
    CheckpointingMode, InterpolationMode, filesystem::FilesystemId,
    filesystem_provider::FilesystemProviderId,
  },
};
use mogh_error::anyhow::anyhow;
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::{
    WriteArgs, names::validate_filesystem_name, restore_all_in_tx,
    trimmed,
  },
  auth::middleware::Client,
  clients::git::GitRef,
  db::query::{
    self, filesystem::SourceChange, filesystem_source::Source,
  },
  filesystem_providers::{
    probe_repo, sync_filesystem, sync_lock, validate_repo,
    validate_subpath,
  },
  permission::{
    ensure_client_filesystem_permission, filter_permitted,
  },
};

/// Prove a (normalized) source against the remote: the provider
/// must be active and the ref exist on the repository — which
/// also verifies the endpoint and credential reach it.
async fn verify_source(
  provider: &FilesystemProviderId,
  repo: &str,
  git_ref: Option<&str>,
) -> mogh_error::Result<()> {
  let provider =
    query::filesystem_provider::get_filesystem_provider(&provider.0)
      .await
      .map_err(|e| {
        e.error.context("Source filesystem provider not found")
      })
      .status_code(StatusCode::BAD_REQUEST)?;
  if provider.archived.is_some() {
    return Err(
      anyhow!(
        "Filesystem provider '{}' is archived. \
        Restore it before sourcing filesystems from it.",
        provider.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let remote_refs = probe_repo(&provider, repo)
    .await
    .map_err(|e| {
      e.error.context(format!(
        "Failed to reach repository '{repo}' on filesystem \
        provider '{}'",
        provider.name
      ))
    })
    .status_code(StatusCode::BAD_REQUEST)?;
  let reference = GitRef::of(git_ref);
  let exists = remote_refs
    .iter()
    .any(|(name, _)| reference.matches_remote(name));
  if !exists {
    return Err(
      anyhow!(
        "Repository '{repo}' has no branch or tag named \
        '{reference}'"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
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
  let mut ids: Vec<&str> = providers.into_iter().flatten().collect();
  ids.sort_unstable();
  ids.dedup();
  let mut guards = Vec::with_capacity(ids.len());
  for id in ids {
    guards.push(sync_lock(id).lock_owned().await);
  }
  guards
}

impl Resolve<WriteArgs> for CreateFilesystem {
  #[instrument(
    "CreateFilesystem",
    skip_all,
    fields(
      operator = %client,
      filesystem = self.name,
      checkpointing = ?self.checkpointing,
      interpolation = ?self.interpolation,
      encryption_key = super::span::id(&self.encryption_key),
      provider = super::span::id(&self.provider),
      repo = self.repo,
      git_ref = self.git_ref,
      subpath = self.subpath,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    self.name = validate_filesystem_name(&self.name)?;
    ensure_concrete_modes(self.checkpointing, self.interpolation)?;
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
    // Normalize and verify the source fields: a source is the
    // provider + repo pair, optionally with a ref / subpath.
    let sourced = self.provider.is_some()
      || self.repo.is_some()
      || self.git_ref.is_some()
      || self.subpath.is_some();
    if sourced {
      if self.provider.is_none() || self.repo.is_none() {
        return Err(
          anyhow!(
            "A source requires both 'provider' and 'repo' \
            (git_ref / subpath only refine them)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      self.repo =
        Some(validate_repo(self.repo.as_deref().unwrap_or(""))?);
      self.git_ref = trimmed(self.git_ref.take());
      self.subpath = Some(validate_subpath(
        self.subpath.as_deref().unwrap_or(""),
      )?);
      verify_source(
        self.provider.as_ref().unwrap(),
        self.repo.as_deref().unwrap(),
        self.git_ref.as_deref(),
      )
      .await?;
    }
    // No lock needed around the insert: a provider sync running
    // concurrently read its sources before this filesystem
    // existed, and the immediate sync below serializes normally.
    let created = query::filesystem::create_filesystem(self).await?;
    if sourced {
      // Populate right away. Failures land in the source status
      // of the returned record rather than failing the (already
      // verified) create.
      let _ = sync_filesystem(&created.id).await;
      return query::filesystem::get_filesystem(created.id.0).await;
    }
    Ok(created)
  }
}

//

impl Resolve<WriteArgs> for UpdateFilesystem {
  #[instrument(
    "UpdateFilesystem",
    skip_all,
    fields(
      operator = %client,
      filesystem = self.id.0,
      name = self.name,
      checkpointing = ?self.checkpointing,
      interpolation = ?self.interpolation,
      encryption_key = super::span::id(&self.encryption_key),
      provider = super::span::id(&self.provider),
      repo = self.repo,
      git_ref = self.git_ref,
      subpath = self.subpath,
      clear_source = self.clear_source,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let clear_source = self.clear_source.unwrap_or_default();
    let source_fields = self.provider.is_some()
      || self.repo.is_some()
      || self.git_ref.is_some()
      || self.subpath.is_some();
    if clear_source && source_fields {
      return Err(
        anyhow!(
          "'clear_source' cannot be combined with the source \
          fields (provider / repo / git_ref / subpath)"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Source changes control repository access and lock / unlock
    // the node tree, and a key change rotates every node and
    // checkpoint onto the chosen key (like the environment-wide
    // key): they take an admin, not just filesystem write
    // permission.
    if clear_source || source_fields || self.encryption_key.is_some()
    {
      client.admin_only()?;
    }
    ensure_client_filesystem_permission(
      client,
      self.id.clone(),
      true,
    )
    .await?;
    if let Some(name) = &self.name {
      self.name = Some(validate_filesystem_name(name)?);
    }
    ensure_concrete_modes(self.checkpointing, self.interpolation)?;

    // The filesystem-wide key must be usable before it is
    // adopted: every node rotates onto it below.
    if let Some(key) = &self.encryption_key {
      crate::encryption::encryption_keys()
        .get_or_insert(&key.0)
        .await
        .map_err(|e| {
          e.error.context("Encryption key is not usable")
        })?;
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
      let merged = Source {
        filesystem: self.id.clone(),
        provider: match self.provider.take() {
          Some(provider) => provider,
          None => current
            .as_ref()
            .map(|current| current.provider.clone())
            .ok_or_else(no_source)?,
        },
        repo: match self.repo.take() {
          Some(repo) => validate_repo(&repo)?,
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
          Some(subpath) => validate_subpath(&subpath)?,
          None => current
            .as_ref()
            .map(|current| current.subpath.clone())
            .unwrap_or_default(),
        },
        synced_commit: None,
      };
      if current
        .as_ref()
        .is_some_and(|current| merged.same_mapping(current))
      {
        SourceChange::Keep
      } else {
        verify_source(
          &merged.provider,
          &merged.repo,
          merged.git_ref.as_deref(),
        )
        .await?;
        SourceChange::Set(merged)
      }
    } else {
      SourceChange::Keep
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
        SourceChange::Set(source) => Some(source.provider.0.clone()),
        _ => None,
      };
      let guards = loop {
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
          break guards;
        }
      };
      let resync = matches!(change, SourceChange::Set(_));
      let updated =
        query::filesystem::update_filesystem(&self, change).await?;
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
    // Setting the filesystem-wide encryption key — even to its
    // current value — rotates every node still on another key,
    // which also finishes a previously failed partial rotation.
    // The key column is already updated: a failure here leaves
    // the remainder on their old keys, surfaced by the record's
    // `unrotated_nodes` count.
    if let Some(key) = &self.encryption_key {
      crate::encryption::rotate_filesystem_encryption_key(
        &self.id, key,
      )
      .await?;
      return query::filesystem::fetch_any(&self.id).await;
    }
    Ok(updated)
  }
}

//

impl Resolve<WriteArgs> for RefreshFilesystem {
  #[instrument(
    "RefreshFilesystem",
    skip_all,
    fields(
      operator = %client,
      filesystem = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let filesystem =
      query::filesystem::get_filesystem(self.id.0.clone()).await?;
    sync_filesystem(&filesystem.id).await.map_err(|e| {
      e.error.context(format!(
        "Filesystem '{}' refresh failed",
        filesystem.name
      ))
    })?;
    query::filesystem::get_filesystem(self.id.0).await
  }
}

//

impl Resolve<WriteArgs> for DeleteFilesystem {
  #[instrument(
    "DeleteFilesystem",
    skip_all,
    fields(
      operator = %client,
      filesystem = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    ensure_client_filesystem_permission(
      client,
      self.id.clone(),
      true,
    )
    .await?;
    query::filesystem::delete_filesystem(self.id).await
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
    let ids = permitted_filesystem_ids(client, self.ids).await?;
    query::filesystem::batch_delete_filesystems(ids).await
  }
}

//

impl Resolve<WriteArgs> for RestoreFilesystem {
  #[instrument(
    "RestoreFilesystem",
    skip_all,
    fields(
      operator = %client,
      filesystem = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    ensure_client_filesystem_permission(
      client,
      self.id.clone(),
      true,
    )
    .await?;
    query::filesystem::restore_filesystem(self.id).await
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
    let ids = permitted_filesystem_ids(client, self.ids).await?;
    restore_all_in_tx(ids, |tx, id| {
      Box::pin(query::filesystem::restore_filesystem_on(tx, id))
    })
    .await
  }
}

/// The filesystem ids (request order kept) the client can write,
/// for the batch delete / restore: unpermitted ids are filtered
/// out, see [filter_permitted].
async fn permitted_filesystem_ids(
  client: &Client,
  ids: Vec<FilesystemId>,
) -> mogh_error::Result<Vec<FilesystemId>> {
  filter_permitted(ids, |id| async move {
    ensure_client_filesystem_permission(client, id.clone(), true)
      .await?;
    Ok(id)
  })
  .await
}
