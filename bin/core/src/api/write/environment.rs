use cicada_client::api::write::{
  BatchDeleteEnvironments, BatchRestoreEnvironments,
  CreateEnvironment, DeleteEnvironment, RestoreEnvironment,
  UpdateEnvironment,
};
use cicada_client::entities::{
  capability::Capability, environment::EnvironmentId,
};
use mogh_resolver::Resolve;

use crate::{
  api::{
    requirement::environment_update,
    write::{
      WriteArgs,
      checkpoint::{
        checked_retention, checked_retention_update,
        created_retention_removes, retention_refused,
        retention_removes,
      },
      ensure_may_attach_key, in_request_order, restore_all_in_tx,
    },
  },
  db::query::{self, environment::Placement},
  names::{refuse_nul, refuse_nul_in, validate_environment_name},
  permission::{
    Access, delete_mode, ensure_naming, may_name,
    permitted_environment,
  },
  ws::events::AccessChange,
};

// An environment's name is one segment of its path, which
// addresses it over the Vault compatible api (`<path>/<secret>`),
// in mount specs and as a directory on devices: the filesystem
// name rule (not empty, not `.` / `..`, no `/` or NUL) applies,
// and the separators of the environment list grammars are refused
// (see validate_environment_name).
//
// The path also decides which group reads the environment without
// a policy (implied access): the creates, renames / reparents and
// restores tell the devices of the groups whose access they move
// (AccessChange). So do the holders of a subtree entry (`<id>/*`)
// above where a create, move or restore places an environment. An
// archive needs nothing of it: the archived environment's own change
// events reach the devices reading it.
//
// So a path is also a grant: renaming, moving or restoring an
// environment needs what implied access hands out (the reader role)
// on every environment whose path it sets (the naming rule, see
// may_name). A child serves its
// parent's secrets through inheritance: nesting one under a parent
// takes `environment:attach` on the parent, and `secret:read` on it
// too, since the child's readers read the parent's secrets (on a
// create, those of a group named like the new path, so while
// implied access is on). A new root environment is empty: no name
// grants anything there. A move also hands what it moves to the
// holders of the subtree entries above the new parent: it takes
// `secret:read` on every moved environment, implied access or not.

/// A parent the request names, resolved through the client's
/// grants before the update looks at it: one it may not nest under
/// is FORBIDDEN, and one that does not exist the same FORBIDDEN to a
/// client attaching to some environments alone (see
/// [permitted_environment]), so a parent reference probes no paths.
/// The request then names it by id. An empty one (back to the root)
/// stays as it is.
async fn resolve_parent(
  access: &Access,
  parent: &mut Option<EnvironmentId>,
) -> mogh_error::Result<()> {
  let Some(reference) = parent.as_ref().filter(|p| !p.0.is_empty())
  else {
    return Ok(());
  };
  access.require(Capability::EnvironmentAttach)?;
  let resolved = permitted_environment(
    access,
    Capability::EnvironmentAttach,
    &reference.0,
  )
  .await?;
  *parent = Some(resolved.id);
  Ok(())
}

impl Resolve<WriteArgs> for CreateEnvironment {
  #[instrument(
    "CreateEnvironment",
    skip_all,
    fields(
      operator = %client,
      environment = super::span::text(&self.name),
      parent = super::span::opt_id(&self.parent),
      description = super::span::text(&self.description),
      encryption_key = super::span::opt_id(&self.encryption_key),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::EnvironmentCreate)?;
    self.name = validate_environment_name(&self.name)?;
    refuse_nul("description", &self.description)?;
    checked_retention(self.checkpoint_retention)?;
    resolve_parent(&access, &mut self.parent).await?;
    // A finite retention removes the checkpoints of the secrets the
    // environment will hold: `checkpoint:delete` on it, which a new
    // environment is under through a subtree entry above it (or every
    // environment), see retention_removes.
    if created_retention_removes(self.checkpoint_retention)
      && !access.allows_new_environment(
        Capability::CheckpointDelete,
        self.parent.as_ref(),
      )
    {
      return Err(retention_refused(
        "every environment below the new one's parent",
      ));
    }
    // A chosen key needs attaching. The default key does not: it is
    // where every environment lands without a choice.
    if let Some(key) = &self.encryption_key {
      ensure_may_attach_key(&access, key, None)?;
    }
    // The in-use encryption key is environment-wide: resolve the
    // default at creation so every environment carries a concrete
    // key. An environment created before any key exists stays
    // keyless and adopts the default on its first secret write.
    if self.encryption_key.is_none() {
      self.encryption_key =
        query::encryption_key::maybe_default_encryption_key()
          .await?
          .map(|key| key.id);
    }
    // A chosen key must be usable before it is adopted.
    if let Some(key) = &self.encryption_key {
      crate::encryption::usable_encryption_key(&key.0).await?;
    }
    let mut created = query::environment::create_environment_checked(
      self,
      |parent| {
        access.ensure(Capability::EnvironmentAttach, &parent.id)?;
        ensure_naming(&access, Capability::SecretRead, &parent.id)
      },
    )
    .await?;
    AccessChange::implied_moved(vec![created.path.clone()]);
    AccessChange::subtrees_moved(
      created.parent.iter().cloned().collect(),
    );
    access.mark_environments([&mut created]);
    Ok(created)
  }
}

//

impl Resolve<WriteArgs> for UpdateEnvironment {
  #[instrument(
    "UpdateEnvironment",
    skip_all,
    fields(
      operator = %client,
      environment = super::span::id(&self.id),
      name = super::span::opt_text(&self.name),
      parent = super::span::opt_id(&self.parent),
      description = super::span::opt_text(&self.description),
      encryption_key = super::span::opt_id(&self.encryption_key),
      checkpoint_retention = self.checkpoint_retention,
      clear_checkpoint_retention = self.clear_checkpoint_retention,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let retention = checked_retention_update(
      self.checkpoint_retention,
      self.clear_checkpoint_retention,
    )?;
    // A rename takes `environment:rename`, a move `environment:move`
    // (each on every environment whose path changes, checked on the
    // locked rows below), the description and key
    // `environment:update`: the request opens with one (see
    // environment_update).
    let access = Access::of(client).await?;
    access.ensure_any(&environment_update(&self), &self.id)?;
    // A parent sent unchanged is no move: it takes nothing, and the
    // update sees it by id. The parent before tells the holders of
    // the subtrees above it what a move takes from them.
    let parent_before = match &self.parent {
      Some(reference) => {
        let current = query::environment::fetch_any(&self.id).await?;
        if !reference.0.is_empty() {
          let current_parent_path =
            current.path.rsplit_once('/').map(|(parent, _)| parent);
          let unchanged =
            current.parent.as_ref().is_some_and(|parent| {
              super::same_id(parent, reference)
            }) || current_parent_path == Some(reference.0.as_str());
          if unchanged {
            self.parent = current.parent.clone();
          } else {
            resolve_parent(&access, &mut self.parent).await?;
          }
        }
        Some(current.parent)
      }
      None => None,
    };
    if self.description.is_some()
      || self.encryption_key.is_some()
      || retention
    {
      access.ensure(Capability::EnvironmentUpdate, &self.id)?;
    }
    // A finite retention, or a clear, removes the checkpoints of the
    // environment's secrets (see retention_removes).
    if retention {
      let current = query::environment::fetch_any(&self.id).await?;
      if retention_removes(
        current.checkpoint_retention,
        self.checkpoint_retention,
        self.clear_checkpoint_retention,
      ) && !access
        .allows(Capability::CheckpointDelete, &current.id)
      {
        return Err(retention_refused("the environment"));
      }
    }
    // A name equal to the stored one is no rename, and is not
    // validated: an environment named before a name rule (a control
    // character, say) keeps working with its name re-sent.
    if let Some(name) = self.name.as_deref()
      && name != query::environment::fetch_any(&self.id).await?.name
    {
      self.name = Some(validate_environment_name(name)?);
    }
    refuse_nul_in("description", self.description.as_deref())?;
    // The environment-wide key must be usable before it is
    // adopted: every secret rotates onto it below.
    if let Some(key) = &self.encryption_key {
      let current = query::environment::fetch_any(&self.id).await?;
      ensure_may_attach_key(
        &access,
        key,
        current.encryption_key.as_ref(),
      )?;
      crate::encryption::usable_encryption_key(&key.0).await?;
    }
    // A rename or reparent moves the subtree's paths.
    let change = if self.name.is_some() || self.parent.is_some() {
      Some(AccessChange::before_environment(&self.id).await)
    } else {
      None
    };
    let updated = query::environment::update_environment_checked(
      &self,
      |Placement {
         parent,
         moved,
         renamed,
         reparented,
       }| {
        if let Some(parent) = parent {
          access.ensure(Capability::EnvironmentAttach, &parent.id)?;
          access.ensure(Capability::SecretRead, &parent.id)?;
        }
        for id in moved {
          if renamed {
            access.ensure(Capability::EnvironmentRename, id)?;
          }
          if reparented {
            access.ensure(Capability::EnvironmentMove, id)?;
            // A move hands what it moves to the holders of every
            // subtree entry (`<id>/*`) above the new parent: it takes
            // the read, whatever the implied access, so the rule
            // tells nothing of where subtrees are granted.
            access.ensure(Capability::SecretRead, id)?;
          }
          // A moved path is a name as much as a renamed one.
          ensure_naming(&access, Capability::SecretRead, id)?;
        }
        Ok(())
      },
    )
    .await?;
    // Committed: announced even when the rotation below fails.
    super::committed();
    if let Some(change) = change {
      change.publish_with(vec![updated.path.clone()]);
    }
    if let Some(before) = parent_before
      && before != updated.parent
    {
      AccessChange::subtrees_moved(
        before.into_iter().chain(updated.parent.clone()).collect(),
      );
    }
    // Setting the environment-wide encryption key — even to its
    // current value — rotates every secret still on another key,
    // which also finishes a previously failed partial rotation.
    // The key column is already updated: a failure here leaves
    // the remainder on their old keys, surfaced by the record's
    // `unrotated_secrets` count.
    let mut updated = if let Some(key) = &self.encryption_key {
      crate::encryption::rotate_environment_encryption_key(
        &self.id, key,
      )
      .await?;
      query::environment::fetch_any(&self.id).await?
    } else {
      updated
    };
    access.mark_environments([&mut updated]);
    Ok(updated)
  }
}

//

impl Resolve<WriteArgs> for DeleteEnvironment {
  #[instrument(
    "DeleteEnvironment",
    skip_all,
    fields(
      operator = %client,
      environment = super::span::id(&self.id),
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
      &[Capability::EnvironmentDelete, Capability::EnvironmentPurge],
      &self.id,
    )?;
    // An archived environment is purged by a client holding
    // `environment:purge` on it only (403 otherwise, see
    // delete_mode).
    let purge = delete_mode(
      &access,
      Capability::EnvironmentDelete,
      Capability::EnvironmentPurge,
      &self.id,
      false,
    );
    let mut deleted =
      query::environment::delete_environment_with(self.id, purge)
        .await?;
    access.mark_environments([&mut deleted]);
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteEnvironments {
  #[instrument(
    "BatchDeleteEnvironments",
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
    // The request's gate first: ids it may not act on are left
    // out, but a client holding the capability nowhere gets 403.
    access.require_any(&[
      Capability::EnvironmentDelete,
      Capability::EnvironmentPurge,
    ])?;
    let ids = access.permitted_any(
      &[Capability::EnvironmentDelete, Capability::EnvironmentPurge],
      self.ids,
    )?;
    // Archived environments are purged where the client holds
    // `environment:purge` only: elsewhere they are left out like the
    // ids it may not delete (see delete_mode).
    let mut deleted =
      query::environment::batch_delete_environments_with(
        ids
          .iter()
          .map(|id| {
            let purge = delete_mode(
              &access,
              Capability::EnvironmentDelete,
              Capability::EnvironmentPurge,
              id,
              true,
            );
            (id.clone(), purge)
          })
          .collect(),
      )
      .await?;
    in_request_order(&mut deleted, &ids, |environment| {
      &environment.id
    });
    access.mark_environments(&mut deleted);
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for RestoreEnvironment {
  #[instrument(
    "RestoreEnvironment",
    skip_all,
    fields(
      operator = %client,
      environment = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.ensure(Capability::EnvironmentRestore, &self.id)?;
    // Its path comes back, and with it a group's implied access.
    ensure_naming(&access, Capability::SecretRead, &self.id)?;
    let mut restored =
      query::environment::restore_environment(self.id).await?;
    AccessChange::implied_moved(vec![restored.path.clone()]);
    AccessChange::subtrees_moved(
      restored.parent.iter().cloned().collect(),
    );
    access.mark_environments([&mut restored]);
    Ok(restored)
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreEnvironments {
  #[instrument(
    "BatchRestoreEnvironments",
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
    // The request's gate first: ids it may not act on are left
    // out, but a client holding the capability nowhere gets 403.
    access.require(Capability::EnvironmentRestore)?;
    let ids = access
      .permitted(Capability::EnvironmentRestore, self.ids)?
      .into_iter()
      .filter(|id| {
        let may = may_name(&access, Capability::SecretRead, id);
        if !may {
          crate::audit::refused_in_batch(id);
        }
        may
      })
      .collect::<Vec<_>>();
    // Parents first, so a batch holding a child and its archived
    // parent restores in any request order.
    let ordered =
      query::environment::parents_first(ids.clone()).await?;
    let mut restored = restore_all_in_tx(ordered, |tx, id| {
      Box::pin(query::environment::restore_environment_on(tx, id))
    })
    .await?;
    in_request_order(&mut restored, &ids, |environment| {
      &environment.id
    });
    access.mark_environments(&mut restored);
    AccessChange::implied_moved(
      restored
        .iter()
        .map(|environment| environment.path.clone())
        .collect(),
    );
    AccessChange::subtrees_moved(
      restored
        .iter()
        .filter_map(|environment| environment.parent.clone())
        .collect(),
    );
    Ok(restored)
  }
}
