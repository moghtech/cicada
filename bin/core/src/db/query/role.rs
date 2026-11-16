//! Roles: the named capability sets policies grant on their scopes,
//! built-in and custom. A built-in role is a row too, granted by its
//! name and kept at its definition ([BUILTIN_ROLES]) while its
//! `auto_update` holds ([sync_builtin_roles]). A custom role is
//! granted by its id.

use cicada_client::entities::{
  capability::Capability,
  policy::{PolicyId, PolicyRecord},
  role::{
    BUILTIN_ROLES, RETIRED_BUILTIN_ROLES, RoleEntity, RoleId,
    builtin_role,
  },
  typeid::ResourceId as _,
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::db::{
  pool,
  query::policy::record_cols,
  row::{policy_record, role_entity},
  sql::{ids_uuid, maybe_id, new_id, query_dyn},
};

/// The columns of a role read: the row, and the policies granting
/// it.
const ROLE_COLS: &str = "roles.*, ARRAY(SELECT pr.policy_id \
  FROM policy_roles pr WHERE pr.role_id = roles.id \
  ORDER BY pr.policy_id) AS role_policies";

/// The stored form of capabilities: their `area:verb` names, in
/// catalog order and once each.
fn capability_names(capabilities: &[Capability]) -> Vec<String> {
  let mut capabilities = capabilities.to_vec();
  capabilities.sort();
  capabilities.dedup();
  capabilities
    .iter()
    .map(|capability| capability.name().to_string())
    .collect()
}

/// What [sync_roles] writes to the row of one built-in role.
pub(crate) struct BuiltinDefinition<'a> {
  pub name: &'a str,
  pub description: &'a str,
  /// Flattened: the includes' capabilities included.
  pub capabilities: &'a [Capability],
}

/// Writes every built-in role's definition ([BUILTIN_ROLES]) to its
/// row and retires the names of [RETIRED_BUILTIN_ROLES]. Runs at
/// startup, before the base policy grants the `base` role. See
/// [sync_roles].
pub async fn sync_builtin_roles() -> mogh_error::Result<()> {
  let defined = BUILTIN_ROLES
    .iter()
    .map(|role| BuiltinDefinition {
      name: role.name,
      description: role.description,
      capabilities: role.flattened(),
    })
    .collect::<Vec<_>>();
  sync_roles(&defined, RETIRED_BUILTIN_ROLES).await
}

/// Writes each definition to its row: a missing one is created, one
/// whose `auto_update` holds is reset to it (an upgrade changing a
/// built-in reaches every policy granting it), an edited one is left
/// as it is. A custom role holding the name of a built-in role added
/// since keeps it, and the built-in role is missing until it is
/// renamed (logged).
///
/// A built-in row of a `retired` name (a role dropped or renamed
/// since) becomes a custom role with what it holds: the policies
/// granting it keep their grants, and it can be edited or deleted
/// like any custom role (logged). A built-in row of a name neither
/// list has is a newer version's, which ran on the database before a
/// downgrade within the compatibility level. It stays as it is
/// (logged), because retiring it would be for good: the newer
/// version's sync resets only built-in rows, so after the upgrade
/// back its role would stay custom, and policies could no longer
/// grant it by its name. Its policies keep their grants meanwhile,
/// which the row's capabilities give.
pub(crate) async fn sync_roles(
  defined: &[BuiltinDefinition<'_>],
  retired: &[&str],
) -> mogh_error::Result<()> {
  for role in defined {
    let builtin = sqlx::query_scalar::<_, bool>(
      "INSERT INTO roles (id, name, description, capabilities,
         builtin, auto_update, created_at, updated_at)
       VALUES ($1, $2, $3, $4, TRUE, TRUE, now(), now())
       ON CONFLICT (name) DO UPDATE
         SET description = EXCLUDED.description,
             capabilities = EXCLUDED.capabilities,
             updated_at = now()
         WHERE roles.builtin AND roles.auto_update
           AND (roles.description, roles.capabilities)
             IS DISTINCT FROM
             (EXCLUDED.description, EXCLUDED.capabilities)
       RETURNING builtin",
    )
    .bind(new_id())
    .bind(role.name)
    .bind(role.description)
    .bind(capability_names(role.capabilities))
    .fetch_optional(pool())
    .await
    .with_context(|| {
      format!("Failed to write the built-in role '{}'", role.name)
    })?;
    // Nothing returned: the row exists and was left alone, edited
    // (fine) or custom (not fine).
    if builtin.is_none()
      && !sqlx::query_scalar::<_, bool>(
        "SELECT builtin FROM roles WHERE name = $1",
      )
      .bind(role.name)
      .fetch_one(pool())
      .await
      .context("Failed to read a role")?
    {
      warn!(
        "The custom role '{}' holds the name of a built-in role: \
        policies cannot grant the built-in role until the custom \
        one is renamed",
        role.name
      );
    }
  }
  let retired = sqlx::query_scalar::<_, String>(
    "UPDATE roles SET builtin = FALSE, auto_update = FALSE,
       updated_at = now()
     WHERE builtin AND name = ANY($1)
     RETURNING name",
  )
  .bind(retired)
  .fetch_all(pool())
  .await
  .context("Failed to retire built-in roles")?;
  for name in retired {
    warn!(
      "The built-in role '{name}' is no longer built in: it is a \
      custom role now, keeping its capabilities and the policies \
      granting it. Edit or delete it like any custom role"
    );
  }
  let names =
    defined.iter().map(|role| role.name).collect::<Vec<_>>();
  let newer = sqlx::query_scalar::<_, String>(
    "SELECT name FROM roles WHERE builtin AND name <> ALL($1)
     ORDER BY name",
  )
  .bind(&names)
  .fetch_all(pool())
  .await
  .context("Failed to read the built-in roles")?;
  if !newer.is_empty() {
    info!(
      "Built-in roles of a newer Cicada version, left as they are: \
      {}",
      newer.join(", ")
    );
  }
  Ok(())
}

/// The `WHERE` clause matching a role reference: `$1` the id it
/// decodes to, else `$2` a built-in role's name.
const REFERENCE: &str = "CASE WHEN $1::uuid IS NOT NULL THEN id = $1 \
  ELSE builtin AND name = $2 END";

/// Every role: the built-in ones in their [BUILTIN_ROLES] order,
/// then the custom ones by name.
pub async fn list_roles() -> mogh_error::Result<Vec<RoleEntity>> {
  let mut roles = query_dyn(format!("SELECT {ROLE_COLS} FROM roles"))
    .fetch_all(pool())
    .await
    .context("Failed to query roles")?
    .iter()
    .map(role_entity)
    .collect::<mogh_error::Result<Vec<_>>>()?;
  let position = |role: &RoleEntity| {
    BUILTIN_ROLES
      .iter()
      .position(|builtin| role.builtin && builtin.name == role.name)
      .unwrap_or(usize::MAX)
  };
  roles.sort_by_cached_key(|role| {
    (position(role), role.name.to_lowercase(), role.name.clone())
  });
  Ok(roles)
}

/// The role of an id, or the built-in role of a name (404).
pub async fn get_role(
  reference: &str,
) -> mogh_error::Result<RoleEntity> {
  query_dyn(format!(
    "SELECT {ROLE_COLS} FROM roles WHERE {REFERENCE}"
  ))
  .bind(maybe_id::<RoleId>(reference))
  .bind(reference)
  .fetch_optional(pool())
  .await
  .context("Failed to query role")?
  .context("No role found with given id or built-in name")
  .status_code(StatusCode::NOT_FOUND)
  .and_then(|row| role_entity(&row))
}

/// The id of the built-in role of the name, if one exists: the
/// audit records of the writes naming it.
pub async fn builtin_role_id(
  name: &str,
) -> mogh_error::Result<Option<Uuid>> {
  Ok(
    sqlx::query_scalar::<_, Uuid>(
      "SELECT id FROM roles WHERE builtin AND name = $1",
    )
    .bind(name)
    .fetch_optional(pool())
    .await
    .context("Failed to look up a built-in role")?,
  )
}

/// The ids of the policies granting the role a reference names
/// (none for an unknown one): whose devices an edit of it reaches.
pub async fn role_policy_ids(
  reference: &str,
) -> mogh_error::Result<Vec<PolicyId>> {
  Ok(
    sqlx::query_scalar::<_, Uuid>(sqlx::AssertSqlSafe(format!(
      "SELECT pr.policy_id FROM policy_roles pr
       WHERE pr.role_id IN (SELECT id FROM roles WHERE {REFERENCE})
       ORDER BY pr.policy_id"
    )))
    .bind(maybe_id::<RoleId>(reference))
    .bind(reference)
    .fetch_all(pool())
    .await
    .context("Failed to query the policies granting a role")?
    .into_iter()
    .map(|id| PolicyId::from_u128(id.as_u128()))
    .collect(),
  )
}

/// Creates a custom role. The name is the caller's to vet (no
/// built-in role's); a taken one is a unique violation, which the
/// dispatcher answers 409.
pub async fn create_role(
  name: String,
  description: String,
  capabilities: &[Capability],
) -> mogh_error::Result<RoleEntity> {
  let row = query_dyn(format!(
    "WITH roles AS (
       INSERT INTO roles (id, name, description, capabilities,
         builtin, auto_update, created_at, updated_at)
       VALUES ($1, $2, $3, $4, FALSE, FALSE, now(), now())
       RETURNING *
     )
     SELECT {ROLE_COLS} FROM roles"
  ))
  .bind(new_id())
  .bind(name)
  .bind(description)
  .bind(capability_names(capabilities))
  .fetch_one(pool())
  .await
  .context("Failed to create role")?;
  role_entity(&row)
}

/// What a role update changes. `reset` puts a built-in role back at
/// its definition instead (400 on a custom role).
#[derive(Debug, Default)]
pub struct RoleChange {
  pub name: Option<String>,
  pub description: Option<String>,
  pub capabilities: Option<Vec<Capability>>,
  pub reset: bool,
}

/// Updates (or resets) the role a reference names, inside one
/// transaction: the role row locked `FOR UPDATE`, then every policy
/// granting it, so `check` sees each policy before and after the
/// change (index aligned, by id) and can refuse it. A policy write
/// granting the role meanwhile takes the key share lock of the role
/// row before it locks its policy ([lock_roles]), which `FOR UPDATE`
/// excludes: it waits for this change, or this change for it, never
/// checking against capabilities this change replaces, and the two
/// take their locks in one order. Editing a built-in role turns
/// its `auto_update` off; a reset turns it on.
pub async fn update_role_checked(
  reference: &str,
  change: RoleChange,
  check: impl FnOnce(
    &[PolicyRecord],
    &[PolicyRecord],
  ) -> mogh_error::Result<()>,
) -> mogh_error::Result<RoleEntity> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin role update transaction")?;
  let role = query_dyn(format!(
    "SELECT {ROLE_COLS} FROM roles WHERE {REFERENCE} FOR UPDATE"
  ))
  .bind(maybe_id::<RoleId>(reference))
  .bind(reference)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to lock role")?
  .context("No role found with given id or built-in name")
  .status_code(StatusCode::NOT_FOUND)
  .and_then(|row| role_entity(&row))?;
  let id = crate::db::sql::id_uuid(&role.id)?;
  let (description, capabilities, auto_update) = if change.reset {
    let builtin = role
      .builtin
      .then(|| builtin_role(&role.name))
      .flatten()
      .with_context(|| {
        if role.builtin {
          // A newer version's role, left by sync_roles: this
          // version has no definition to reset it to.
          format!(
            "Role '{}' is a built-in role of a newer Cicada version: \
            this version does not know its definition",
            role.name
          )
        } else {
          format!(
            "Role '{}' is a custom role: only a built-in role resets \
            to its definition",
            role.name
          )
        }
      })
      .status_code(StatusCode::BAD_REQUEST)?;
    (
      Some(builtin.description.to_string()),
      Some(builtin.flattened().to_vec()),
      Some(true),
    )
  } else {
    if let Some(name) =
      change.name.as_ref().filter(|name| **name != role.name)
    {
      if role.builtin {
        return Err(
          anyhow!(
            "Role '{}' is built in: it keeps its name, which policies \
            grant it by",
            role.name
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      if builtin_role(name).is_some() {
        return Err(
          anyhow!(
            "'{name}' is a built-in role's name, which no custom role \
            takes"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    (
      change.description,
      change.capabilities,
      role.builtin.then_some(false),
    )
  };
  let before = policies_of(&mut tx, id, true).await?;
  sqlx::query(
    "UPDATE roles SET
       name = COALESCE($2, name),
       description = COALESCE($3, description),
       capabilities = COALESCE($4, capabilities),
       auto_update = COALESCE($5, auto_update),
       updated_at = now()
     WHERE id = $1",
  )
  .bind(id)
  .bind(change.name.filter(|_| !role.builtin))
  .bind(description)
  .bind(capabilities.as_deref().map(capability_names))
  .bind(auto_update)
  .execute(&mut *tx)
  .await
  .context("Failed to update role")?;
  let after = policies_of(&mut tx, id, false).await?;
  check(&before, &after)?;
  let role = role_entity(
    &query_dyn(format!(
      "SELECT {ROLE_COLS} FROM roles WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .context("Failed to read back role")?,
  )?;
  tx.commit().await.context("Failed to commit role update")?;
  Ok(role)
}

/// [update_role_checked] without a check: the fixture for tests.
#[cfg(test)]
pub async fn update_role(
  reference: &str,
  change: RoleChange,
) -> mogh_error::Result<RoleEntity> {
  update_role_checked(reference, change, |_, _| Ok(())).await
}

/// The policies granting the role, by id, as records (their
/// effective capabilities from the roles as the transaction sees
/// them), locked `FOR UPDATE` with `lock`.
async fn policies_of(
  tx: &mut Transaction<'_, Postgres>,
  role: Uuid,
  lock: bool,
) -> mogh_error::Result<Vec<PolicyRecord>> {
  query_dyn(format!(
    "SELECT {cols} FROM policies
     WHERE id IN (SELECT policy_id FROM policy_roles WHERE role_id = $1)
     ORDER BY id{lock}",
    cols = record_cols("policies"),
    lock = if lock { " FOR UPDATE" } else { "" },
  ))
  .bind(role)
  .fetch_all(&mut **tx)
  .await
  .context("Failed to query the policies granting a role")?
  .iter()
  .map(policy_record)
  .collect()
}

/// Deletes custom roles, permanently, in one transaction. A
/// built-in role refuses the batch (400), and so does a role a
/// policy still grants (409, naming the policies): the rows are
/// locked first, so no policy starts granting one meanwhile.
/// Unknown ids are skipped.
pub async fn batch_delete_roles(
  ids: Vec<RoleId>,
) -> mogh_error::Result<Vec<RoleEntity>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin role delete transaction")?;
  let roles = query_dyn(format!(
    "SELECT {ROLE_COLS} FROM roles WHERE id = ANY($1)
     ORDER BY id FOR UPDATE"
  ))
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to lock roles")?
  .iter()
  .map(role_entity)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  if let Some(role) = roles.iter().find(|role| role.builtin) {
    return Err(
      anyhow!(
        "Role '{}' is built in: it cannot be deleted. Reset it to \
        its definition instead",
        role.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let in_use = sqlx::query_as::<_, (String, Vec<String>)>(
    "SELECT r.name, array_agg(p.name ORDER BY p.name)
     FROM policy_roles pr
     JOIN roles r ON r.id = pr.role_id
     JOIN policies p ON p.id = pr.policy_id
     WHERE pr.role_id = ANY($1)
     GROUP BY r.name ORDER BY r.name",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to query the policies granting roles")?;
  if let Some((role, policies)) = in_use.first() {
    return Err(
      anyhow!(
        "Role '{role}' is still granted by the policies: {}. Remove \
        it from them first",
        policies.join(", ")
      )
      .status_code(StatusCode::CONFLICT),
    );
  }
  sqlx::query("DELETE FROM roles WHERE id = ANY($1)")
    .bind(&ids)
    .execute(&mut *tx)
    .await
    .context("Failed to delete roles")?;
  tx.commit().await.context("Failed to commit role delete")?;
  Ok(roles)
}

/// [batch_delete_roles] of one role (404 for an unknown id).
pub async fn delete_role(
  id: RoleId,
) -> mogh_error::Result<RoleEntity> {
  batch_delete_roles(vec![id])
    .await?
    .pop()
    .context("No role found with given id")
    .status_code(StatusCode::NOT_FOUND)
}

/// Takes the key share lock of the role rows `roles` reference (by
/// a built-in role's name or a role's id) for a policy update,
/// before it locks its policy row. A role edit locks the role, then
/// the policies granting it ([update_role_checked]): taking the
/// roles first keeps that order, so the two wait on each other and
/// never deadlock. A reference to no role locks nothing, and
/// [replace_policy_roles] refuses it.
pub async fn lock_roles(
  tx: &mut Transaction<'_, Postgres>,
  roles: &[String],
) -> mogh_error::Result<()> {
  let ids = roles
    .iter()
    .filter_map(|reference| maybe_id::<RoleId>(reference))
    .collect::<Vec<_>>();
  sqlx::query(
    "SELECT 1 FROM roles
     WHERE id = ANY($1) OR (builtin AND name = ANY($2))
     ORDER BY id
     FOR KEY SHARE",
  )
  .bind(ids)
  .bind(roles)
  .execute(&mut **tx)
  .await
  .context("Failed to lock the policy's roles")?;
  Ok(())
}

/// Replaces the roles a policy grants with `roles`, in their order:
/// a built-in role by its name, a custom role by its id. An unknown
/// role, or a built-in one by its id, is a 400. A role named twice
/// (an id spelled two ways included) is granted once. Inserting the
/// reference takes the role row's key share lock, which a
/// concurrent edit of the role waits on (see [update_role_checked]);
/// an update takes it first ([lock_roles]).
pub async fn replace_policy_roles(
  tx: &mut Transaction<'_, Postgres>,
  policy: Uuid,
  roles: &[String],
) -> mogh_error::Result<()> {
  sqlx::query("DELETE FROM policy_roles WHERE policy_id = $1")
    .bind(policy)
    .execute(&mut **tx)
    .await
    .context("Failed to clear the policy's roles")?;
  let mut granted = Vec::<Uuid>::with_capacity(roles.len());
  for reference in roles {
    let id = maybe_id::<RoleId>(reference);
    let found = sqlx::query_as::<_, (Uuid, String, bool)>(
      "SELECT id, name, builtin FROM roles
       WHERE CASE WHEN $1::uuid IS NOT NULL THEN id = $1
         ELSE builtin AND name = $2 END",
    )
    .bind(id)
    .bind(reference)
    .fetch_optional(&mut **tx)
    .await
    .context("Failed to look up a role")?;
    let role = match found {
      Some((_, name, true)) if id.is_some() => {
        return Err(
          anyhow!(
            "Grant the built-in role '{name}' by its name, not its id"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      Some((role, _, _)) => role,
      None if id.is_some() => {
        return Err(
          anyhow!("No role has the id {reference}")
            .status_code(StatusCode::BAD_REQUEST),
        );
      }
      None => {
        return Err(
          anyhow!(
            "Unknown role '{reference}': grant a built-in role by its \
            name, a custom role by its id"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    };
    if granted.contains(&role) {
      continue;
    }
    sqlx::query(
      "INSERT INTO policy_roles (policy_id, role_id, position)
       VALUES ($1, $2, $3)",
    )
    .bind(policy)
    .bind(role)
    .bind(granted.len() as i32)
    .execute(&mut **tx)
    .await
    .context("Failed to grant a role")?;
    granted.push(role);
  }
  Ok(())
}
