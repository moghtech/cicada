use cicada_client::{
  api::read::{GetHealth, HealthIssue, HealthIssueKind},
  entities::{
    capability::Capability,
    encryption_key::{EncryptionKeyId, EncryptionKeySortBy},
    environment::EnvironmentId,
    filesystem::FilesystemId,
  },
};
use mogh_resolver::Resolve;

use crate::{
  api::read::{ReadArgs, encryption_key::served_keys},
  db::{
    query,
    sql::{Page, Sort, ids_uuid},
  },
  permission::Access,
};

/// Enabled onboarding keys expiring within this window are flagged
/// (7 days).
const EXPIRY_WARNING_SECS: i64 = 7 * 24 * 60 * 60;

/// Each family as the client's listing shows it, so the issues tell
/// nothing those listings don't: the keys of `encryption_key:list`,
/// the filesystems of `filesystem:list`, the environments of
/// `environment:list`, the onboarding keys of its onboarding key
/// capabilities.
impl Resolve<ReadArgs> for GetHealth {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // A dashboard surface, like GetCounts.
    client.users_only()?;
    let access = Access::of(client).await?;
    access.require(Capability::HealthRead)?;
    let (keys, filesystems, environments, onboarding_keys) = tokio::try_join!(
      key_issues(&access),
      filesystem_issues(&access),
      environment_issues(&access),
      onboarding_key_issues(&access),
    )?;
    let mut issues =
      [keys, filesystems, environments, onboarding_keys].concat();
    // Critical first, then by kind. The sort is stable: within a
    // kind, the order of its query (by name, soonest expiry first).
    issues.sort_by_key(|issue| (issue.severity, issue.kind));
    Ok(issues)
  }
}

/// An issue of `kind` on the entity, the details left empty.
fn issue(
  kind: HealthIssueKind,
  id: String,
  name: String,
) -> HealthIssue {
  HealthIssue {
    kind,
    severity: kind.severity(),
    id,
    name,
    remaining: None,
    error: None,
    expires_at: None,
  }
}

/// The keys awaiting initialization and, where the client reads the
/// key, an unfinished app key move or cipher conversion: the counts
/// the key's record carries on the same terms ([served_keys]).
async fn key_issues(
  access: &Access,
) -> mogh_error::Result<Vec<HealthIssue>> {
  if !access.holds(Capability::EncryptionKeyList) {
    return Ok(Vec::new());
  }
  // Keys are few: the listing whole, as ListEncryptionKeys serves
  // it. Initialization is the loaded key map's, not the database's.
  let records = query::encryption_key::list_all_encryption_keys(
    &[],
    Page::ALL,
    Sort::api(EncryptionKeySortBy::Name, None),
    None,
    access
      .granted::<EncryptionKeyId>(Capability::EncryptionKeyList)
      .as_deref(),
  )
  .await?;
  let mut issues = Vec::new();
  for key in served_keys(access, records).await? {
    if key.initialized == Some(false) {
      issues.push(issue(
        HealthIssueKind::KeyUninitialized,
        key.id.0.clone(),
        key.name.clone(),
      ));
    }
    if key.app && key.unrotated_app_secrets > 0 {
      issues.push(HealthIssue {
        remaining: Some(key.unrotated_app_secrets.into()),
        ..issue(
          HealthIssueKind::AppKeyMoveIncomplete,
          key.id.0.clone(),
          key.name.clone(),
        )
      });
    }
    if key.unconverted_items > 0 {
      issues.push(HealthIssue {
        remaining: Some(key.unconverted_items),
        ..issue(
          HealthIssueKind::CipherConversionIncomplete,
          key.id.0,
          key.name,
        )
      });
    }
  }
  Ok(issues)
}

/// The filesystems whose last sync failed or which hold files under
/// another key than their own.
async fn filesystem_issues(
  access: &Access,
) -> mogh_error::Result<Vec<HealthIssue>> {
  let ids =
    access.granted::<FilesystemId>(Capability::FilesystemList);
  if ids.as_ref().is_some_and(Vec::is_empty) {
    return Ok(Vec::new());
  }
  let ids = ids.as_deref().map(ids_uuid).transpose()?;
  let mut issues = Vec::new();
  for filesystem in
    query::dashboard::unhealthy_filesystems(ids).await?
  {
    if let Some(error) = filesystem.last_error {
      issues.push(HealthIssue {
        error: Some(error),
        ..issue(
          HealthIssueKind::SyncFailed,
          filesystem.id.0.clone(),
          filesystem.name.clone(),
        )
      });
    }
    if filesystem.unrotated_nodes > 0 {
      issues.push(HealthIssue {
        remaining: Some(filesystem.unrotated_nodes),
        ..issue(
          HealthIssueKind::FilesystemRotationIncomplete,
          filesystem.id.0,
          filesystem.name,
        )
      });
    }
  }
  Ok(issues)
}

/// The environments holding secrets under another key than their
/// own.
async fn environment_issues(
  access: &Access,
) -> mogh_error::Result<Vec<HealthIssue>> {
  let ids =
    access.granted::<EnvironmentId>(Capability::EnvironmentList);
  if ids.as_ref().is_some_and(Vec::is_empty) {
    return Ok(Vec::new());
  }
  let ids = ids.as_deref().map(ids_uuid).transpose()?;
  Ok(
    query::dashboard::unrotated_environments(ids)
      .await?
      .into_iter()
      .map(|(id, path, unrotated)| HealthIssue {
        remaining: Some(unrotated),
        ..issue(
          HealthIssueKind::EnvironmentRotationIncomplete,
          id.0,
          path,
        )
      })
      .collect(),
  )
}

/// The enabled onboarding keys expired or expiring within
/// [EXPIRY_WARNING_SECS], among those the client sees.
async fn onboarding_key_issues(
  access: &Access,
) -> mogh_error::Result<Vec<HealthIssue>> {
  if !access.holds(Capability::OnboardingKeyList) {
    return Ok(Vec::new());
  }
  let groups = access
    .group_entries(Capability::OnboardingKeyList)
    .map(|groups| groups.into_iter().collect());
  Ok(
    query::dashboard::expiring_onboarding_keys(
      groups,
      EXPIRY_WARNING_SECS,
    )
    .await?
    .into_iter()
    .map(|key| {
      let kind = if key.expired {
        HealthIssueKind::OnboardingKeyExpired
      } else {
        HealthIssueKind::OnboardingKeyExpiring
      };
      HealthIssue {
        expires_at: Some(key.expires_at),
        ..issue(kind, key.id.0, key.name)
      }
    })
    .collect(),
  )
}
