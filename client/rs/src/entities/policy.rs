use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, environment::EnvironmentId,
  filesystem::FilesystemId,
};

/// Give groups access to filesystems and nodes
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PolicyRecord {
  /// The unique policy id
  pub id: PolicyId,
  /// The name of the policy. Must be unique.
  pub name: String,
  /// Whether the policy is enabled.
  pub enabled: bool,
  /// The groups to which this policy applies.
  pub groups: Vec<String>,
  /// Filesystems the groups can access.
  pub filesystems: Vec<FilesystemId>,
  /// Secret environments the groups can interpolate into files.
  pub environments: Vec<EnvironmentId>,
  /// Give the groups write access to configured filesystems.
  /// Otherwise access is read only.
  pub filesystem_write: bool,
  /// Give the groups write access to secrets in the configured
  /// environments (create / update / delete).
  /// Otherwise secrets can only be interpolated.
  pub secret_write: bool,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PolicyId(pub String);

crate::resource_id!(PolicyId, "policy");
