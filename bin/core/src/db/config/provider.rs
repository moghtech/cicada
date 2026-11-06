//! The providers' config: the connection settings beyond the
//! endpoint, each accepted by some kinds only.

use cicada_client::entities::provider::ProviderKind;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Compat, Config};

/// The `config` of a provider row. [ProviderConfig::applies] holds
/// which kinds accept which setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderConfig {
  /// Barbican: the Keystone identity endpoint.
  /// OvhKms: the OAuth2 token endpoint a service account logs in at
  /// (with `credential_id`; absent:
  /// `https://www.ovh.com/auth/oauth2/token`).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub auth_endpoint: Option<String>,
  /// OvhKms: the KMS (okms) domain id (UUID), part of the API path.
  /// Fixed at creation: the wrapped blobs are bound to the domain.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub kms_id: Option<String>,
  /// The public id of the credential.
  /// Barbican: the Keystone application credential id (UUID).
  /// Vault: the AppRole role id (optional; the credential then
  /// holds the secret id).
  /// OvhKms: the OAuth2 client id of a service account (optional;
  /// the credential then holds the client secret, exchanged for
  /// short-lived access tokens at `auth_endpoint`).
  /// Cicada: the remote api key (`K_.._K`; the credential then
  /// holds its secret `S_.._S`). Absent: the credential is the
  /// private key of a signing key of the remote user, or (with a
  /// `jwt_path`) a workload identity token exchanged at the remote.
  /// Never set for Git.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub credential_id: Option<String>,
  /// Vault: the namespace, sent as `X-Vault-Namespace` with every
  /// request, the login included.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub namespace: Option<String>,
  /// Vault: the path the KV v2 engine is mounted at. Absent: the
  /// first segment of a key's or mapping's path names the mount.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub kv_mount: Option<String>,
  /// Vault: the auth method's mount, `auth/` included, of the
  /// AppRole login (`credential_id`; absent: `auth/approle`) or the
  /// JWT login (`jwt_path`; absent: `auth/kubernetes`).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub auth_mount: Option<String>,
  /// Vault: the role of the JWT login (with a `jwt_path`).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub role: Option<String>,
  /// Barbican: the identity provider id the token of Keystone's
  /// federated login is presented under (with a `jwt_path`).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub federation_idp: Option<String>,
  /// Barbican: the protocol id of the federated login.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub federation_protocol: Option<String>,
  /// Barbican: the project the Keystone token of the federated
  /// login is scoped to.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project_id: Option<String>,
  /// Secrets served through the provider: how long fetched values
  /// are served from Cicada's memory cache before being fetched
  /// again, in seconds. Every create writes it.
  #[serde(default = "absent_cache_ttl_secs")]
  pub cache_ttl_secs: u64,
}

/// The `cache_ttl_secs` of a row holding none. Frozen (see the
/// [config rules](super)): a create wanting another default writes
/// it.
fn absent_cache_ttl_secs() -> u64 {
  120
}

impl Default for ProviderConfig {
  /// What an empty object reads as.
  fn default() -> Self {
    ProviderConfig {
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      cache_ttl_secs: absent_cache_ttl_secs(),
    }
  }
}

impl Config for ProviderConfig {
  const NOUN: &'static str = "provider";

  const FIELDS: &'static [(&'static str, Compat)] = &[
    ("auth_endpoint", Compat::Kept),
    ("kms_id", Compat::Kept),
    ("credential_id", Compat::Kept),
    ("namespace", Compat::Kept),
    ("kv_mount", Compat::Kept),
    ("auth_mount", Compat::Kept),
    ("role", Compat::Kept),
    ("federation_idp", Compat::Kept),
    ("federation_protocol", Compat::Kept),
    ("project_id", Compat::Kept),
    ("cache_ttl_secs", Compat::Kept),
  ];

  /// The kind of the provider: each setting is accepted by some
  /// kinds only, and a provider's kind never changes.
  type Context = ProviderKind;

  /// Refuses (400) a setting on a provider of a kind that does not
  /// accept it, and a Vault namespace or mount not in its stored
  /// form: without surrounding slashes or whitespace, the auth mount
  /// under its `auth/` prefix. These are the rules the table's
  /// CHECKs held while the settings were columns. The write api
  /// refuses the same requests first, with messages of its own.
  fn check_field(
    kind: ProviderKind,
    field: &str,
    value: &Value,
  ) -> mogh_error::Result<()> {
    if !Self::applies(field, kind) {
      return Err(
        anyhow!("'{field}' does not apply to {kind} providers")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let Some(value) = value.as_str() else {
      return Ok(());
    };
    let valid = match field {
      "namespace" | "kv_mount" => bare_path(value),
      "auth_mount" => {
        value.strip_prefix("auth/").is_some_and(bare_path)
      }
      _ => true,
    };
    if valid {
      return Ok(());
    }
    Err(
      anyhow!(
        "Invalid '{field}' '{value}': written without surrounding \
        slashes or whitespace{}",
        if field == "auth_mount" {
          ", under its 'auth/' prefix"
        } else {
          ""
        }
      )
      .status_code(StatusCode::BAD_REQUEST),
    )
  }
}

impl ProviderConfig {
  /// Whether a provider of the kind accepts the setting.
  pub fn applies(field: &str, kind: ProviderKind) -> bool {
    use ProviderKind::*;
    match field {
      "auth_endpoint" => matches!(kind, Barbican | OvhKms),
      "kms_id" => matches!(kind, OvhKms),
      "credential_id" => !matches!(kind, Git),
      "namespace" | "kv_mount" | "auth_mount" | "role" => {
        matches!(kind, Vault)
      }
      "federation_idp" | "federation_protocol" | "project_id" => {
        matches!(kind, Barbican)
      }
      _ => true,
    }
  }
}

/// A path written without surrounding slashes or whitespace.
fn bare_path(value: &str) -> bool {
  let edge = |c: char| c == '/' || c.is_whitespace();
  !value.is_empty()
    && !value.starts_with(edge)
    && !value.ends_with(edge)
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;
  use crate::db::config::{ConfigPatch, tests::assert_config_rules};

  fn full() -> ProviderConfig {
    ProviderConfig {
      auth_endpoint: Some(String::from(
        "https://keystone.example.com",
      )),
      kms_id: Some(String::from("domain")),
      credential_id: Some(String::from("credential")),
      namespace: Some(String::from("team-a")),
      kv_mount: Some(String::from("secret")),
      auth_mount: Some(String::from("auth/approle")),
      role: Some(String::from("cicada")),
      federation_idp: Some(String::from("idp")),
      federation_protocol: Some(String::from("openid")),
      project_id: Some(String::from("project")),
      cache_ttl_secs: 60,
    }
  }

  #[test]
  fn follows_the_config_rules() {
    assert_config_rules(&full());
    assert_eq!(
      serde_json::from_value::<ProviderConfig>(json!({})).unwrap(),
      ProviderConfig::default()
    );
  }

  /// The stored shape, frozen: these objects are what released
  /// versions wrote, and every later version reads them to the same
  /// values. A field is only ever added here, never renamed or
  /// retyped, and no default below ever changes.
  #[test]
  fn reads_every_released_shape() {
    assert_eq!(
      serde_json::from_value::<ProviderConfig>(json!({
        "auth_endpoint": "https://keystone.example.com",
        "kms_id": "domain",
        "credential_id": "credential",
        "namespace": "team-a",
        "kv_mount": "secret",
        "auth_mount": "auth/approle",
        "role": "cicada",
        "federation_idp": "idp",
        "federation_protocol": "openid",
        "project_id": "project",
        "cache_ttl_secs": 60,
      }))
      .unwrap(),
      full()
    );
    // A row naming no setting (a hand insert): no optional setting,
    // the cache ttl at 120 seconds.
    let absent: ProviderConfig =
      serde_json::from_value(json!({})).unwrap();
    assert_eq!(absent.cache_ttl_secs, 120);
    assert_eq!(
      absent,
      ProviderConfig {
        cache_ttl_secs: 120,
        ..ProviderConfig::default()
      }
    );
    // Only the settings in use are stored.
    assert_eq!(
      ProviderConfig {
        namespace: Some(String::from("team-a")),
        ..ProviderConfig::default()
      }
      .to_json(ProviderKind::Vault)
      .unwrap(),
      json!({ "namespace": "team-a", "cache_ttl_secs": 120 })
    );
  }

  /// The rules the table's CHECKs held while the settings were
  /// columns: each setting on its kinds only, the Vault namespace
  /// and mounts in their stored form. A create ([Config::to_json])
  /// and an update ([ConfigPatch::set]) are both held to them.
  #[test]
  fn settings_stay_on_their_kinds() {
    use ProviderKind::*;
    let with = |field: &str| -> ProviderConfig {
      let mut fields = serde_json::Map::new();
      fields.insert(field.to_string(), json!("auth/x"));
      serde_json::from_value(Value::Object(fields)).unwrap()
    };
    for (field, kinds) in [
      ("auth_endpoint", &[Barbican, OvhKms][..]),
      ("kms_id", &[OvhKms]),
      ("credential_id", &[OvhKms, Barbican, Vault, Cicada]),
      ("namespace", &[Vault]),
      ("kv_mount", &[Vault]),
      ("auth_mount", &[Vault]),
      ("role", &[Vault]),
      ("federation_idp", &[Barbican]),
      ("federation_protocol", &[Barbican]),
      ("project_id", &[Barbican]),
    ] {
      for kind in [OvhKms, Barbican, Vault, Cicada, Git] {
        let created = with(field).to_json(kind);
        let mut patch = ConfigPatch::<ProviderConfig>::new(kind);
        let updated = patch.set(field, "auth/x").map(|_| ());
        if kinds.contains(&kind) {
          created.unwrap_or_else(|e| {
            panic!("{field} on {kind}: {:#}", e.error)
          });
          updated.unwrap();
          continue;
        }
        for e in
          [created.expect_err(field), updated.expect_err(field)]
        {
          assert_eq!(e.status, StatusCode::BAD_REQUEST);
          assert_eq!(
            format!("{:#}", e.error),
            format!("'{field}' does not apply to {kind} providers")
          );
        }
        // Nothing of the refused set is in the patch, and clearing
        // the field is always fine.
        assert!(patch.is_empty());
        patch.clear(field).unwrap();
      }
    }
    // The cache ttl is stored for every kind.
    for kind in [OvhKms, Barbican, Vault, Cicada, Git] {
      ProviderConfig::default().to_json(kind).unwrap();
    }

    for (field, value, valid) in [
      ("namespace", "team-a", true),
      ("namespace", "a", true),
      ("namespace", "team/a", true),
      ("namespace", "", false),
      ("namespace", "/team-a", false),
      ("namespace", "team-a/", false),
      ("namespace", " team-a", false),
      ("namespace", "team-a\n", false),
      ("kv_mount", "secret", true),
      ("kv_mount", "kv/team a", true),
      ("kv_mount", "secret/", false),
      ("kv_mount", "\tsecret", false),
      ("auth_mount", "auth/approle", true),
      ("auth_mount", "auth/k8s/prod", true),
      ("auth_mount", "approle", false),
      ("auth_mount", "auth/", false),
      ("auth_mount", "auth//approle", false),
      ("auth_mount", "auth/approle/", false),
      ("auth_mount", "auth/ approle", false),
      // Only the Vault paths have a form.
      ("role", " any ", true),
    ] {
      let mut patch = ConfigPatch::<ProviderConfig>::new(Vault);
      let checked = patch.set(field, value).map(|_| ());
      assert_eq!(checked.is_ok(), valid, "{field} {value:?}");
      if let Err(e) = checked {
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        assert!(
          format!("{:#}", e.error)
            .contains("without surrounding slashes or whitespace"),
          "{:#}",
          e.error
        );
      }
    }
  }
}
