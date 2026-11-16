//! Providers on a workload identity (`jwt_path`): the token file is
//! an admin's to set, exclusive with any credential, and the
//! login's companions go with it. Switching a provider between its
//! three sources (a stored credential, credential files, the
//! identity) is one update each way, and leaving the identity
//! takes a credential along. A scripted Vault and remote Core
//! ([MockCore]) answer the logins.

use cicada_client::{
  api::write::*,
  entities::provider::{ProviderId, ProviderKind},
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::{
  cicada_mock::{MOCK_API_KEY, MOCK_API_SECRET, MockCore},
  *,
};
use crate::db::query::{
  provider as fp, provider as kp, provider as sp,
};

fn s(value: &str) -> Option<String> {
  Some(String::from(value))
}

/// A file on the Core host holding `contents`.
fn host_file(name: &str, contents: &str) -> String {
  let dir = std::env::temp_dir()
    .join(format!("cicada-pi-{}", crate::db::sql::new_id()));
  std::fs::create_dir_all(&dir).unwrap();
  let path = dir.join(name);
  std::fs::write(&path, contents).unwrap();
  path.to_string_lossy().to_string()
}

/// The refusal's status and message.
fn refused<T>(
  result: mogh_error::Result<T>,
  status: StatusCode,
  contains: &str,
  what: &str,
) {
  match result {
    Ok(_) => panic!("{what}: must be refused"),
    Err(e) => {
      assert_eq!(e.status, status, "{what}: {:#}", e.error);
      assert!(
        format!("{:#}", e.error).contains(contains),
        "{what}: {:#}",
        e.error
      );
    }
  }
}

fn create_sp(name: &str, endpoint: &str) -> CreateProvider {
  CreateProvider {
    kms_id: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: None,
    name: String::from(name),
    kind: ProviderKind::Vault,
    endpoint: String::from(endpoint),
    auth_endpoint: None,
    credential_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
    cache_ttl_secs: None,
  }
}

fn update_sp(id: &ProviderId) -> UpdateProvider {
  UpdateProvider {
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    clear_credential: None,
    poll_interval_secs: None,
    id: id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
    cache_ttl_secs: None,
  }
}

fn create_kp(name: &str, endpoint: &str) -> CreateProvider {
  CreateProvider {
    cache_ttl_secs: None,
    poll_interval_secs: None,
    name: String::from(name),
    kind: ProviderKind::Vault,
    endpoint: String::from(endpoint),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  }
}

fn update_kp(id: &ProviderId) -> UpdateProvider {
  UpdateProvider {
    clear_credential: None,
    cache_ttl_secs: None,
    poll_interval_secs: None,
    id: id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  }
}

fn create_fp(name: &str, endpoint: &str) -> CreateProvider {
  CreateProvider {
    kms_id: None,
    auth_endpoint: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    cache_ttl_secs: None,
    name: String::from(name),
    kind: ProviderKind::Cicada,
    endpoint: String::from(endpoint),
    credential_id: None,
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    jwt_path: None,
  }
}

fn update_fp(id: &ProviderId) -> UpdateProvider {
  UpdateProvider {
    auth_endpoint: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    cache_ttl_secs: None,
    id: id.clone(),
    name: None,
    endpoint: None,
    credential_id: None,
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    jwt_path: None,
    clear_credential: None,
  }
}

pub(super) async fn provider_identity_suite() {
  let manager = write_args(manager_client("pi-manager").await);
  let admin = write_args(admin_client("pi-admin").await);
  let key = seeded_memory_key("pi-key", 191).await.id;
  let mock = MockCore::start().await;
  let jwt_file = host_file("token", "eyJ.pi.token\n");
  let other_jwt_file = host_file("other-token", "eyJ.pi.other\n");
  let vault_token_file = host_file("vault-token", "hvs.file\n");
  // The Vault logins a create probes: the JWT login, then the
  // token lookup.
  let vault_login = || {
    mock.script(
      "/v1/auth/kubernetes/login",
      StatusCode::OK,
      r#"{"auth": {"client_token": "hvs.k8s", "lease_duration": 60}}"#,
    );
    mock.script("/v1/auth/token/lookup-self", StatusCode::OK, "{}");
  };

  // ==== SECRET PROVIDERS ====

  // The token file is a host path: a manager is refused before
  // anything reaches the Vault.
  refused(
    CreateProvider {
      jwt_path: s(&jwt_file),
      role: s("cicada"),
      ..create_sp("pi-sp", &mock.endpoint())
    }
    .resolve(&manager)
    .await,
    StatusCode::FORBIDDEN,
    "Only an admin",
    "a manager's jwt_path",
  );
  assert!(mock.seen_at("/v1/auth/kubernetes/login").is_empty());
  // The identity rules, before any request.
  for (request, contains, what) in [
    (
      CreateProvider {
        jwt_path: s(&jwt_file),
        ..create_sp("pi-sp", &mock.endpoint())
      },
      "needs 'role'",
      "a Vault identity without a role",
    ),
    (
      CreateProvider {
        jwt_path: s(&jwt_file),
        role: s("cicada"),
        credential: s("hvs.token"),
        ..create_sp("pi-sp", &mock.endpoint())
      },
      "cannot be combined with a credential",
      "an identity with a credential",
    ),
    (
      CreateProvider {
        jwt_path: s(&jwt_file),
        role: s("cicada"),
        token_path: s(&vault_token_file),
        ..create_sp("pi-sp", &mock.endpoint())
      },
      "cannot be combined with a credential",
      "an identity with a token file",
    ),
    (
      CreateProvider {
        jwt_path: s(&jwt_file),
        role: s("cicada"),
        credential_id: s("role-id"),
        ..create_sp("pi-sp", &mock.endpoint())
      },
      "does not apply with 'jwt_path'",
      "an identity with an AppRole role id",
    ),
    (
      CreateProvider {
        role: s("cicada"),
        credential: s("hvs.token"),
        ..create_sp("pi-sp", &mock.endpoint())
      },
      "set 'jwt_path'",
      "a role without an identity",
    ),
    (
      CreateProvider {
        jwt_path: s(&jwt_file),
        role: s("cicada"),
        federation_idp: s("k8s"),
        ..create_sp("pi-sp", &mock.endpoint())
      },
      "only apply to 'Barbican'",
      "a federation on a Vault provider",
    ),
  ] {
    refused(
      request.resolve(&admin).await,
      StatusCode::BAD_REQUEST,
      contains,
      what,
    );
  }
  assert!(mock.seen_at("/v1/auth/kubernetes/login").is_empty());

  // Created by an admin: the probe logs in with the token
  // file, and the provider holds no credential.
  vault_login();
  let vault = CreateProvider {
    jwt_path: s(&jwt_file),
    role: s("cicada"),
    ..create_sp("pi-sp", &mock.endpoint())
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(!vault.credential_set);
  assert!(vault.encryption_key.is_none());
  assert_eq!(vault.jwt_path.as_deref(), Some(jwt_file.as_str()));
  assert_eq!(vault.role.as_deref(), Some("cicada"));
  assert!(vault.token_path.is_none());
  let login = mock.seen_at("/v1/auth/kubernetes/login");
  assert_eq!(login.len(), 1);
  assert_eq!(
    serde_json::from_slice::<serde_json::Value>(&login[0].body)
      .unwrap(),
    serde_json::json!({ "role": "cicada", "jwt": "eyJ.pi.token" })
  );
  let stored = async || sp::get_provider(&vault.id.0).await.unwrap();

  // A manager re-sends the stored path with a rename, nothing
  // else: another path is a host path change.
  UpdateProvider {
    name: s("pi-sp-renamed"),
    jwt_path: s(&jwt_file),
    ..update_sp(&vault.id)
  }
  .resolve(&manager)
  .await
  .unwrap();
  refused(
    UpdateProvider {
      jwt_path: s(&other_jwt_file),
      ..update_sp(&vault.id)
    }
    .resolve(&manager)
    .await,
    StatusCode::FORBIDDEN,
    "Only an admin",
    "a manager moving the token file",
  );
  // A role cleared under the identity, or the identity cleared
  // alone, leaves the provider unusable: refused.
  refused(
    UpdateProvider {
      role: s(""),
      ..update_sp(&vault.id)
    }
    .resolve(&admin)
    .await,
    StatusCode::BAD_REQUEST,
    "needs 'role'",
    "clearing the role",
  );
  refused(
    UpdateProvider {
      jwt_path: s(""),
      ..update_sp(&vault.id)
    }
    .resolve(&admin)
    .await,
    StatusCode::BAD_REQUEST,
    "leaves the provider without a credential",
    "clearing the identity alone",
  );
  // An endpoint move needs the identity sent again, as it would a
  // credential.
  refused(
    UpdateProvider {
      endpoint: s("https://vault.pi.invalid"),
      ..update_sp(&vault.id)
    }
    .resolve(&admin)
    .await,
    StatusCode::BAD_REQUEST,
    "needs the credential again",
    "an endpoint move without the identity",
  );
  UpdateProvider {
    endpoint: s("https://vault.pi.invalid"),
    jwt_path: s(&jwt_file),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(stored().await.endpoint, "https://vault.pi.invalid");

  // Switching sources, each way one update: to a token file (the
  // role goes with the identity), back to the identity, to an
  // inline credential, and back again.
  UpdateProvider {
    token_path: s(&vault_token_file),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let on_file = stored().await;
  assert_eq!(
    on_file.token_path.as_deref(),
    Some(vault_token_file.as_str())
  );
  assert!(on_file.jwt_path.is_none(), "{on_file:?}");
  assert!(on_file.role.is_none(), "the companion left with it");
  UpdateProvider {
    jwt_path: s(&jwt_file),
    role: s("cicada"),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let on_identity = stored().await;
  assert!(on_identity.token_path.is_none(), "{on_identity:?}");
  assert_eq!(
    on_identity.jwt_path.as_deref(),
    Some(jwt_file.as_str())
  );
  // An AppRole credential (the role id with its secret id), left
  // behind whole when the identity returns.
  UpdateProvider {
    credential: s("secret-id"),
    credential_id: s("role-id"),
    encryption_key: Some(key.clone()),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let inline = stored().await;
  assert!(inline.credential_set);
  assert_eq!(inline.credential_id.as_deref(), Some("role-id"));
  assert_eq!(
    inline.encryption_key.as_ref().map(|k| k.0.as_str()),
    Some(key.0.as_str())
  );
  assert!(inline.jwt_path.is_none(), "{inline:?}");
  assert!(inline.role.is_none(), "{inline:?}");
  UpdateProvider {
    jwt_path: s(&jwt_file),
    role: s("cicada"),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let back = stored().await;
  assert!(!back.credential_set, "{back:?}");
  assert!(back.encryption_key.is_none(), "{back:?}");
  assert!(back.credential_id.is_none(), "the role id left with it");
  assert_eq!(back.jwt_path.as_deref(), Some(jwt_file.as_str()));
  // The identity and a credential never travel together.
  refused(
    UpdateProvider {
      jwt_path: s(&jwt_file),
      credential: s("hvs.inline"),
      ..update_sp(&vault.id)
    }
    .resolve(&admin)
    .await,
    StatusCode::BAD_REQUEST,
    "cannot be combined",
    "an identity with a credential on update",
  );
  // The bodies the UI and Terraform send for a switch: the source
  // left is cleared ("") next to the new inline credential. The
  // row never passes through a state without a credential source
  // (the CHECKs hold per statement).
  let inline = UpdateProvider {
    credential: s("hvs.inline-2"),
    encryption_key: Some(key.clone()),
    jwt_path: s(""),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(inline.credential_set, "{inline:?}");
  assert!(inline.jwt_path.is_none(), "{inline:?}");
  assert!(inline.role.is_none(), "{inline:?}");
  UpdateProvider {
    token_path: s(&vault_token_file),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let inline = UpdateProvider {
    credential: s("hvs.inline-3"),
    encryption_key: Some(key.clone()),
    token_path: s(""),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(inline.credential_set, "{inline:?}");
  assert!(inline.token_path.is_none(), "{inline:?}");
  // An OvhKms provider on its certificate files: both cleared next
  // to an inline token.
  let ovh = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: crate::db::sql::new_id(),
    name: String::from("pi-ovh-files"),
    kind: ProviderKind::OvhKms,
    endpoint: String::from("https://ovh.pi.invalid"),
    auth_endpoint: None,
    kms_id: s("pi-kms"),
    credential_id: None,
    token_path: None,
    certificate_path: s("/run/secrets/pi-ovh.pem"),
    certificate_key_path: s("/run/secrets/pi-ovh.key"),
    encryption_key: None,
    credential: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let inline = UpdateProvider {
    credential: s("ovh-inline-token"),
    encryption_key: Some(key.clone()),
    certificate_path: s(""),
    certificate_key_path: s(""),
    ..update_kp(&ovh.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(inline.credential_set, "{inline:?}");
  assert!(
    inline.certificate_path.is_none()
      && inline.certificate_key_path.is_none(),
    "{inline:?}"
  );
  // A credential keeping parts of a stored envelope lands only
  // while the row still holds that envelope: the whole update is
  // refused otherwise, nothing of it written.
  let sealed = || async {
    crate::encryption::encrypt_data(
      &key.0,
      &inline_token("ovh-merged-token"),
      &ovh.id.0,
    )
    .await
    .unwrap()
  };
  let stale = kp::update_provider(
    UpdateProvider {
      name: s("pi-ovh-stale"),
      ..update_kp(&ovh.id)
    },
    kp::UpdateCredential::Inline(
      key.clone(),
      sealed().await,
      s("not-the-stored-dek"),
    ),
    kp::ClearFields::default(),
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await;
  refused(
    stale,
    StatusCode::CONFLICT,
    "changed concurrently",
    "a credential merged with an envelope replaced since",
  );
  assert_eq!(
    kp::get_provider(&ovh.id.0).await.unwrap().name,
    "pi-ovh-files"
  );
  let stored_dek = kp::get_provider_credential(&ovh.id)
    .await
    .unwrap()
    .unwrap()
    .key;
  let merged = kp::update_provider(
    UpdateProvider {
      name: s("pi-ovh-merged"),
      ..update_kp(&ovh.id)
    },
    kp::UpdateCredential::Inline(
      key.clone(),
      sealed().await,
      Some(stored_dek.clone()),
    ),
    kp::ClearFields::default(),
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert_eq!(merged.name, "pi-ovh-merged");
  assert_ne!(
    kp::get_provider_credential(&ovh.id)
      .await
      .unwrap()
      .unwrap()
      .key,
    stored_dek,
    "the new envelope landed"
  );

  // ==== KEY PROVIDERS ====

  refused(
    CreateProvider {
      jwt_path: s(&jwt_file),
      role: s("cicada"),
      ..create_kp("pi-kp", &mock.endpoint())
    }
    .resolve(&manager)
    .await,
    StatusCode::FORBIDDEN,
    "Only an admin",
    "a manager's key provider jwt_path",
  );
  refused(
    CreateProvider {
      jwt_path: s(&jwt_file),
      role: s("cicada"),
      encryption_key: Some(key.clone()),
      ..create_kp("pi-kp", &mock.endpoint())
    }
    .resolve(&admin)
    .await,
    StatusCode::BAD_REQUEST,
    "'encryption_key' only applies alongside",
    "a bootstrap key with the identity",
  );
  vault_login();
  let kp = CreateProvider {
    jwt_path: s(&jwt_file),
    role: s("cicada"),
    ..create_kp("pi-kp", &mock.endpoint())
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(!kp.credential_set);
  assert!(kp.encryption_key.is_none());
  assert_eq!(kp.jwt_path.as_deref(), Some(jwt_file.as_str()));
  assert_eq!(mock.seen_at("/v1/auth/kubernetes/login").len(), 2);
  let stored_kp = async || kp::get_provider(&kp.id.0).await.unwrap();
  // To a token file and back, to an inline credential under a
  // bootstrap key and back.
  UpdateProvider {
    token_path: s(&vault_token_file),
    ..update_kp(&kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let on_file = stored_kp().await;
  assert_eq!(
    on_file.token_path.as_deref(),
    Some(vault_token_file.as_str())
  );
  assert!(on_file.jwt_path.is_none() && on_file.role.is_none());
  UpdateProvider {
    jwt_path: s(&jwt_file),
    role: s("cicada"),
    ..update_kp(&kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let on_identity = stored_kp().await;
  assert!(on_identity.token_path.is_none());
  assert_eq!(
    on_identity.jwt_path.as_deref(),
    Some(jwt_file.as_str())
  );
  UpdateProvider {
    credential: s("hvs.inline"),
    encryption_key: Some(key.clone()),
    ..update_kp(&kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let inline = stored_kp().await;
  assert!(inline.credential_set && inline.jwt_path.is_none());
  assert_eq!(
    inline.encryption_key.as_ref().map(|k| k.0.as_str()),
    Some(key.0.as_str())
  );
  UpdateProvider {
    jwt_path: s(&jwt_file),
    role: s("cicada"),
    ..update_kp(&kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let back = stored_kp().await;
  assert!(!back.credential_set && back.encryption_key.is_none());
  assert_eq!(back.jwt_path.as_deref(), Some(jwt_file.as_str()));
  // The client body of the switch: `jwt_path: ""` next to the
  // credential.
  let inline = UpdateProvider {
    credential: s("hvs.inline-2"),
    encryption_key: Some(key.clone()),
    jwt_path: s(""),
    ..update_kp(&kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(inline.credential_set && inline.jwt_path.is_none());
  UpdateProvider {
    jwt_path: s(&jwt_file),
    role: s("cicada"),
    ..update_kp(&kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  refused(
    UpdateProvider {
      jwt_path: s(""),
      ..update_kp(&kp.id)
    }
    .resolve(&admin)
    .await,
    StatusCode::BAD_REQUEST,
    "leaves the provider without a credential",
    "clearing the key provider's identity alone",
  );

  // ==== FILESYSTEM PROVIDERS ====

  // The remote Core exchanges the token file's jwt (a trusted
  // issuer rule matching it, on the mock).
  mock.add_workload_token("eyJ.pi.token");
  refused(
    CreateProvider {
      kind: ProviderKind::Git,
      endpoint: String::from("https://github.com"),
      jwt_path: s(&jwt_file),
      ..create_fp("pi-fp", &mock.endpoint())
    }
    .resolve(&admin)
    .await,
    StatusCode::BAD_REQUEST,
    "does not apply to 'Git'",
    "a git provider with an identity",
  );
  refused(
    CreateProvider {
      jwt_path: s(&jwt_file),
      ..create_fp("pi-fp", &mock.endpoint())
    }
    .resolve(&manager)
    .await,
    StatusCode::FORBIDDEN,
    "Only an admin",
    "a manager's filesystem provider jwt_path",
  );
  refused(
    CreateProvider {
      jwt_path: s(&jwt_file),
      credential_id: s(MOCK_API_KEY),
      ..create_fp("pi-fp", &mock.endpoint())
    }
    .resolve(&admin)
    .await,
    StatusCode::BAD_REQUEST,
    "does not apply with 'jwt_path'",
    "an identity with an api key",
  );
  let fs = CreateProvider {
    jwt_path: s(&jwt_file),
    ..create_fp("pi-fp", &mock.endpoint())
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(!fs.credential_set);
  assert_eq!(fs.jwt_path.as_deref(), Some(jwt_file.as_str()));
  assert!(fs.credential_id.is_none());
  assert_eq!(
    mock.seen_at("/auth/token").len(),
    1,
    "the create probed"
  );
  let stored_fp = async || fp::get_provider(&fs.id.0).await.unwrap();
  // To api key auth (verified at the remote), and back to the
  // identity, the api key cleared along.
  UpdateProvider {
    credential_id: s(MOCK_API_KEY),
    credential: s(MOCK_API_SECRET),
    encryption_key: Some(key.clone()),
    ..update_fp(&fs.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let on_key = stored_fp().await;
  assert!(on_key.credential_set, "{on_key:?}");
  assert!(on_key.jwt_path.is_none(), "{on_key:?}");
  assert_eq!(on_key.credential_id.as_deref(), Some(MOCK_API_KEY));
  UpdateProvider {
    jwt_path: s(&jwt_file),
    ..update_fp(&fs.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  let back = stored_fp().await;
  assert!(!back.credential_set, "{back:?}");
  assert!(back.credential_id.is_none(), "the api key left with it");
  assert_eq!(back.jwt_path.as_deref(), Some(jwt_file.as_str()));
  assert_eq!(
    mock.seen_at("/auth/token").len(),
    1,
    "the switch stored unverified"
  );
  // Test proves the stored identity against the remote.
  TestProvider { id: fs.id.clone() }
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(mock.seen_at("/auth/token").len(), 2, "Test exchanged");
  // The client body of the switch to api key auth: `jwt_path: ""`
  // next to the credential.
  let on_key = UpdateProvider {
    credential_id: s(MOCK_API_KEY),
    credential: s(MOCK_API_SECRET),
    encryption_key: Some(key.clone()),
    jwt_path: s(""),
    ..update_fp(&fs.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(on_key.credential_set, "{on_key:?}");
  assert!(on_key.jwt_path.is_none(), "{on_key:?}");
  UpdateProvider {
    jwt_path: s(&jwt_file),
    ..update_fp(&fs.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  refused(
    UpdateProvider {
      jwt_path: s(""),
      ..update_fp(&fs.id)
    }
    .resolve(&admin)
    .await,
    StatusCode::BAD_REQUEST,
    "leaves the provider without a credential",
    "clearing the filesystem provider's identity alone",
  );
}
