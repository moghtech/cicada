use cicada_client::{
  api::write::UpdateSecretMapping,
  entities::{
    secret_mapping::{
      SecretMappingId, SecretMappingMode, SecretMappingRecord,
    },
    secret_provider::{SecretProviderId, SecretProviderKind},
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::db::{
  query::{secret_mapping as sm, secret_provider as sp},
  sql::new_id,
};

/// UpdateSecretMapping through the resolver: the kind / mode rules
/// (a Vault mapping needs a non-root path, a Barbican one takes no
/// field and needs a path in Map mode) apply to the merged values
/// — so an update cannot blank a path, flip a mode or swap the
/// provider kind into a config create would refuse — paths and
/// fields are trimmed, an empty field clears, the (merged)
/// provider must exist and be active, and the whole request is
/// admin only. Updates never contact the remote store.
pub(super) async fn secret_mapping_update_suite() {
  let admin = user_client("smu-admin", true, Vec::new()).await;
  let user = user_client("smu-user", false, Vec::new()).await;
  let env = environment("smu-env").await;

  let provider = async |name: &str, kind| {
    let (auth_endpoint, credential_id) = match kind {
      SecretProviderKind::Vault => (None, None),
      SecretProviderKind::Barbican => (
        Some(String::from("https://keystone.smu.invalid:5000")),
        Some(String::from("smu-app-cred")),
      ),
      SecretProviderKind::Cicada => (None, None),
    };
    sp::create_secret_provider(sp::CreateSecretProviderQuery {
      id: new_id(),
      name: String::from(name),
      kind,
      endpoint: format!("https://{name}.smu.invalid"),
      auth_endpoint,
      credential_id,
      token_path: Some(String::from("/run/secrets/smu")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 60,
    })
    .await
    .unwrap()
  };
  let vault = provider("smu-vault", SecretProviderKind::Vault).await;
  let barbican =
    provider("smu-barbican", SecretProviderKind::Barbican).await;
  let archived =
    provider("smu-archived", SecretProviderKind::Vault).await;
  sp::delete_secret_provider(archived.id.0.clone())
    .await
    .unwrap();

  let mapping = async |name: &str,
                       provider: &SecretProviderId,
                       mode,
                       path: &str,
                       field: Option<&str>| {
    sm::create_secret_mapping(sm::CreateSecretMappingQuery {
      id: new_id(),
      name: String::from(name),
      environment: crate::db::sql::id_uuid(&env).unwrap(),
      provider: crate::db::sql::id_uuid(provider).unwrap(),
      position: 0,
      mode,
      path: String::from(path),
      field: field.map(String::from),
    })
    .await
    .unwrap()
  };
  let m_vault = mapping(
    "smu-vault-map",
    &vault.id,
    SecretMappingMode::Map,
    "kv/app",
    Some("f"),
  )
  .await;
  let m_barbican_map = mapping(
    "smu-barbican-map",
    &barbican.id,
    SecretMappingMode::Map,
    "app-map",
    None,
  )
  .await;
  // Path mode: each name is its own Barbican secret, no path
  // needed.
  let m_barbican_path = mapping(
    "smu-barbican-path",
    &barbican.id,
    SecretMappingMode::Path,
    "",
    None,
  )
  .await;

  let update = |id: &SecretMappingId| UpdateSecretMapping {
    id: id.clone(),
    name: None,
    environment: None,
    provider: None,
    position: None,
    mode: None,
    path: None,
    field: None,
  };
  let resolve = async |request: UpdateSecretMapping| {
    request.resolve(&write_args(admin.clone())).await
  };
  let refused = async |label: &str,
                       request: UpdateSecretMapping,
                       status: StatusCode| {
    let err = request
      .resolve(&write_args(admin.clone()))
      .await
      .expect_err(label);
    assert_eq!(err.status, status, "{label}");
  };
  let current = async |id: &SecretMappingId| -> SecretMappingRecord {
    sm::get_secret_mapping(&id.0).await.unwrap()
  };

  // ==== Vault: a KV location is required ====

  for path in ["", "/", "///", "   "] {
    refused(
      &format!("vault path {path:?}"),
      UpdateSecretMapping {
        path: Some(String::from(path)),
        ..update(&m_vault.id)
      },
      StatusCode::BAD_REQUEST,
    )
    .await;
  }
  let unchanged = current(&m_vault.id).await;
  assert_eq!(unchanged.path, "kv/app");
  assert_eq!(unchanged.field.as_deref(), Some("f"));
  // Trimmed on the way in.
  let updated = resolve(UpdateSecretMapping {
    path: Some(String::from("  kv/other  ")),
    field: Some(String::from(" kv2 ")),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  assert_eq!(updated.path, "kv/other");
  assert_eq!(updated.field.as_deref(), Some("kv2"));
  // An empty field clears it (back to the default).
  let cleared = resolve(UpdateSecretMapping {
    field: Some(String::new()),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  assert!(cleared.field.is_none());
  assert_eq!(cleared.path, "kv/other");
  resolve(UpdateSecretMapping {
    field: Some(String::from("f")),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();

  // ==== Barbican: no field, a path in Map mode ====

  for (label, id) in
    [("map", &m_barbican_map.id), ("path", &m_barbican_path.id)]
  {
    refused(
      &format!("barbican {label} field"),
      UpdateSecretMapping {
        field: Some(String::from("x")),
        ..update(id)
      },
      StatusCode::BAD_REQUEST,
    )
    .await;
    // Clearing a field that is not there is fine.
    let unchanged = resolve(UpdateSecretMapping {
      field: Some(String::new()),
      ..update(id)
    })
    .await
    .unwrap();
    assert!(unchanged.field.is_none());
  }
  // Map mode needs the map's secret name (whitespace is empty).
  refused(
    "barbican map blank path",
    UpdateSecretMapping {
      path: Some(String::from("   ")),
      ..update(&m_barbican_map.id)
    },
    StatusCode::BAD_REQUEST,
  )
  .await;
  assert_eq!(current(&m_barbican_map.id).await.path, "app-map");
  // Path mode does not.
  resolve(UpdateSecretMapping {
    path: Some(String::new()),
    ..update(&m_barbican_path.id)
  })
  .await
  .unwrap();
  // The merged mode counts: flipping the pathless Path mapping to
  // Map is refused, flipping it with a path is not.
  refused(
    "barbican path -> map without a path",
    UpdateSecretMapping {
      mode: Some(SecretMappingMode::Map),
      ..update(&m_barbican_path.id)
    },
    StatusCode::BAD_REQUEST,
  )
  .await;
  assert_eq!(
    current(&m_barbican_path.id).await.mode,
    SecretMappingMode::Path
  );
  let flipped = resolve(UpdateSecretMapping {
    mode: Some(SecretMappingMode::Map),
    path: Some(String::from("now-a-map")),
    ..update(&m_barbican_path.id)
  })
  .await
  .unwrap();
  assert_eq!(flipped.mode, SecretMappingMode::Map);
  assert_eq!(flipped.path, "now-a-map");

  // ==== the provider: the merged kind, active, existing ====

  // The Vault mapping's field does not fit a Barbican provider...
  refused(
    "vault mapping with a field onto barbican",
    UpdateSecretMapping {
      provider: Some(barbican.id.clone()),
      ..update(&m_vault.id)
    },
    StatusCode::BAD_REQUEST,
  )
  .await;
  assert_eq!(current(&m_vault.id).await.provider.0, vault.id.0);
  // ...unless the same update clears it.
  let moved = resolve(UpdateSecretMapping {
    provider: Some(barbican.id.clone()),
    field: Some(String::new()),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  assert_eq!(moved.provider.0, barbican.id.0);
  assert!(moved.field.is_none());
  // A Barbican Map mapping has no KV path rule, but moving it onto
  // Vault brings the rule back: a blank path is refused there.
  refused(
    "onto vault with a root path",
    UpdateSecretMapping {
      provider: Some(vault.id.clone()),
      path: Some(String::from("/")),
      ..update(&m_vault.id)
    },
    StatusCode::BAD_REQUEST,
  )
  .await;
  resolve(UpdateSecretMapping {
    provider: Some(vault.id.clone()),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  // Archived or unknown providers are refused (400, not 404: the
  // mapping exists, the reference is the mistake).
  for (label, provider) in [
    ("archived provider", archived.id.clone()),
    ("unknown provider", SecretProviderId::from_u128(1)),
  ] {
    refused(
      label,
      UpdateSecretMapping {
        provider: Some(provider),
        ..update(&m_vault.id)
      },
      StatusCode::BAD_REQUEST,
    )
    .await;
  }
  assert_eq!(current(&m_vault.id).await.provider.0, vault.id.0);
  // So is an unknown destination environment.
  refused(
    "unknown environment",
    UpdateSecretMapping {
      environment: Some(EnvironmentId::from_u128(1)),
      ..update(&m_vault.id)
    },
    StatusCode::BAD_REQUEST,
  )
  .await;
  // An unknown mapping is a 404.
  refused(
    "unknown mapping",
    UpdateSecretMapping {
      path: Some(String::from("kv/app")),
      ..update(&SecretMappingId::from_u128(1))
    },
    StatusCode::NOT_FOUND,
  )
  .await;

  // ==== Cicada: one remote environment, in Map mode ====

  // A Cicada mapping serves a whole remote environment, named by
  // id or path: Path mode and `field` are refused, and the path is
  // one environment reference (trimmed of whitespace and `/`, each
  // segment an environment name as sent). Refused before anything
  // reaches the remote, at create too (which then verifies the
  // mapping against the remote).
  let cicada =
    provider("smu-cicada", SecretProviderKind::Cicada).await;
  let m_cicada = mapping(
    "smu-cicada-map",
    &cicada.id,
    SecretMappingMode::Map,
    "app/prod",
    None,
  )
  .await;
  let cicada_refusals = [
    (
      UpdateSecretMapping {
        mode: Some(SecretMappingMode::Path),
        ..update(&m_cicada.id)
      },
      "use Map mode",
    ),
    (
      UpdateSecretMapping {
        field: Some(String::from("x")),
        ..update(&m_cicada.id)
      },
      "'field' only applies",
    ),
    (
      UpdateSecretMapping {
        path: Some(String::from(" / ")),
        ..update(&m_cicada.id)
      },
      "must name a remote environment",
    ),
    (
      UpdateSecretMapping {
        path: Some(String::from("app//prod")),
        ..update(&m_cicada.id)
      },
      "Invalid environment name",
    ),
    (
      UpdateSecretMapping {
        path: Some(String::from("app/ prod")),
        ..update(&m_cicada.id)
      },
      "surrounding whitespace",
    ),
    (
      UpdateSecretMapping {
        path: Some(String::from("app+prod")),
        ..update(&m_cicada.id)
      },
      "Invalid environment name",
    ),
    (
      UpdateSecretMapping {
        path: Some(String::from("app/../prod")),
        ..update(&m_cicada.id)
      },
      "Invalid environment name",
    ),
  ];
  for (request, expected) in cicada_refusals {
    let err = resolve(request).await.expect_err(expected);
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{expected}");
    let message = format!("{:#}", err.error);
    assert!(message.contains(expected), "{expected}: {message}");
  }
  let unchanged = current(&m_cicada.id).await;
  assert_eq!(unchanged.path, "app/prod");
  assert_eq!(unchanged.mode, SecretMappingMode::Map);
  // Stored normalized.
  let updated = resolve(UpdateSecretMapping {
    path: Some(String::from(" /app/staging/ ")),
    ..update(&m_cicada.id)
  })
  .await
  .unwrap();
  assert_eq!(updated.path, "app/staging");
  // A stored path moving onto a Cicada provider is normalized too,
  // and a field it carries must go with the move.
  let vault_path = resolve(UpdateSecretMapping {
    path: Some(String::from("/kv/moved/")),
    field: Some(String::from("f")),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  assert_eq!(vault_path.path, "/kv/moved/");
  assert_eq!(vault_path.field.as_deref(), Some("f"));
  refused(
    "vault mapping with a field onto cicada",
    UpdateSecretMapping {
      provider: Some(cicada.id.clone()),
      ..update(&m_vault.id)
    },
    StatusCode::BAD_REQUEST,
  )
  .await;
  let moved = resolve(UpdateSecretMapping {
    provider: Some(cicada.id.clone()),
    field: Some(String::new()),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  assert_eq!(moved.provider.0, cicada.id.0);
  assert_eq!(moved.path, "kv/moved");
  assert!(moved.field.is_none());
  resolve(UpdateSecretMapping {
    provider: Some(vault.id.clone()),
    path: Some(String::from("kv/other")),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  // The create's refusals come before its remote verification.
  let mappings = sm::count_secret_mappings(None).await.unwrap();
  for (mode, path, field, expected) in [
    (SecretMappingMode::Path, "app/prod", None, "use Map mode"),
    (
      SecretMappingMode::Map,
      "app/prod",
      Some("x"),
      "'field' only applies",
    ),
    (
      SecretMappingMode::Map,
      "",
      None,
      "must name a remote environment",
    ),
    (
      SecretMappingMode::Map,
      "a/ b",
      None,
      "surrounding whitespace",
    ),
  ] {
    let err = cicada_client::api::write::CreateSecretMapping {
      name: String::from("smu-cicada-create"),
      environment: env.clone(),
      provider: cicada.id.clone(),
      position: None,
      mode: Some(mode),
      path: Some(String::from(path)),
      field: field.map(String::from),
    }
    .resolve(&write_args(admin.clone()))
    .await
    .expect_err(expected);
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{expected}");
    let message = format!("{:#}", err.error);
    assert!(message.contains(expected), "{expected}: {message}");
  }
  assert_eq!(
    sm::count_secret_mappings(None).await.unwrap(),
    mappings
  );
  sm::delete_secret_mapping(m_cicada.id.0.clone())
    .await
    .unwrap();
  for _ in 0..2 {
    sp::delete_secret_provider(cicada.id.0.clone())
      .await
      .unwrap();
  }

  // ==== admin only ====

  let err = UpdateSecretMapping {
    path: Some(String::from("kv/user")),
    ..update(&m_vault.id)
  }
  .resolve(&write_args(user.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert_eq!(current(&m_vault.id).await.path, "kv/other");

  for id in [&m_vault.id, &m_barbican_map.id, &m_barbican_path.id] {
    sm::delete_secret_mapping(id.0.clone()).await.unwrap();
  }
  for provider in [&vault.id, &barbican.id] {
    sp::delete_secret_provider(provider.0.clone())
      .await
      .unwrap();
    sp::delete_secret_provider(provider.0.clone())
      .await
      .unwrap();
  }
  sp::delete_secret_provider(archived.id.0.clone())
    .await
    .unwrap();
  purge_env(&env).await;
}
