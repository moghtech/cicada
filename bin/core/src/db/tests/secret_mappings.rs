use cicada_client::{
  api::write::UpdateSecretMapping,
  entities::{
    provider::{ProviderId, ProviderKind},
    secret_mapping::{
      SecretMappingId, SecretMappingMode, SecretMappingRecord,
    },
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::db::{
  query::{provider as sp, secret_mapping as sm},
  sql::new_id,
};

/// UpdateSecretMapping through the resolver: the kind / mode rules
/// (a Vault mapping needs a non-root path, a Barbican one takes no
/// field and needs a path in Map mode) apply to the merged values
/// — so an update cannot blank a path, flip a mode or swap the
/// provider kind into a config create would refuse — paths and
/// fields are trimmed, an empty field clears, the (merged)
/// provider must exist and be active, and the whole request is
/// admin only. A change of provider, mode or path is verified
/// against the remote store before it is stored, exactly as create
/// verifies (a Vault stand-in and a scripted remote Core here, the
/// Barbican provider unreachable); fields left null, or sent
/// unchanged, never reach the remote.
pub(super) async fn secret_mapping_update_suite() {
  use super::{
    cicada_mock::{MOCK_API_KEY, MOCK_API_SECRET, MockCore},
    vault_mock::MockVault,
  };

  let admin = user_client("smu-admin", true, Vec::new()).await;
  let user = user_client("smu-user", false, Vec::new()).await;
  let env = environment("smu-env").await;

  let vault_mock = MockVault::start().await;
  for location in ["kv/app", "kv/other", "kv/moved"] {
    vault_mock.put(location, serde_json::json!({ "A": "1" }));
  }
  let cicada_mock = MockCore::start().await;
  let credential_file = |name: &str, contents: &str| {
    let path = std::env::temp_dir()
      .join(format!("cicada-smu-{}-{name}", uuid::Uuid::new_v4()));
    std::fs::write(&path, contents).unwrap();
    path.to_string_lossy().to_string()
  };
  let vault_token = credential_file("vault", "smu-vault-token");
  let cicada_secret = credential_file("cicada", MOCK_API_SECRET);

  let provider =
    async |name: &str, kind, endpoint: Option<String>| {
      let (auth_endpoint, credential_id, token_path) = match kind {
        ProviderKind::Vault => (None, None, vault_token.clone()),
        ProviderKind::Barbican => (
          Some(String::from("https://keystone.smu.invalid:5000")),
          Some(String::from("smu-app-cred")),
          String::from("/run/secrets/smu"),
        ),
        ProviderKind::Cicada => (
          None,
          Some(String::from(MOCK_API_KEY)),
          cicada_secret.clone(),
        ),
        ProviderKind::OvhKms | ProviderKind::Git => {
          unreachable!("no secret provider of that kind")
        }
      };
      sp::create_provider(sp::CreateProviderQuery {
        kms_id: None,
        certificate_path: None,
        certificate_key_path: None,
        poll_interval_secs: 300,
        id: new_id(),
        name: String::from(name),
        kind,
        endpoint: endpoint
          .unwrap_or_else(|| format!("https://{name}.smu.invalid")),
        auth_endpoint,
        credential_id,
        token_path: Some(token_path),
        encryption_key: None,
        credential: None,
        cache_ttl_secs: 60,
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
      .unwrap()
    };
  let vault = provider(
    "smu-vault",
    ProviderKind::Vault,
    Some(vault_mock.endpoint()),
  )
  .await;
  let barbican =
    provider("smu-barbican", ProviderKind::Barbican, None).await;
  let archived =
    provider("smu-archived", ProviderKind::Vault, None).await;
  sp::delete_provider(archived.id.0.clone()).await.unwrap();

  let mapping = async |name: &str,
                       provider: &ProviderId,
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
  // Refused by the remote store's verification (the config rules
  // passed), with create's status and message.
  let unverified =
    async |label: &str, request: UpdateSecretMapping| {
      let err = resolve(request).await.expect_err(label);
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{label}");
      let message = format!("{:#}", err.error);
      assert!(
        message.contains("Secret mapping verification failed"),
        "{label}: {message}"
      );
      message
    };

  // ==== names: trimmed, not empty, length capped ====

  for name in [String::new(), String::from("   "), "n".repeat(256)] {
    refused(
      &format!("name {name:?}"),
      UpdateSecretMapping {
        name: Some(name.clone()),
        ..update(&m_vault.id)
      },
      StatusCode::BAD_REQUEST,
    )
    .await;
    // The create refuses them before it reaches the remote store.
    let err = cicada_client::api::write::CreateSecretMapping {
      name: name.clone(),
      environment: env.clone(),
      provider: vault.id.clone(),
      position: None,
      mode: None,
      path: Some(String::from("kv/app")),
      field: None,
    }
    .resolve(&write_args(admin.clone()))
    .await
    .expect_err("create");
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    let message = format!("{:#}", err.error);
    assert!(
      message.contains("Invalid secret mapping name"),
      "{name:?}: {message}"
    );
  }
  assert_eq!(current(&m_vault.id).await.name, "smu-vault-map");
  let renamed = resolve(UpdateSecretMapping {
    name: Some(String::from("  smu-vault-renamed \n")),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  assert_eq!(renamed.name, "smu-vault-renamed");
  let at_cap = "n".repeat(255);
  let renamed = resolve(UpdateSecretMapping {
    name: Some(at_cap.clone()),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  assert_eq!(renamed.name, at_cap);
  resolve(UpdateSecretMapping {
    name: Some(String::from("smu-vault-map")),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();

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
  // Map is refused, flipping it with a path passes the rules, and
  // is then verified against the remote store (unreachable here).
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
  unverified(
    "barbican path -> map with a path",
    UpdateSecretMapping {
      mode: Some(SecretMappingMode::Map),
      path: Some(String::from("now-a-map")),
      ..update(&m_barbican_path.id)
    },
  )
  .await;
  let unchanged = current(&m_barbican_path.id).await;
  assert_eq!(unchanged.mode, SecretMappingMode::Path);
  assert_eq!(unchanged.path, "");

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
  // ...unless the same update clears it: then the move is verified
  // against the new provider's store (unreachable here).
  unverified(
    "vault mapping onto barbican",
    UpdateSecretMapping {
      provider: Some(barbican.id.clone()),
      field: Some(String::new()),
      ..update(&m_vault.id)
    },
  )
  .await;
  let unchanged = current(&m_vault.id).await;
  assert_eq!(unchanged.provider.0, vault.id.0);
  assert_eq!(unchanged.field.as_deref(), Some("f"));
  // A Barbican Map mapping has no KV path rule, but moving it onto
  // Vault brings the rule back: a blank path is refused there.
  refused(
    "onto vault with a root path",
    UpdateSecretMapping {
      provider: Some(vault.id.clone()),
      path: Some(String::from("/")),
      ..update(&m_barbican_map.id)
    },
    StatusCode::BAD_REQUEST,
  )
  .await;
  assert_eq!(
    current(&m_barbican_map.id).await.provider.0,
    barbican.id.0
  );
  // Archived or unknown providers are refused (400, not 404: the
  // mapping exists, the reference is the mistake).
  for (label, provider) in [
    ("archived provider", archived.id.clone()),
    ("unknown provider", ProviderId::from_u128(1)),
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
  // A destination by path moves the mapping to that environment's
  // id.
  let env_moved = environment("smu-env-moved").await;
  let moved = resolve(UpdateSecretMapping {
    environment: Some(EnvironmentId(String::from("/smu-env-moved/"))),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  assert_eq!(moved.environment.0, env_moved.0);
  assert_eq!(current(&m_vault.id).await.environment.0, env_moved.0);
  refused(
    "unknown environment path",
    UpdateSecretMapping {
      environment: Some(EnvironmentId(String::from("smu-env-nope"))),
      ..update(&m_vault.id)
    },
    StatusCode::BAD_REQUEST,
  )
  .await;
  resolve(UpdateSecretMapping {
    environment: Some(env.clone()),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  purge_env(&env_moved).await;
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
  let cicada = provider(
    "smu-cicada",
    ProviderKind::Cicada,
    Some(cicada_mock.endpoint()),
  )
  .await;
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
  // So is a path normalizing to the stored one, as create stores it.
  let updated = resolve(UpdateSecretMapping {
    path: Some(String::from("/app/staging/")),
    ..update(&m_cicada.id)
  })
  .await
  .unwrap();
  assert_eq!(updated.path, "app/staging");
  assert_eq!(current(&m_cicada.id).await.path, "app/staging");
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
  let mappings =
    sm::count_secret_mappings(None, false).await.unwrap();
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
    sm::count_secret_mappings(None, false).await.unwrap(),
    mappings
  );
  sm::delete_secret_mapping(m_cicada.id.0.clone())
    .await
    .unwrap();
  for _ in 0..2 {
    sp::delete_provider(cicada.id.0.clone()).await.unwrap();
  }

  // ==== verification against the remote store ====

  // A location the store does not hold is refused as at create:
  // the same status and message, nothing stored.
  let message = unverified(
    "vault path the store does not hold",
    UpdateSecretMapping {
      path: Some(String::from("kv/missing")),
      ..update(&m_vault.id)
    },
  )
  .await;
  assert!(
    message.contains("Vault holds no KV secret at 'kv/missing'"),
    "{message}"
  );
  assert_eq!(current(&m_vault.id).await.path, "kv/other");
  let err = cicada_client::api::write::CreateSecretMapping {
    name: String::from("smu-vault-missing"),
    environment: env.clone(),
    provider: vault.id.clone(),
    position: None,
    mode: None,
    path: Some(String::from("kv/missing")),
    field: None,
  }
  .resolve(&write_args(admin.clone()))
  .await
  .expect_err("create at a location the store does not hold");
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert_eq!(format!("{:#}", err.error), message);
  // A mode change alone is verified too. Path mode proves the
  // credential (the store holds no secret at the path, which Path
  // mode does not read)...
  let path_mode = resolve(UpdateSecretMapping {
    mode: Some(SecretMappingMode::Path),
    path: Some(String::from("kv/missing")),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  assert_eq!(path_mode.mode, SecretMappingMode::Path);
  assert_eq!(path_mode.path, "kv/missing");
  // ...and back to Map mode reads the map there, which is not.
  unverified(
    "vault path -> map at a location the store does not hold",
    UpdateSecretMapping {
      mode: Some(SecretMappingMode::Map),
      ..update(&m_vault.id)
    },
  )
  .await;
  assert_eq!(
    current(&m_vault.id).await.mode,
    SecretMappingMode::Path
  );
  let restored = resolve(UpdateSecretMapping {
    mode: Some(SecretMappingMode::Map),
    path: Some(String::from("kv/other")),
    ..update(&m_vault.id)
  })
  .await
  .unwrap();
  assert_eq!(restored.mode, SecretMappingMode::Map);
  // Fields left null, or sent unchanged, never reach the remote:
  // the Barbican store is unreachable, yet all of these apply.
  let env_other = environment("smu-env-other").await;
  let unverified_fields = resolve(UpdateSecretMapping {
    name: Some(String::from("smu-barbican-renamed")),
    environment: Some(env_other.clone()),
    position: Some(5),
    provider: Some(barbican.id.clone()),
    mode: Some(SecretMappingMode::Map),
    path: Some(String::from(" app-map ")),
    field: Some(String::new()),
    ..update(&m_barbican_map.id)
  })
  .await
  .unwrap();
  assert_eq!(unverified_fields.name, "smu-barbican-renamed");
  assert_eq!(unverified_fields.environment.0, env_other.0);
  assert_eq!(unverified_fields.position, 5);
  assert_eq!(unverified_fields.path, "app-map");
  resolve(UpdateSecretMapping {
    environment: Some(env.clone()),
    ..update(&m_barbican_map.id)
  })
  .await
  .unwrap();
  // ==== checked again under the write ====

  // A move committing while a client's update waits for the row:
  // the client was checked on the mapping's old environment, never
  // on the new one, so its update is refused (409, nothing written),
  // like a delete in the same race.
  let scoped = query::policy::create_policy(CreatePolicy {
    name: String::from("smu-scoped"),
    enabled: true,
    groups: Some(vec![String::from("smu-scoped")]),
    roles: None,
    capabilities: Some(vec![Capability::MappingUpdate]),
    environments: scope(Some(vec![env.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let scoped_user = user_client(
    "smu-scoped",
    false,
    vec![String::from("smu-scoped")],
  )
  .await;
  let row = crate::db::sql::id_uuid(&m_vault.id).unwrap();
  let raced = async |change: &str,
                     value: uuid::Uuid,
                     client: &crate::auth::middleware::Client,
                     request: UpdateSecretMapping| {
    let mut holder = crate::db::pool().begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
      "UPDATE secret_mappings SET {change} = $2 WHERE id = $1"
    )))
    .bind(row)
    .bind(value)
    .execute(&mut *holder)
    .await
    .unwrap();
    let task = {
      let args = write_args(client.clone());
      tokio::spawn(async move { request.resolve(&args).await })
    };
    assert_blocked(
      &task,
      &[backend_pid(&mut holder).await],
      "the mapping update",
    )
    .await;
    holder.commit().await.unwrap();
    task.await.unwrap()
  };
  let err = raced(
    "environment_id",
    crate::db::sql::id_uuid(&env_other).unwrap(),
    &scoped_user,
    UpdateSecretMapping {
      name: Some(String::from("smu-raced")),
      ..update(&m_vault.id)
    },
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  let stored = current(&m_vault.id).await;
  assert_eq!(stored.environment.0, env_other.0);
  assert_eq!(stored.name, "smu-vault-map");
  // A provider change committing while an update verified against
  // the old provider waits: the path would land next to a provider
  // it was never verified with (409, nothing written).
  let err = raced(
    "provider_id",
    crate::db::sql::id_uuid(&barbican.id).unwrap(),
    &admin,
    UpdateSecretMapping {
      path: Some(String::from("kv/app")),
      ..update(&m_vault.id)
    },
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  let stored = current(&m_vault.id).await;
  assert_eq!(stored.provider.0, barbican.id.0);
  assert_eq!(stored.path, "kv/other");
  sqlx::query(
    "UPDATE secret_mappings
     SET environment_id = $2, provider_id = $3 WHERE id = $1",
  )
  .bind(row)
  .bind(crate::db::sql::id_uuid(&env).unwrap())
  .bind(crate::db::sql::id_uuid(&vault.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  // Uncontended, the scoped client's update applies.
  let renamed = UpdateSecretMapping {
    name: Some(String::from("smu-scoped-rename")),
    ..update(&m_vault.id)
  }
  .resolve(&write_args(scoped_user.clone()))
  .await
  .unwrap();
  assert_eq!(renamed.name, "smu-scoped-rename");
  query::policy::delete_policy(scoped.id).await.unwrap();
  purge_env(&env_other).await;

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
    sp::delete_provider(provider.0.clone()).await.unwrap();
    sp::delete_provider(provider.0.clone()).await.unwrap();
  }
  sp::delete_provider(archived.id.0.clone()).await.unwrap();
  purge_env(&env).await;
}

/// D-C12 (C5-6): ListSecrets lists the names an environment's own
/// secret mappings serve beside its stored secrets (`mapped`, no
/// id, the serving mapping named), read by the Vault API LIST's
/// rule (`served_names`: the names an env file cannot carry left
/// out), a stored secret outranking a mapped name it shares and the
/// lowest position serving a name two mappings hold. Mapped rows go
/// through `terms`, every sort and the page like stored ones. A
/// mapping that cannot be read fails nothing: the other rows are
/// listed and `unread_mappings` names it with the failure as the
/// Vault API reports it. `local_only` lists the stored secrets and
/// reads no mapping; a `secret:list` holder sees its environments'
/// mapped names alone; GetSecretInfo addresses no mapped name.
pub(super) async fn mapped_secret_list_suite() {
  use cicada_client::{
    api::{
      read::{GetSecretInfo, ListSecrets},
      write::CreatePolicy,
    },
    entities::{
      capability::Capability,
      secret::{SecretListItem, SecretSortBy},
    },
  };

  use super::vault_mock::MockVault;

  let admin = user_client("msl-admin", true, Vec::new()).await;
  let vault_mock = MockVault::start().await;
  vault_mock.put(
    "kv/msl-map",
    serde_json::json!({
      "MAPPED_A": "a",
      "SHARED": "mapped-shared",
      "DUP": "map-dup",
      "bad=name": "unrepresentable",
      "zeta": "z",
    }),
  );
  vault_mock
    .put("kv/msl-path/PATHED", serde_json::json!({ "value": "p" }));
  vault_mock
    .put("kv/msl-path/DUP", serde_json::json!({ "value": "d" }));
  vault_mock.put("kv/msl-other", serde_json::json!({ "OTHER": "o" }));
  let token = std::env::temp_dir()
    .join(format!("cicada-msl-{}-token", uuid::Uuid::new_v4()));
  std::fs::write(&token, "msl-vault-token").unwrap();
  let provider = async |name: &str, endpoint: String| {
    sp::create_provider(sp::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from(name),
      kind: ProviderKind::Vault,
      endpoint,
      auth_endpoint: None,
      credential_id: None,
      token_path: Some(token.to_string_lossy().to_string()),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 60,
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
    .unwrap()
  };
  let vault = provider("msl-vault", vault_mock.endpoint()).await;
  // Nothing listens there: every read of it fails at once.
  let down =
    provider("msl-down", String::from("http://127.0.0.1:1")).await;
  let env = environment("msl-env").await;
  let other = environment("msl-other").await;
  let mapping = async |name: &str,
                       environment: &EnvironmentId,
                       provider: &ProviderId,
                       position: i64,
                       mode,
                       path: &str| {
    sm::create_secret_mapping(sm::CreateSecretMappingQuery {
      id: new_id(),
      name: String::from(name),
      environment: crate::db::sql::id_uuid(environment).unwrap(),
      provider: crate::db::sql::id_uuid(provider).unwrap(),
      position,
      mode,
      path: String::from(path),
      field: None,
    })
    .await
    .unwrap()
  };
  let by_path = mapping(
    "msl-path",
    &env,
    &vault.id,
    1,
    SecretMappingMode::Path,
    "kv/msl-path",
  )
  .await;
  let by_map = mapping(
    "msl-map",
    &env,
    &vault.id,
    0,
    SecretMappingMode::Map,
    "kv/msl-map",
  )
  .await;
  let broken = mapping(
    "msl-broken",
    &env,
    &down.id,
    2,
    SecretMappingMode::Map,
    "kv/msl-map",
  )
  .await;
  mapping(
    "msl-other-map",
    &other,
    &vault.id,
    0,
    SecretMappingMode::Map,
    "kv/msl-other",
  )
  .await;
  for name in ["SHARED", "STORED_B"] {
    query::secret::create_secret_without_data(
      query::secret::CreateSecretQuery {
        checkpoint_retention: None,
        name: String::from(name),
        environment: env.clone(),
        description: String::new(),
      },
    )
    .await
    .unwrap();
  }

  let list = |environments: Vec<EnvironmentId>| ListSecrets {
    environments,
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    local_only: false,
  };
  let names = |secrets: &[SecretListItem]| {
    secrets
      .iter()
      .map(|secret| secret.name.clone())
      .collect::<Vec<_>>()
  };
  let reads = read_args(admin.clone());

  // The stored secrets and the mapped names, in one order.
  let listed = list(vec![env.clone()]).resolve(&reads).await.unwrap();
  assert_eq!(
    names(&listed.secrets),
    ["DUP", "MAPPED_A", "PATHED", "SHARED", "STORED_B", "zeta"]
  );
  let row = |name: &str| {
    listed
      .secrets
      .iter()
      .find(|secret| secret.name == name)
      .unwrap()
      .clone()
  };
  for (name, mapping) in [
    ("DUP", Some(&by_map)),
    ("MAPPED_A", Some(&by_map)),
    ("PATHED", Some(&by_path)),
    ("zeta", Some(&by_map)),
    ("SHARED", None),
    ("STORED_B", None),
  ] {
    let row = row(name);
    assert_eq!(row.mapped, mapping.is_some(), "{name}");
    assert_eq!(
      row.mapping.as_ref().map(|id| id.0.as_str()),
      mapping.map(|mapping| mapping.id.0.as_str()),
      "{name}: the lowest position holding it serves it"
    );
    assert_eq!(
      row.mapping_name.as_deref(),
      mapping.map(|mapping| mapping.name.as_str()),
      "{name}"
    );
    assert_eq!(row.id.0.is_empty(), mapping.is_some(), "{name}");
    assert_eq!(row.environment.0, env.0, "{name}");
    assert_eq!(row.environment_name, "msl-env", "{name}");
  }
  assert_eq!(row("PATHED").created_at, by_path.created_at);
  // The mapping that cannot be read fails nothing, and is named.
  assert_eq!(listed.unread_mappings.len(), 1);
  let unread = &listed.unread_mappings[0];
  assert_eq!(
    (
      unread.mapping.0.as_str(),
      unread.mapping_name.as_str(),
      unread.environment.0.as_str(),
      unread.environment_name.as_str(),
    ),
    (
      broken.id.0.as_str(),
      "msl-broken",
      env.0.as_str(),
      "msl-env"
    )
  );
  assert!(
    unread
      .error
      .starts_with("Secret mapping 'msl-broken' failed to enumerate"),
    "{}",
    unread.error
  );
  assert!(unread.status >= 400, "{}", unread.status);

  // Terms, the page and every sort take the mapped rows too.
  let filtered = ListSecrets {
    terms: vec![String::from("a")],
    ..list(vec![env.clone()])
  }
  .resolve(&reads)
  .await
  .unwrap();
  assert_eq!(
    names(&filtered.secrets),
    ["MAPPED_A", "PATHED", "SHARED", "zeta"]
  );
  let page = ListSecrets {
    limit: Some(2),
    page: Some(1),
    ..list(vec![env.clone()])
  }
  .resolve(&reads)
  .await
  .unwrap();
  assert_eq!(names(&page.secrets), ["PATHED", "SHARED"]);
  let descending = ListSecrets {
    sort_desc: Some(true),
    ..list(vec![env.clone()])
  }
  .resolve(&reads)
  .await
  .unwrap();
  assert_eq!(
    names(&descending.secrets),
    ["zeta", "STORED_B", "SHARED", "PATHED", "MAPPED_A", "DUP"]
  );
  for sort_by in [
    SecretSortBy::Environment,
    SecretSortBy::CreatedAt,
    SecretSortBy::UpdatedAt,
  ] {
    for sort_desc in [false, true] {
      let mut sorted = names(
        &ListSecrets {
          sort_by,
          sort_desc: Some(sort_desc),
          ..list(vec![env.clone()])
        }
        .resolve(&reads)
        .await
        .unwrap()
        .secrets,
      );
      sorted.sort();
      assert_eq!(
        sorted,
        ["DUP", "MAPPED_A", "PATHED", "SHARED", "STORED_B", "zeta"],
        "{sort_by:?} desc={sort_desc}"
      );
    }
  }

  // A request naming no environment (an admin's: every one) reads
  // the mappings of every active environment a mapping serves, the
  // other one's too. (Checked at the query: a listing of all would
  // read the other suites' mappings, which name hosts that are not
  // there.)
  let served = sm::mapped_environments(&[]).await.unwrap();
  assert!(served.iter().any(|id| id.0 == env.0));
  assert!(served.iter().any(|id| id.0 == other.0));
  let named = list(vec![env.clone(), other.clone()])
    .resolve(&reads)
    .await
    .unwrap();
  assert!(
    named
      .secrets
      .iter()
      .any(|secret| secret.name == "OTHER" && secret.mapped)
  );

  // `local_only`: the stored secrets, no mapping read.
  let local = ListSecrets {
    local_only: true,
    ..list(vec![env.clone()])
  }
  .resolve(&reads)
  .await
  .unwrap();
  assert_eq!(names(&local.secrets), ["SHARED", "STORED_B"]);
  assert!(local.unread_mappings.is_empty());

  // A `secret:list` holder on the one environment: its mapped names,
  // not the other's.
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("msl-listers"),
    enabled: true,
    groups: Some(vec![String::from("msl-listers")]),
    roles: None,
    capabilities: Some(vec![Capability::SecretList]),
    environments: scope(Some(vec![env.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: None,
    managed_groups: None,
  })
  .await
  .unwrap();
  let lister = user_client(
    "msl-lister",
    false,
    vec![String::from("msl-listers")],
  )
  .await;
  let theirs = list(Vec::new())
    .resolve(&read_args(lister.clone()))
    .await
    .unwrap();
  assert_eq!(
    names(&theirs.secrets),
    ["DUP", "MAPPED_A", "PATHED", "SHARED", "STORED_B", "zeta"]
  );
  assert_eq!(theirs.unread_mappings.len(), 1);

  // A mapped name has no id: GetSecretInfo addresses none.
  let err = GetSecretInfo {
    id: row("zeta").id.clone(),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  query::policy::delete_policy(policy.id).await.unwrap();
  purge_env(&env).await;
  purge_env(&other).await;
  let _ = std::fs::remove_file(&token);
}
