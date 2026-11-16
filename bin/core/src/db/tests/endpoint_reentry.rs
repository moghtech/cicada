//! The endpoint re-entry rule of the secret, key and filesystem
//! providers: an update moving an endpoint the credential is sent
//! to (`endpoint`, a Barbican provider's `auth_endpoint`) on a
//! provider holding a credential needs the credential again in the
//! same request (400 otherwise): an inline one, or an admin's
//! credential file paths. The decisive check runs on the row the
//! update's transaction locks, shown with a deterministic
//! interleaving at the end.

use cicada_client::{
  api::write::*,
  entities::provider::{ProviderId, ProviderKind},
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;
use secrecy::ExposeSecret as _;

use super::*;
use crate::db::{
  pool,
  query::{provider as fp, provider as kp, provider as sp},
  sql::{id_uuid, new_id},
};

/// The 400 of the rule, nothing else.
fn refused<T>(result: mogh_error::Result<T>, what: &str) {
  refused_with(
    result,
    what,
    "Changing the endpoint needs the credential again",
  );
}

/// The 400 of the Cicada providers' credential id rule: changing
/// `credential_id` (the remote api key, or the auth mode) needs the
/// credential again, like an endpoint move.
fn refused_credential_id<T>(
  result: mogh_error::Result<T>,
  what: &str,
) {
  refused_with(
    result,
    what,
    "Changing 'credential_id' (the remote api key, or the auth mode) \
    needs the credential again",
  );
}

fn refused_with<T>(
  result: mogh_error::Result<T>,
  what: &str,
  expected: &str,
) {
  match result {
    Ok(_) => panic!("{what} must be refused"),
    Err(e) => {
      assert_eq!(
        e.status,
        StatusCode::BAD_REQUEST,
        "{what}: {:#}",
        e.error
      );
      let message = format!("{:#}", e.error);
      assert!(message.contains(expected), "{what}: {message}");
    }
  }
}

/// A 400 that is not a re-entry rule's: the update passed the rules
/// and failed later, with `expected`.
fn failed_past_the_rules<T>(
  result: mogh_error::Result<T>,
  what: &str,
  expected: &str,
) {
  match result {
    Ok(_) => panic!("{what} must fail"),
    Err(e) => {
      let message = format!("{:#}", e.error);
      assert_eq!(
        e.status,
        StatusCode::BAD_REQUEST,
        "{what}: {message}"
      );
      assert!(
        !message.contains("needs the credential again"),
        "{what}: {message}"
      );
      assert!(message.contains(expected), "{what}: {message}");
    }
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
    credential: None,
    encryption_key: None,
    token_path: None,
    cache_ttl_secs: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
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
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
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
    credential_id: None,
    id: id.clone(),
    name: None,
    endpoint: None,
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    clear_credential: None,
    jwt_path: None,
  }
}

fn s(value: &str) -> Option<String> {
  Some(String::from(value))
}

/// A key provider row as the create would store it, without the
/// probe (a Vault provider when `kind` needs nothing else).
fn kp_query(
  name: &str,
  kind: ProviderKind,
  endpoint: &str,
) -> kp::CreateProviderQuery {
  kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from(name),
    kind,
    endpoint: String::from(endpoint),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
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
  }
}

/// The inline credential a key provider stores, decrypted.
async fn stored_parts(
  id: &ProviderId,
) -> (Option<String>, Option<String>) {
  let provider = kp::get_provider(&id.0).await.unwrap();
  let credential =
    crate::providers::resolve_key_credential(&provider)
      .await
      .unwrap()
      .expect("an inline credential");
  (
    credential.token.map(|t| t.expose_secret().to_string()),
    credential
      .certificate
      .map(|c| c.expose_secret().to_string()),
  )
}

pub(super) async fn endpoint_reentry_suite() {
  // A manager holds every capability, and none of the root powers
  // (paths on the Core host among them): root's are an admin's.
  let admin_user = manager_client("er-admin").await;
  let admin = write_args(admin_user.clone());
  let root = write_args(admin_client("er-root").await);
  // Inline credentials are encrypted under it.
  let key = seeded_memory_key("er-key", 141).await;

  // ==== SECRET PROVIDERS ====
  let vault = sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("er-sp-vault"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.er.invalid"),
    auth_endpoint: None,
    credential_id: None,
    token_path: s("/run/secrets/er-sp"),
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
  .unwrap();
  // The same endpoint (normalized: whitespace) needs nothing.
  UpdateProvider {
    endpoint: s(" https://vault.er.invalid "),
    name: s("er-sp-vault-renamed"),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  // A manager: nothing, a blank credential, or the unchanged
  // token file (all a manager may send) is not a re-entry.
  for (update, what) in [
    (update_sp(&vault.id), "nothing"),
    (
      UpdateProvider {
        credential: s(""),
        ..update_sp(&vault.id)
      },
      "a blank credential",
    ),
    (
      UpdateProvider {
        token_path: s("/run/secrets/er-sp"),
        ..update_sp(&vault.id)
      },
      "the unchanged token file",
    ),
  ] {
    refused(
      UpdateProvider {
        endpoint: s("https://attacker.er.invalid"),
        ..update
      }
      .resolve(&admin)
      .await,
      &format!("secret provider endpoint with {what}"),
    );
  }
  // An admin sending nothing is refused too.
  refused(
    UpdateProvider {
      endpoint: s("https://attacker.er.invalid"),
      ..update_sp(&vault.id)
    }
    .resolve(&root)
    .await,
    "secret provider endpoint, admin with nothing",
  );
  assert_eq!(
    sp::get_provider(&vault.id.0).await.unwrap().endpoint,
    "https://vault.er.invalid"
  );
  // An admin re-sending the token file.
  let moved = UpdateProvider {
    endpoint: s("https://vault-2.er.invalid"),
    token_path: s("/run/secrets/er-sp"),
    ..update_sp(&vault.id)
  }
  .resolve(&root)
  .await
  .unwrap();
  assert_eq!(moved.endpoint, "https://vault-2.er.invalid");
  assert_eq!(moved.token_path.as_deref(), Some("/run/secrets/er-sp"));
  // A manager entering the credential inline.
  let inline = UpdateProvider {
    endpoint: s("https://vault-3.er.invalid"),
    credential: s("er-sp-token"),
    encryption_key: Some(key.id.clone()),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(inline.endpoint, "https://vault-3.er.invalid");
  assert!(inline.credential_set);
  assert!(inline.token_path.is_none());
  // Holding the inline credential now.
  refused(
    UpdateProvider {
      endpoint: s("https://vault-4.er.invalid"),
      ..update_sp(&vault.id)
    }
    .resolve(&admin)
    .await,
    "secret provider endpoint off an inline credential",
  );

  // Barbican: the Keystone auth endpoint counts like the endpoint.
  let barbican = sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("er-sp-barbican"),
    kind: ProviderKind::Barbican,
    endpoint: String::from("https://barbican.er.invalid"),
    auth_endpoint: s("https://keystone.er.invalid"),
    credential_id: s("er-app-credential"),
    token_path: s("/run/secrets/er-barbican"),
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
  .unwrap();
  for (endpoint, auth_endpoint) in [
    (s("https://barbican-attacker.er.invalid"), None),
    (None, s("https://keystone-attacker.er.invalid")),
  ] {
    for args in [&admin, &root] {
      refused(
        UpdateProvider {
          endpoint: endpoint.clone(),
          auth_endpoint: auth_endpoint.clone(),
          ..update_sp(&barbican.id)
        }
        .resolve(args)
        .await,
        "barbican secret provider endpoint / auth endpoint",
      );
    }
  }
  UpdateProvider {
    auth_endpoint: s("https://keystone.er.invalid "),
    ..update_sp(&barbican.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  UpdateProvider {
    auth_endpoint: s("https://keystone-2.er.invalid"),
    token_path: s("/run/secrets/er-barbican"),
    ..update_sp(&barbican.id)
  }
  .resolve(&root)
  .await
  .unwrap();
  let barbican_inline = UpdateProvider {
    auth_endpoint: s("https://keystone-3.er.invalid"),
    credential: s("er-app-credential-secret"),
    encryption_key: Some(key.id.clone()),
    ..update_sp(&barbican.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    barbican_inline.auth_endpoint.as_deref(),
    Some("https://keystone-3.er.invalid")
  );

  // ==== KEY PROVIDERS ====
  let vault_kp = kp::create_provider(kp::CreateProviderQuery {
    token_path: s("/run/secrets/er-kp"),
    ..kp_query(
      "er-kp-vault",
      ProviderKind::Vault,
      "https://kms.er.invalid",
    )
  })
  .await
  .unwrap();
  UpdateProvider {
    endpoint: s("https://kms.er.invalid\n"),
    ..update_kp(&vault_kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  for update in [
    update_kp(&vault_kp.id),
    UpdateProvider {
      token_path: s("/run/secrets/er-kp"),
      ..update_kp(&vault_kp.id)
    },
  ] {
    refused(
      UpdateProvider {
        endpoint: s("https://kms-attacker.er.invalid"),
        ..update
      }
      .resolve(&admin)
      .await,
      "key provider endpoint, manager",
    );
  }
  UpdateProvider {
    endpoint: s("https://kms-2.er.invalid"),
    token_path: s("/run/secrets/er-kp"),
    ..update_kp(&vault_kp.id)
  }
  .resolve(&root)
  .await
  .unwrap();
  let inline = UpdateProvider {
    endpoint: s("https://kms-3.er.invalid"),
    credential: s("er-kp-token"),
    encryption_key: Some(key.id.clone()),
    ..update_kp(&vault_kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(inline.credential_set);
  assert!(inline.token_path.is_none());
  assert_eq!(
    stored_parts(&vault_kp.id).await.0.as_deref(),
    Some("er-kp-token")
  );

  // Barbican: the auth endpoint too.
  let barbican_kp = kp::create_provider(kp::CreateProviderQuery {
    auth_endpoint: s("https://keystone-kms.er.invalid"),
    credential_id: s("er-kms-app-credential"),
    token_path: s("/run/secrets/er-kms-barbican"),
    ..kp_query(
      "er-kp-barbican",
      ProviderKind::Barbican,
      "https://barbican-kms.er.invalid",
    )
  })
  .await
  .unwrap();
  for args in [&admin, &root] {
    refused(
      UpdateProvider {
        auth_endpoint: s("https://keystone-attacker.er.invalid"),
        ..update_kp(&barbican_kp.id)
      }
      .resolve(args)
      .await,
      "barbican key provider auth endpoint",
    );
  }
  refused(
    UpdateProvider {
      auth_endpoint: s("https://keystone-attacker.er.invalid"),
      token_path: s("/run/secrets/er-kms-barbican"),
      ..update_kp(&barbican_kp.id)
    }
    .resolve(&admin)
    .await,
    "barbican key provider auth endpoint, unchanged file",
  );
  UpdateProvider {
    auth_endpoint: s(" https://keystone-kms.er.invalid"),
    ..update_kp(&barbican_kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  UpdateProvider {
    auth_endpoint: s("https://keystone-kms-2.er.invalid"),
    token_path: s("/run/secrets/er-kms-barbican"),
    ..update_kp(&barbican_kp.id)
  }
  .resolve(&root)
  .await
  .unwrap();
  let barbican_kp_inline = UpdateProvider {
    auth_endpoint: s("https://keystone-kms-3.er.invalid"),
    credential: s("er-kms-app-credential-secret"),
    encryption_key: Some(key.id.clone()),
    ..update_kp(&barbican_kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    barbican_kp_inline.auth_endpoint.as_deref(),
    Some("https://keystone-kms-3.er.invalid")
  );

  // OvhKms on credential files: an admin re-enters with every
  // stored path, each re-sent or cleared.
  let ovh_files = kp::create_provider(kp::CreateProviderQuery {
    kms_id: s("er-kms"),
    token_path: s("/run/secrets/er-ovh-token"),
    certificate_path: s("/run/secrets/er-ovh.pem"),
    certificate_key_path: s("/run/secrets/er-ovh.key"),
    ..kp_query(
      "er-kp-ovh-files",
      ProviderKind::OvhKms,
      "https://ovh.er.invalid",
    )
  })
  .await
  .unwrap();
  let all_paths = UpdateProvider {
    token_path: s("/run/secrets/er-ovh-token"),
    certificate_path: s("/run/secrets/er-ovh.pem"),
    certificate_key_path: s("/run/secrets/er-ovh.key"),
    ..update_kp(&ovh_files.id)
  };
  for (update, what) in [
    (
      UpdateProvider {
        token_path: s("/run/secrets/er-ovh-token"),
        ..update_kp(&ovh_files.id)
      },
      "the token file alone (the certificate files would go along)",
    ),
    (
      UpdateProvider {
        certificate_key_path: None,
        ..all_paths.clone()
      },
      "all but the certificate key file",
    ),
  ] {
    refused(
      UpdateProvider {
        endpoint: s("https://ovh-2.er.invalid"),
        ..update
      }
      .resolve(&root)
      .await,
      &format!("OvhKms endpoint, admin with {what}"),
    );
  }
  refused(
    UpdateProvider {
      endpoint: s("https://ovh-2.er.invalid"),
      ..all_paths.clone()
    }
    .resolve(&admin)
    .await,
    "OvhKms endpoint, manager with every unchanged file",
  );
  UpdateProvider {
    endpoint: s("https://ovh-2.er.invalid"),
    ..all_paths.clone()
  }
  .resolve(&root)
  .await
  .unwrap();
  // Cleared paths count as covered: nothing of them is left.
  let token_only = UpdateProvider {
    endpoint: s("https://ovh-3.er.invalid"),
    token_path: s("/run/secrets/er-ovh-token"),
    certificate_path: s(""),
    certificate_key_path: s(""),
    ..update_kp(&ovh_files.id)
  }
  .resolve(&root)
  .await
  .unwrap();
  assert!(token_only.certificate_path.is_none());
  assert!(token_only.certificate_key_path.is_none());

  // OvhKms inline: partial parts.
  let ovh = kp::create_provider(kp::CreateProviderQuery {
    kms_id: s("er-kms-2"),
    token_path: s("/run/secrets/er-ovh-2"),
    ..kp_query(
      "er-kp-ovh",
      ProviderKind::OvhKms,
      "https://ovh-inline.er.invalid",
    )
  })
  .await
  .unwrap();
  let certificate =
    "-----BEGIN CERTIFICATE-----\ner\n-----END CERTIFICATE-----";
  let private_key =
    "-----BEGIN PRIVATE KEY-----\ner\n-----END PRIVATE KEY-----";
  let both = format!("{certificate}\n{private_key}");
  UpdateProvider {
    credential: s("er-ovh-token"),
    certificate: s(certificate),
    certificate_key: s(private_key),
    encryption_key: Some(key.id.clone()),
    ..update_kp(&ovh.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  // No endpoint move: a token alone merges with the stored
  // certificate.
  UpdateProvider {
    credential: s("er-ovh-token-2"),
    ..update_kp(&ovh.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    stored_parts(&ovh.id).await,
    (s("er-ovh-token-2"), Some(both.clone()))
  );
  // An endpoint move without an inline part: clearing the token
  // leaves only the stored certificate, which must not go along.
  refused(
    UpdateProvider {
      endpoint: s("https://ovh-inline-attacker.er.invalid"),
      credential: s(""),
      ..update_kp(&ovh.id)
    }
    .resolve(&admin)
    .await,
    "OvhKms endpoint, a cleared token only",
  );
  // A token alone with the endpoint move: complete on its own, and
  // the stored certificate is not merged in (it would reach the
  // new endpoint).
  let moved = UpdateProvider {
    endpoint: s("https://ovh-inline-2.er.invalid"),
    credential: s("er-ovh-token-3"),
    ..update_kp(&ovh.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(moved.endpoint, "https://ovh-inline-2.er.invalid");
  assert_eq!(
    stored_parts(&ovh.id).await,
    (s("er-ovh-token-3"), None)
  );
  // The certificate alone: the stored token is not merged in
  // either.
  UpdateProvider {
    endpoint: s("https://ovh-inline-3.er.invalid"),
    certificate: s(&both),
    ..update_kp(&ovh.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(stored_parts(&ovh.id).await, (None, Some(both.clone())));
  // The shape Terraform sends: exactly the configured parts, `""`
  // for the one the config lacks.
  UpdateProvider {
    endpoint: s("https://ovh-inline-4.er.invalid"),
    credential: s("er-ovh-token-4"),
    certificate: s(""),
    ..update_kp(&ovh.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    stored_parts(&ovh.id).await,
    (s("er-ovh-token-4"), None)
  );

  // ==== FILESYSTEM PROVIDERS ====
  let fp_query =
    |name: &str, endpoint: &str| fp::CreateProviderQuery {
      auth_endpoint: None,
      kms_id: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      certificate_path: None,
      certificate_key_path: None,
      cache_ttl_secs: 120,
      credential_id: None,
      id: new_id(),
      name: String::from(name),
      kind: ProviderKind::Git,
      endpoint: String::from(endpoint),
      poll_interval_secs: 0,
      token_path: None,
      encryption_key: None,
      credential: None,
      jwt_path: None,
    };
  // Public repositories: no credential, the endpoint moves freely.
  let public = fp::create_provider(fp_query(
    "er-fp-public",
    "https://git-public.er.invalid",
  ))
  .await
  .unwrap();
  let moved = UpdateProvider {
    endpoint: s("https://git-public-2.er.invalid"),
    ..update_fp(&public.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(moved.endpoint, "https://git-public-2.er.invalid");

  let git = fp::create_provider(fp::CreateProviderQuery {
    token_path: s("/run/secrets/er-git"),
    ..fp_query("er-fp-git", "https://git.er.invalid")
  })
  .await
  .unwrap();
  // The same endpoint (normalized: whitespace, trailing slash).
  UpdateProvider {
    endpoint: s(" https://git.er.invalid/ "),
    ..update_fp(&git.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  for update in [
    update_fp(&git.id),
    UpdateProvider {
      token_path: s("/run/secrets/er-git"),
      ..update_fp(&git.id)
    },
  ] {
    refused(
      UpdateProvider {
        endpoint: s("https://git-attacker.er.invalid"),
        ..update
      }
      .resolve(&admin)
      .await,
      "filesystem provider endpoint, manager",
    );
  }
  refused(
    UpdateProvider {
      endpoint: s("https://git-attacker.er.invalid"),
      ..update_fp(&git.id)
    }
    .resolve(&root)
    .await,
    "filesystem provider endpoint, admin with nothing",
  );
  UpdateProvider {
    endpoint: s("https://git-2.er.invalid"),
    token_path: s("/run/secrets/er-git"),
    ..update_fp(&git.id)
  }
  .resolve(&root)
  .await
  .unwrap();
  let inline = UpdateProvider {
    endpoint: s("https://git-3.er.invalid"),
    credential: s("er-git-token"),
    encryption_key: Some(key.id.clone()),
    ..update_fp(&git.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(inline.credential_set);
  assert!(inline.token_path.is_none());
  refused(
    UpdateProvider {
      endpoint: s("https://git-4.er.invalid"),
      ..update_fp(&git.id)
    }
    .resolve(&admin)
    .await,
    "filesystem provider endpoint off an inline credential",
  );
  // Dropping the credential with the move: nothing stored reaches
  // the new endpoint.
  let public_again = UpdateProvider {
    endpoint: s("https://git-4.er.invalid"),
    clear_credential: Some(true),
    ..update_fp(&git.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(public_again.endpoint, "https://git-4.er.invalid");
  assert!(!public_again.credential_set);

  // ==== DECIDED ON THE LOCKED ROW ====

  // A credential stored while the move waits for the row: the
  // early read saw none, the locked row has one (400, nothing
  // moved).
  let racing = fp::create_provider(fp_query(
    "er-fp-race",
    "https://git-race.er.invalid",
  ))
  .await
  .unwrap();
  let racing_uuid = id_uuid(&racing.id).unwrap();
  let mut holder = pool().begin().await.unwrap();
  sqlx::query("SELECT id FROM providers WHERE id = $1 FOR UPDATE")
    .bind(racing_uuid)
    .execute(&mut *holder)
    .await
    .unwrap();
  sqlx::query("UPDATE providers SET token_path = $2 WHERE id = $1")
    .bind(racing_uuid)
    .bind("/run/secrets/er-git-race")
    .execute(&mut *holder)
    .await
    .unwrap();
  let task = {
    let args = write_args(admin_user.clone());
    let update = UpdateProvider {
      endpoint: s("https://git-race-attacker.er.invalid"),
      ..update_fp(&racing.id)
    };
    tokio::spawn(async move { update.resolve(&args).await })
  };
  assert_blocked(
    &task,
    &[backend_pid(&mut holder).await],
    "the filesystem provider move",
  )
  .await;
  holder.commit().await.unwrap();
  refused(task.await.unwrap(), "a move racing a stored credential");
  assert_eq!(
    fp::get_provider(&racing.id.0).await.unwrap().endpoint,
    "https://git-race.er.invalid"
  );

  // The host path gate the same way: a manager re-sending the
  // token file it read, while an admin's change to another one
  // waits to commit, would point Core back at the old file. The
  // locked row's connection differs from the one the request read:
  // 409, retry (and the retry, re-sending the new file, passes the
  // gate; re-sending the old one is a path change, 403).
  let mut holder = pool().begin().await.unwrap();
  sqlx::query("SELECT id FROM providers WHERE id = $1 FOR UPDATE")
    .bind(racing_uuid)
    .execute(&mut *holder)
    .await
    .unwrap();
  sqlx::query("UPDATE providers SET token_path = $2 WHERE id = $1")
    .bind(racing_uuid)
    .bind("/run/secrets/er-git-race-2")
    .execute(&mut *holder)
    .await
    .unwrap();
  let task = {
    let args = write_args(admin_user.clone());
    let update = UpdateProvider {
      token_path: s("/run/secrets/er-git-race"),
      ..update_fp(&racing.id)
    };
    tokio::spawn(async move { update.resolve(&args).await })
  };
  assert_blocked(
    &task,
    &[backend_pid(&mut holder).await],
    "the token file re-send",
  )
  .await;
  holder.commit().await.unwrap();
  let err = task.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  assert_eq!(
    fp::get_provider(&racing.id.0)
      .await
      .unwrap()
      .token_path
      .as_deref(),
    Some("/run/secrets/er-git-race-2")
  );

  // An endpoint moved while an OvhKms update merging the stored
  // certificate waits for the row: the merged parts would reach the
  // new endpoint (409, nothing stored).
  let ovh_uuid = id_uuid(&ovh.id).unwrap();
  let current = kp::get_provider(&ovh.id.0).await.unwrap().endpoint;
  let mut holder = pool().begin().await.unwrap();
  sqlx::query("SELECT id FROM providers WHERE id = $1 FOR UPDATE")
    .bind(ovh_uuid)
    .execute(&mut *holder)
    .await
    .unwrap();
  sqlx::query("UPDATE providers SET endpoint = $2 WHERE id = $1")
    .bind(ovh_uuid)
    .bind("https://ovh-inline-5.er.invalid")
    .execute(&mut *holder)
    .await
    .unwrap();
  let task = {
    let args = write_args(admin_user.clone());
    let update = UpdateProvider {
      // The endpoint it read: no move, so the certificate merges.
      endpoint: Some(current),
      credential: s("er-ovh-token-5"),
      ..update_kp(&ovh.id)
    };
    tokio::spawn(async move { update.resolve(&args).await })
  };
  assert_blocked(
    &task,
    &[backend_pid(&mut holder).await],
    "the OvhKms token update",
  )
  .await;
  holder.commit().await.unwrap();
  let err = task.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  assert_eq!(
    stored_parts(&ovh.id).await,
    (s("er-ovh-token-4"), None)
  );

  // An endpoint moved while an update entering a FRESH full
  // credential (nothing merged in) waits for the row: the
  // credential would reach an endpoint its author never saw
  // (409, nothing stored).
  let mut holder = pool().begin().await.unwrap();
  sqlx::query("SELECT id FROM providers WHERE id = $1 FOR UPDATE")
    .bind(ovh_uuid)
    .execute(&mut *holder)
    .await
    .unwrap();
  sqlx::query("UPDATE providers SET endpoint = $2 WHERE id = $1")
    .bind(ovh_uuid)
    .bind("https://ovh-inline-6.er.invalid")
    .execute(&mut *holder)
    .await
    .unwrap();
  let task = {
    let args = write_args(admin_user.clone());
    let update = UpdateProvider {
      credential: s("er-ovh-token-6"),
      certificate: s("er-ovh-cert-6"),
      ..update_kp(&ovh.id)
    };
    tokio::spawn(async move { update.resolve(&args).await })
  };
  assert_blocked(
    &task,
    &[backend_pid(&mut holder).await],
    "the fresh credential update",
  )
  .await;
  holder.commit().await.unwrap();
  let err = task.await.unwrap().unwrap_err();
  let message = format!("{:#}", err.error);
  assert_eq!(err.status, StatusCode::CONFLICT, "{message}");
  assert!(
    message.contains("endpoint changed concurrently"),
    "{message}"
  );
  assert_eq!(
    stored_parts(&ovh.id).await,
    (s("er-ovh-token-4"), None)
  );

  cicada_reentry(&admin, &root, &key.id).await;

  // ==== CLEANUP ====
  for _ in 0..2 {
    for id in [&vault.id, &barbican.id] {
      sp::delete_provider(id.0.clone()).await.unwrap();
    }
    for id in [&vault_kp.id, &barbican_kp.id, &ovh_files.id, &ovh.id]
    {
      kp::delete_provider(id.0.clone()).await.unwrap();
    }
    for id in [&public.id, &git.id, &racing.id] {
      fp::delete_provider(id.0.clone()).await.unwrap();
    }
  }
}

/// A file under the system temp dir holding `contents`, removed by
/// the caller: a credential file (`token_path`) the handlers read.
fn credential_file(name: &str, contents: &str) -> String {
  let path = std::env::temp_dir()
    .join(format!("cicada-er-{}-{name}", uuid::Uuid::new_v4()));
  std::fs::write(&path, contents).unwrap();
  path.to_string_lossy().to_string()
}

/// The Cicada providers (another Cicada Core), whose auth mode and
/// remote api key follow `credential_id`: changing it (set,
/// changed, or cleared with "") needs the credential again in the
/// same request, as the endpoint does, and the credential must fit
/// the resulting mode (a local parse). Past the rules, a changed
/// connection stores unverified like every kind's, and TestProvider
/// proves it against the remote: a scripted remote Core here
/// ([MockCore]).
async fn cicada_reentry(
  admin: &crate::api::write::WriteArgs,
  root: &crate::api::write::WriteArgs,
  key: &cicada_client::entities::encryption_key::EncryptionKeyId,
) {
  use super::cicada_mock::{MOCK_API_KEY, MOCK_API_SECRET, MockCore};

  let mock = MockCore::start().await;
  mock.add_api_key("K_er_b_K", "S_er_b_S");
  let signing =
    mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Signature)
      .unwrap();
  let secret_file = credential_file("secret", MOCK_API_SECRET);
  let signing_file =
    credential_file("signing", &signing.private.as_pem());

  // ==== SECRET PROVIDERS ====
  let cicada = sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("er-sp-cicada"),
    kind: ProviderKind::Cicada,
    endpoint: mock.endpoint(),
    auth_endpoint: None,
    credential_id: s(MOCK_API_KEY),
    token_path: Some(secret_file.clone()),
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
  .unwrap();
  let stored = async || sp::get_provider(&cicada.id.0).await.unwrap();
  // Another key, the auth mode switched (from a manager, and
  // from an admin sending nothing), or the stored token file
  // re-sent by a manager: none enters the credential.
  for (update, args, what) in [
    (
      UpdateProvider {
        credential_id: s("K_er_other_K"),
        ..update_sp(&cicada.id)
      },
      admin,
      "another remote api key",
    ),
    (
      UpdateProvider {
        credential_id: s(""),
        ..update_sp(&cicada.id)
      },
      admin,
      "signing key mode",
    ),
    (
      UpdateProvider {
        credential_id: s(""),
        ..update_sp(&cicada.id)
      },
      root,
      "signing key mode, admin with nothing",
    ),
    (
      UpdateProvider {
        credential_id: s(""),
        token_path: Some(secret_file.clone()),
        ..update_sp(&cicada.id)
      },
      admin,
      "signing key mode with the unchanged token file",
    ),
  ] {
    refused_credential_id(update.resolve(args).await, what);
  }
  // The endpoint keeps its own rule.
  refused(
    UpdateProvider {
      endpoint: s("https://cicada-attacker.er.invalid"),
      ..update_sp(&cicada.id)
    }
    .resolve(admin)
    .await,
    "cicada secret provider endpoint",
  );
  // The unchanged key id is no change.
  UpdateProvider {
    credential_id: s(&format!(" {MOCK_API_KEY} ")),
    ..update_sp(&cicada.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert_eq!(
    stored().await.credential_id.as_deref(),
    Some(MOCK_API_KEY)
  );
  // A credential of the other mode is refused before the remote is
  // asked (and never echoed).
  let wrong_mode = UpdateProvider {
    credential_id: s("K_er_b_K"),
    credential: Some(signing.private.as_str().to_string()),
    encryption_key: Some(key.clone()),
    ..update_sp(&cicada.id)
  }
  .resolve(admin)
  .await
  .expect_err("a signing key is no api secret");
  assert_eq!(wrong_mode.status, StatusCode::BAD_REQUEST);
  let message = format!("{:#}", wrong_mode.error);
  assert!(message.contains("Invalid Cicada credential"), "{message}");
  assert!(!message.contains(signing.private.as_str()), "{message}");
  let mints = mock.seen_at("/write/CreateApiToken").len();
  // Re-entered: stored without asking the remote (the remote may be
  // down; the update is how it is repaired), a wrong secret
  // included...
  let wrong = UpdateProvider {
    credential_id: s("K_er_b_K"),
    credential: s("S_er_wrong_S"),
    encryption_key: Some(key.clone()),
    ..update_sp(&cicada.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert_eq!(wrong.credential_id.as_deref(), Some("K_er_b_K"));
  assert_eq!(
    mock.seen_at("/write/CreateApiToken").len(),
    mints,
    "stored without asking the remote"
  );
  // ...which Test surfaces (the remote refuses the mint)...
  failed_past_the_rules(
    TestProvider {
      id: cicada.id.clone(),
    }
    .resolve(admin)
    .await,
    "testing the wrong secret",
    "refused the api key",
  );
  assert_eq!(mock.seen_at("/write/CreateApiToken").len(), mints + 1);
  // ...and the right one repairs it.
  let rotated = UpdateProvider {
    credential_id: s("K_er_b_K"),
    credential: s(" S_er_b_S "),
    encryption_key: Some(key.clone()),
    ..update_sp(&cicada.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert_eq!(rotated.credential_id.as_deref(), Some("K_er_b_K"));
  assert!(rotated.credential_set);
  assert!(rotated.token_path.is_none());
  assert_eq!(stored_credential(&cicada.id).await, "S_er_b_S");
  // Test now passes, minting with the stored pair.
  TestProvider {
    id: cicada.id.clone(),
  }
  .resolve(admin)
  .await
  .unwrap();
  let mint = mock.seen_at("/write/CreateApiToken").pop().unwrap();
  assert_eq!(mint.header("x-api-key"), Some("K_er_b_K"));
  assert_eq!(mint.header("x-api-secret"), Some("S_er_b_S"));
  // An admin switching to signing key mode with a key file.
  let switched = UpdateProvider {
    credential_id: s(""),
    token_path: Some(signing_file.clone()),
    ..update_sp(&cicada.id)
  }
  .resolve(root)
  .await
  .unwrap();
  assert!(switched.credential_id.is_none());
  assert_eq!(
    switched.token_path.as_deref(),
    Some(signing_file.as_str())
  );
  assert!(!switched.credential_set);
  // Test proves the stored connection with the key file's key.
  TestProvider {
    id: cicada.id.clone(),
  }
  .resolve(root)
  .await
  .unwrap();
  assert_eq!(
    mock
      .seen_at("/read/GetCoreInfo")
      .pop()
      .unwrap()
      .signer
      .as_deref(),
    Some(signing.public.as_str()),
    "verified with the signing key"
  );
  // Back to api key mode, then signing key mode inline: a PEM paste
  // is stored canonical (base64 pkcs8 der).
  UpdateProvider {
    credential_id: s("K_er_b_K"),
    credential: s("S_er_b_S"),
    encryption_key: Some(key.clone()),
    ..update_sp(&cicada.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  let inline = UpdateProvider {
    credential_id: s(""),
    credential: Some(signing.private.as_pem()),
    encryption_key: Some(key.clone()),
    ..update_sp(&cicada.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert!(inline.credential_id.is_none());
  assert_eq!(
    stored_credential(&cicada.id).await,
    signing.private.as_str()
  );
  // An endpoint that is this Core itself stores like any other
  // (create still refuses it; at runtime the identity check and
  // the hop guard own loops, as they own the Vault kind's), and
  // Test says what is wrong.
  let this_core = MockCore::start().await;
  this_core.set_id(crate::config::core_id());
  UpdateProvider {
    endpoint: Some(this_core.endpoint()),
    credential: Some(signing.private.as_str().to_string()),
    encryption_key: Some(key.clone()),
    ..update_sp(&cicada.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert_eq!(stored().await.endpoint, this_core.endpoint());
  failed_past_the_rules(
    TestProvider {
      id: cicada.id.clone(),
    }
    .resolve(admin)
    .await,
    "testing an endpoint that is this Core",
    "this Cicada Core itself",
  );
  // Repaired back to the remote (the endpoint rule: the credential
  // travels with the move), and Test verifies the stored
  // connection.
  UpdateProvider {
    endpoint: Some(mock.endpoint()),
    credential: Some(signing.private.as_str().to_string()),
    encryption_key: Some(key.clone()),
    ..update_sp(&cicada.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert_eq!(stored().await.endpoint, mock.endpoint());
  TestProvider {
    id: cicada.id.clone(),
  }
  .resolve(admin)
  .await
  .unwrap();
  // Decided on the locked row: a credential validated for the auth
  // mode of the early read (signing key mode) while an update
  // switching the mode commits first is refused (409), and nothing
  // is stored.
  let cicada_uuid = id_uuid(&cicada.id).unwrap();
  let mut holder = pool().begin().await.unwrap();
  sqlx::query("SELECT id FROM providers WHERE id = $1 FOR UPDATE")
    .bind(cicada_uuid)
    .execute(&mut *holder)
    .await
    .unwrap();
  sqlx::query(
    "UPDATE providers SET config = config \
      || jsonb_build_object('credential_id', $2::text) WHERE id = $1",
  )
  .bind(cicada_uuid)
  .bind(MOCK_API_KEY)
  .execute(&mut *holder)
  .await
  .unwrap();
  let other =
    mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Signature)
      .unwrap();
  let task = {
    let args = write_args(admin.client.clone());
    let update = UpdateProvider {
      credential: Some(other.private.as_str().to_string()),
      encryption_key: Some(key.clone()),
      ..update_sp(&cicada.id)
    };
    tokio::spawn(async move { update.resolve(&args).await })
  };
  assert_blocked(
    &task,
    &[backend_pid(&mut holder).await],
    "the Cicada credential update",
  )
  .await;
  holder.commit().await.unwrap();
  let err = task.await.unwrap().unwrap_err();
  let message = format!("{:#}", err.error);
  assert_eq!(err.status, StatusCode::CONFLICT, "{message}");
  assert!(message.contains("changed concurrently"), "{message}");
  assert_eq!(
    stored_credential(&cicada.id).await,
    signing.private.as_str()
  );

  // ==== FILESYSTEM PROVIDERS ====
  // Test: the connection alone is TestProvider; TestRepository
  // needs a `repo` (400 without one) and reads the remote
  // filesystem. A stored row reaches the plain http mock: https is
  // the handlers' rule.
  let tested = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: s(MOCK_API_KEY),
    id: new_id(),
    name: String::from("er-fp-cicada-test"),
    kind: ProviderKind::Cicada,
    endpoint: mock.endpoint(),
    poll_interval_secs: 0,
    token_path: Some(secret_file.clone()),
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  TestProvider {
    id: tested.id.clone(),
  }
  .resolve(admin)
  .await
  .unwrap();
  let err = TestRepository {
    provider: tested.id.clone(),
    repo: String::new(),
  }
  .resolve(admin)
  .await
  .expect_err("a repository to test is required");
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  let error = TestRepository {
    provider: tested.id.clone(),
    repo: String::from("remote-fs"),
  }
  .resolve(admin)
  .await
  .expect_err("the mock serves no filesystem");
  let message = format!("{:#}", error.error);
  assert!(
    message.contains("Remote filesystem 'remote-fs'"),
    "{message}"
  );
  assert_eq!(
    mock.seen_at("/read/GetFilesystem").len(),
    1,
    "only the repository Test reads a filesystem"
  );
  // This remote is never reached, the verification fails at the
  // connection (past the rules).
  let unreachable = "https://127.0.0.1:1";
  let cicada_fp = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("er-fp-cicada"),
    kind: ProviderKind::Cicada,
    endpoint: String::from(unreachable),
    poll_interval_secs: 0,
    token_path: Some(signing_file.clone()),
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let refusal = UpdateProvider {
    clear_credential: Some(true),
    ..update_fp(&cicada_fp.id)
  }
  .resolve(root)
  .await
  .expect_err("a Cicada provider always holds a credential");
  assert_eq!(refusal.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", refusal.error)
      .contains("always hold a credential")
  );
  // http passes the rules (like for Cicada secret providers) and
  // stores unverified, the unreachable remote included: Test is the
  // verification, and fails at the connection.
  let moved = UpdateProvider {
    endpoint: s("http://127.0.0.1:1"),
    token_path: Some(signing_file.clone()),
    ..update_fp(&cicada_fp.id)
  }
  .resolve(root)
  .await
  .unwrap();
  assert_eq!(moved.endpoint, "http://127.0.0.1:1");
  let refusal = TestProvider {
    id: cicada_fp.id.clone(),
  }
  .resolve(root)
  .await
  .expect_err("the http remote is unreachable");
  assert!(
    format!("{:#}", refusal.error).contains("verification failed")
  );
  for (update, what) in [
    (
      UpdateProvider {
        credential_id: s("K_er_fp_K"),
        ..update_fp(&cicada_fp.id)
      },
      "api key mode without the secret",
    ),
    (
      UpdateProvider {
        credential_id: s("K_er_fp_K"),
        token_path: Some(signing_file.clone()),
        ..update_fp(&cicada_fp.id)
      },
      "api key mode with the token file, manager",
    ),
  ] {
    refused_credential_id(update.resolve(admin).await, what);
  }
  refused(
    UpdateProvider {
      endpoint: s("https://127.0.0.2:1"),
      ..update_fp(&cicada_fp.id)
    }
    .resolve(admin)
    .await,
    "cicada filesystem provider endpoint",
  );
  // Api key mode with the secret: stored unverified like the
  // endpoint move above, Test failing at the unreachable remote.
  let switched = UpdateProvider {
    credential_id: s("K_er_fp_K"),
    credential: s("S_er_fp_S"),
    encryption_key: Some(key.clone()),
    ..update_fp(&cicada_fp.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert_eq!(switched.credential_id.as_deref(), Some("K_er_fp_K"));
  assert!(switched.credential_set);
  failed_past_the_rules(
    TestProvider {
      id: cicada_fp.id.clone(),
    }
    .resolve(admin)
    .await,
    "testing the unreachable api key mode",
    "verification failed",
  );
  // Git carries no credential id: setting one is refused, clearing
  // it is a no-op.
  let git = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("er-fp-git-id"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://git-id.er.invalid"),
    poll_interval_secs: 0,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let refusal = UpdateProvider {
    credential_id: s("K_er_git_K"),
    ..update_fp(&git.id)
  }
  .resolve(admin)
  .await
  .expect_err("git carries no credential id");
  assert!(
    format!("{:#}", refusal.error)
      .contains("'credential_id' does not apply to Git providers")
  );
  let cleared = UpdateProvider {
    credential_id: s(""),
    ..update_fp(&git.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert!(cleared.credential_id.is_none());

  for _ in 0..2 {
    sp::delete_provider(cicada.id.0.clone()).await.unwrap();
    for id in [&cicada_fp.id, &tested.id, &git.id] {
      fp::delete_provider(id.0.clone()).await.unwrap();
    }
  }
  for file in [secret_file, signing_file] {
    std::fs::remove_file(file).unwrap();
  }
}

/// A provider's inline credential, decrypted: its token.
async fn stored_credential(id: &ProviderId) -> String {
  let provider = sp::get_provider(&id.0).await.unwrap();
  let data = sp::get_provider_credential(id)
    .await
    .unwrap()
    .expect("an inline credential");
  let parts = crate::encryption::decrypt_string(
    &provider.encryption_key.unwrap().0,
    data,
    &id.0,
  )
  .await
  .unwrap()
  .expect("the key is loaded");
  let parts: crate::clients::KeyCredential =
    serde_json::from_str(&parts).expect("the credential parts");
  parts.token.expect("a token").expose_secret().to_string()
}
