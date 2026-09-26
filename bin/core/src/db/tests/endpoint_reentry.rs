//! The endpoint re-entry rule of the secret, key and filesystem
//! providers: an update moving an endpoint the credential is sent
//! to (`endpoint`, a Barbican provider's `auth_endpoint`) on a
//! provider holding a credential needs the credential again in the
//! same request (400 otherwise): an inline one, or a super admin's
//! credential file paths. The decisive check runs on the row the
//! update's transaction locks, shown with a deterministic
//! interleaving at the end.

use cicada_client::{
  api::write::*,
  entities::{
    filesystem_provider::{
      FilesystemProviderId, FilesystemProviderKind,
    },
    key_provider::{KeyProviderId, KeyProviderKind},
    secret_provider::{SecretProviderId, SecretProviderKind},
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;
use secrecy::ExposeSecret as _;

use super::*;
use crate::db::{
  pool,
  query::{
    filesystem_provider as fp, key_provider as kp,
    secret_provider as sp,
  },
  sql::{id_uuid, new_id},
};

/// The 400 of the rule, nothing else.
fn refused<T>(result: mogh_error::Result<T>, what: &str) {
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
      assert!(
        message.contains("needs the credential again"),
        "{what}: {message}"
      );
    }
  }
}

fn update_sp(id: &SecretProviderId) -> UpdateSecretProvider {
  UpdateSecretProvider {
    id: id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    cache_ttl_secs: None,
  }
}

fn update_kp(id: &KeyProviderId) -> UpdateKeyProvider {
  UpdateKeyProvider {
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
  }
}

fn update_fp(id: &FilesystemProviderId) -> UpdateFilesystemProvider {
  UpdateFilesystemProvider {
    id: id.clone(),
    name: None,
    endpoint: None,
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    clear_credential: None,
  }
}

fn s(value: &str) -> Option<String> {
  Some(String::from(value))
}

/// A key provider row as the create would store it, without the
/// probe (a Vault provider when `kind` needs nothing else).
fn kp_query(
  name: &str,
  kind: KeyProviderKind,
  endpoint: &str,
) -> kp::CreateKeyProviderQuery {
  kp::CreateKeyProviderQuery {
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
  }
}

/// The inline credential a key provider stores, decrypted.
async fn stored_parts(
  id: &KeyProviderId,
) -> (Option<String>, Option<String>) {
  let provider = kp::get_key_provider(&id.0).await.unwrap();
  let credential =
    crate::encryption::key_provider::resolve_provider_credential(
      &provider,
    )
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
  let admin_client = user_client("er-admin", true, Vec::new()).await;
  let admin = write_args(admin_client.clone());
  let super_admin = write_args(super_admin_client("er-super").await);
  // Inline credentials are encrypted under it.
  let key = seeded_memory_key("er-key", 141).await;

  // ==== SECRET PROVIDERS ====
  let vault =
    sp::create_secret_provider(sp::CreateSecretProviderQuery {
      id: new_id(),
      name: String::from("er-sp-vault"),
      kind: SecretProviderKind::Vault,
      endpoint: String::from("https://vault.er.invalid"),
      auth_endpoint: None,
      credential_id: None,
      token_path: s("/run/secrets/er-sp"),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 60,
    })
    .await
    .unwrap();
  // The same endpoint (normalized: whitespace) needs nothing.
  UpdateSecretProvider {
    endpoint: s(" https://vault.er.invalid "),
    name: s("er-sp-vault-renamed"),
    ..update_sp(&vault.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  // A plain admin: nothing, a blank credential, or the unchanged
  // token file (all a plain admin may send) is not a re-entry.
  for (update, what) in [
    (update_sp(&vault.id), "nothing"),
    (
      UpdateSecretProvider {
        credential: s(""),
        ..update_sp(&vault.id)
      },
      "a blank credential",
    ),
    (
      UpdateSecretProvider {
        token_path: s("/run/secrets/er-sp"),
        ..update_sp(&vault.id)
      },
      "the unchanged token file",
    ),
  ] {
    refused(
      UpdateSecretProvider {
        endpoint: s("https://attacker.er.invalid"),
        ..update
      }
      .resolve(&admin)
      .await,
      &format!("secret provider endpoint with {what}"),
    );
  }
  // A super admin sending nothing is refused too.
  refused(
    UpdateSecretProvider {
      endpoint: s("https://attacker.er.invalid"),
      ..update_sp(&vault.id)
    }
    .resolve(&super_admin)
    .await,
    "secret provider endpoint, super admin with nothing",
  );
  assert_eq!(
    sp::get_secret_provider(&vault.id.0).await.unwrap().endpoint,
    "https://vault.er.invalid"
  );
  // A super admin re-sending the token file.
  let moved = UpdateSecretProvider {
    endpoint: s("https://vault-2.er.invalid"),
    token_path: s("/run/secrets/er-sp"),
    ..update_sp(&vault.id)
  }
  .resolve(&super_admin)
  .await
  .unwrap();
  assert_eq!(moved.endpoint, "https://vault-2.er.invalid");
  assert_eq!(moved.token_path.as_deref(), Some("/run/secrets/er-sp"));
  // A plain admin entering the credential inline.
  let inline = UpdateSecretProvider {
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
    UpdateSecretProvider {
      endpoint: s("https://vault-4.er.invalid"),
      ..update_sp(&vault.id)
    }
    .resolve(&admin)
    .await,
    "secret provider endpoint off an inline credential",
  );

  // Barbican: the Keystone auth endpoint counts like the endpoint.
  let barbican =
    sp::create_secret_provider(sp::CreateSecretProviderQuery {
      id: new_id(),
      name: String::from("er-sp-barbican"),
      kind: SecretProviderKind::Barbican,
      endpoint: String::from("https://barbican.er.invalid"),
      auth_endpoint: s("https://keystone.er.invalid"),
      credential_id: s("er-app-credential"),
      token_path: s("/run/secrets/er-barbican"),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 60,
    })
    .await
    .unwrap();
  for (endpoint, auth_endpoint) in [
    (s("https://barbican-attacker.er.invalid"), None),
    (None, s("https://keystone-attacker.er.invalid")),
  ] {
    for args in [&admin, &super_admin] {
      refused(
        UpdateSecretProvider {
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
  UpdateSecretProvider {
    auth_endpoint: s("https://keystone.er.invalid "),
    ..update_sp(&barbican.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  UpdateSecretProvider {
    auth_endpoint: s("https://keystone-2.er.invalid"),
    token_path: s("/run/secrets/er-barbican"),
    ..update_sp(&barbican.id)
  }
  .resolve(&super_admin)
  .await
  .unwrap();
  let barbican_inline = UpdateSecretProvider {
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
  let vault_kp =
    kp::create_key_provider(kp::CreateKeyProviderQuery {
      token_path: s("/run/secrets/er-kp"),
      ..kp_query(
        "er-kp-vault",
        KeyProviderKind::Vault,
        "https://kms.er.invalid",
      )
    })
    .await
    .unwrap();
  UpdateKeyProvider {
    endpoint: s("https://kms.er.invalid\n"),
    ..update_kp(&vault_kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  for update in [
    update_kp(&vault_kp.id),
    UpdateKeyProvider {
      token_path: s("/run/secrets/er-kp"),
      ..update_kp(&vault_kp.id)
    },
  ] {
    refused(
      UpdateKeyProvider {
        endpoint: s("https://kms-attacker.er.invalid"),
        ..update
      }
      .resolve(&admin)
      .await,
      "key provider endpoint, plain admin",
    );
  }
  UpdateKeyProvider {
    endpoint: s("https://kms-2.er.invalid"),
    token_path: s("/run/secrets/er-kp"),
    ..update_kp(&vault_kp.id)
  }
  .resolve(&super_admin)
  .await
  .unwrap();
  let inline = UpdateKeyProvider {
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
  let barbican_kp =
    kp::create_key_provider(kp::CreateKeyProviderQuery {
      auth_endpoint: s("https://keystone-kms.er.invalid"),
      credential_id: s("er-kms-app-credential"),
      token_path: s("/run/secrets/er-kms-barbican"),
      ..kp_query(
        "er-kp-barbican",
        KeyProviderKind::Barbican,
        "https://barbican-kms.er.invalid",
      )
    })
    .await
    .unwrap();
  for args in [&admin, &super_admin] {
    refused(
      UpdateKeyProvider {
        auth_endpoint: s("https://keystone-attacker.er.invalid"),
        ..update_kp(&barbican_kp.id)
      }
      .resolve(args)
      .await,
      "barbican key provider auth endpoint",
    );
  }
  refused(
    UpdateKeyProvider {
      auth_endpoint: s("https://keystone-attacker.er.invalid"),
      token_path: s("/run/secrets/er-kms-barbican"),
      ..update_kp(&barbican_kp.id)
    }
    .resolve(&admin)
    .await,
    "barbican key provider auth endpoint, unchanged file",
  );
  UpdateKeyProvider {
    auth_endpoint: s(" https://keystone-kms.er.invalid"),
    ..update_kp(&barbican_kp.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  UpdateKeyProvider {
    auth_endpoint: s("https://keystone-kms-2.er.invalid"),
    token_path: s("/run/secrets/er-kms-barbican"),
    ..update_kp(&barbican_kp.id)
  }
  .resolve(&super_admin)
  .await
  .unwrap();
  let barbican_kp_inline = UpdateKeyProvider {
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

  // OvhKms on credential files: a super admin re-enters with every
  // stored path, each re-sent or cleared.
  let ovh_files =
    kp::create_key_provider(kp::CreateKeyProviderQuery {
      kms_id: s("er-kms"),
      token_path: s("/run/secrets/er-ovh-token"),
      certificate_path: s("/run/secrets/er-ovh.pem"),
      certificate_key_path: s("/run/secrets/er-ovh.key"),
      ..kp_query(
        "er-kp-ovh-files",
        KeyProviderKind::OvhKms,
        "https://ovh.er.invalid",
      )
    })
    .await
    .unwrap();
  let all_paths = UpdateKeyProvider {
    token_path: s("/run/secrets/er-ovh-token"),
    certificate_path: s("/run/secrets/er-ovh.pem"),
    certificate_key_path: s("/run/secrets/er-ovh.key"),
    ..update_kp(&ovh_files.id)
  };
  for (update, what) in [
    (
      UpdateKeyProvider {
        token_path: s("/run/secrets/er-ovh-token"),
        ..update_kp(&ovh_files.id)
      },
      "the token file alone (the certificate files would go along)",
    ),
    (
      UpdateKeyProvider {
        certificate_key_path: None,
        ..all_paths.clone()
      },
      "all but the certificate key file",
    ),
  ] {
    refused(
      UpdateKeyProvider {
        endpoint: s("https://ovh-2.er.invalid"),
        ..update
      }
      .resolve(&super_admin)
      .await,
      &format!("OvhKms endpoint, super admin with {what}"),
    );
  }
  refused(
    UpdateKeyProvider {
      endpoint: s("https://ovh-2.er.invalid"),
      ..all_paths.clone()
    }
    .resolve(&admin)
    .await,
    "OvhKms endpoint, plain admin with every unchanged file",
  );
  UpdateKeyProvider {
    endpoint: s("https://ovh-2.er.invalid"),
    ..all_paths.clone()
  }
  .resolve(&super_admin)
  .await
  .unwrap();
  // Cleared paths count as covered: nothing of them is left.
  let token_only = UpdateKeyProvider {
    endpoint: s("https://ovh-3.er.invalid"),
    token_path: s("/run/secrets/er-ovh-token"),
    certificate_path: s(""),
    certificate_key_path: s(""),
    ..update_kp(&ovh_files.id)
  }
  .resolve(&super_admin)
  .await
  .unwrap();
  assert!(token_only.certificate_path.is_none());
  assert!(token_only.certificate_key_path.is_none());

  // OvhKms inline: partial parts.
  let ovh = kp::create_key_provider(kp::CreateKeyProviderQuery {
    kms_id: s("er-kms-2"),
    token_path: s("/run/secrets/er-ovh-2"),
    ..kp_query(
      "er-kp-ovh",
      KeyProviderKind::OvhKms,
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
  UpdateKeyProvider {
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
  UpdateKeyProvider {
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
    UpdateKeyProvider {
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
  let moved = UpdateKeyProvider {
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
  UpdateKeyProvider {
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
  UpdateKeyProvider {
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
    |name: &str, endpoint: &str| fp::CreateFilesystemProviderQuery {
      id: new_id(),
      name: String::from(name),
      kind: FilesystemProviderKind::Git,
      endpoint: String::from(endpoint),
      poll_interval_secs: 0,
      token_path: None,
      encryption_key: None,
      credential: None,
    };
  // Public repositories: no credential, the endpoint moves freely.
  let public = fp::create_filesystem_provider(fp_query(
    "er-fp-public",
    "https://git-public.er.invalid",
  ))
  .await
  .unwrap();
  let moved = UpdateFilesystemProvider {
    endpoint: s("https://git-public-2.er.invalid"),
    ..update_fp(&public.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(moved.endpoint, "https://git-public-2.er.invalid");

  let git = fp::create_filesystem_provider(
    fp::CreateFilesystemProviderQuery {
      token_path: s("/run/secrets/er-git"),
      ..fp_query("er-fp-git", "https://git.er.invalid")
    },
  )
  .await
  .unwrap();
  // The same endpoint (normalized: whitespace, trailing slash).
  UpdateFilesystemProvider {
    endpoint: s(" https://git.er.invalid/ "),
    ..update_fp(&git.id)
  }
  .resolve(&admin)
  .await
  .unwrap();
  for update in [
    update_fp(&git.id),
    UpdateFilesystemProvider {
      token_path: s("/run/secrets/er-git"),
      ..update_fp(&git.id)
    },
  ] {
    refused(
      UpdateFilesystemProvider {
        endpoint: s("https://git-attacker.er.invalid"),
        ..update
      }
      .resolve(&admin)
      .await,
      "filesystem provider endpoint, plain admin",
    );
  }
  refused(
    UpdateFilesystemProvider {
      endpoint: s("https://git-attacker.er.invalid"),
      ..update_fp(&git.id)
    }
    .resolve(&super_admin)
    .await,
    "filesystem provider endpoint, super admin with nothing",
  );
  UpdateFilesystemProvider {
    endpoint: s("https://git-2.er.invalid"),
    token_path: s("/run/secrets/er-git"),
    ..update_fp(&git.id)
  }
  .resolve(&super_admin)
  .await
  .unwrap();
  let inline = UpdateFilesystemProvider {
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
    UpdateFilesystemProvider {
      endpoint: s("https://git-4.er.invalid"),
      ..update_fp(&git.id)
    }
    .resolve(&admin)
    .await,
    "filesystem provider endpoint off an inline credential",
  );
  // Dropping the credential with the move: nothing stored reaches
  // the new endpoint.
  let public_again = UpdateFilesystemProvider {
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
  let racing = fp::create_filesystem_provider(fp_query(
    "er-fp-race",
    "https://git-race.er.invalid",
  ))
  .await
  .unwrap();
  let racing_uuid = id_uuid(&racing.id).unwrap();
  let mut holder = pool().begin().await.unwrap();
  sqlx::query(
    "SELECT id FROM filesystem_providers WHERE id = $1 FOR UPDATE",
  )
  .bind(racing_uuid)
  .execute(&mut *holder)
  .await
  .unwrap();
  sqlx::query(
    "UPDATE filesystem_providers SET token_path = $2 WHERE id = $1",
  )
  .bind(racing_uuid)
  .bind("/run/secrets/er-git-race")
  .execute(&mut *holder)
  .await
  .unwrap();
  let task = {
    let args = write_args(admin_client.clone());
    let update = UpdateFilesystemProvider {
      endpoint: s("https://git-race-attacker.er.invalid"),
      ..update_fp(&racing.id)
    };
    tokio::spawn(async move { update.resolve(&args).await })
  };
  assert_blocked(&task, "the filesystem provider move").await;
  holder.commit().await.unwrap();
  refused(task.await.unwrap(), "a move racing a stored credential");
  assert_eq!(
    fp::get_filesystem_provider(&racing.id.0)
      .await
      .unwrap()
      .endpoint,
    "https://git-race.er.invalid"
  );

  // The host path gate the same way: a plain admin re-sending the
  // token file it read, while a super admin's change to another one
  // waits to commit, would point Core back at the old file (403).
  let mut holder = pool().begin().await.unwrap();
  sqlx::query(
    "SELECT id FROM filesystem_providers WHERE id = $1 FOR UPDATE",
  )
  .bind(racing_uuid)
  .execute(&mut *holder)
  .await
  .unwrap();
  sqlx::query(
    "UPDATE filesystem_providers SET token_path = $2 WHERE id = $1",
  )
  .bind(racing_uuid)
  .bind("/run/secrets/er-git-race-2")
  .execute(&mut *holder)
  .await
  .unwrap();
  let task = {
    let args = write_args(admin_client.clone());
    let update = UpdateFilesystemProvider {
      token_path: s("/run/secrets/er-git-race"),
      ..update_fp(&racing.id)
    };
    tokio::spawn(async move { update.resolve(&args).await })
  };
  assert_blocked(&task, "the token file re-send").await;
  holder.commit().await.unwrap();
  let err = task.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  assert_eq!(
    fp::get_filesystem_provider(&racing.id.0)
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
  let current =
    kp::get_key_provider(&ovh.id.0).await.unwrap().endpoint;
  let mut holder = pool().begin().await.unwrap();
  sqlx::query(
    "SELECT id FROM key_providers WHERE id = $1 FOR UPDATE",
  )
  .bind(ovh_uuid)
  .execute(&mut *holder)
  .await
  .unwrap();
  sqlx::query("UPDATE key_providers SET endpoint = $2 WHERE id = $1")
    .bind(ovh_uuid)
    .bind("https://ovh-inline-5.er.invalid")
    .execute(&mut *holder)
    .await
    .unwrap();
  let task = {
    let args = write_args(admin_client.clone());
    let update = UpdateKeyProvider {
      // The endpoint it read: no move, so the certificate merges.
      endpoint: Some(current),
      credential: s("er-ovh-token-5"),
      ..update_kp(&ovh.id)
    };
    tokio::spawn(async move { update.resolve(&args).await })
  };
  assert_blocked(&task, "the OvhKms token update").await;
  holder.commit().await.unwrap();
  let err = task.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  assert_eq!(
    stored_parts(&ovh.id).await,
    (s("er-ovh-token-4"), None)
  );

  // ==== CLEANUP ====
  for _ in 0..2 {
    for id in [&vault.id, &barbican.id] {
      sp::delete_secret_provider(id.0.clone()).await.unwrap();
    }
    for id in [&vault_kp.id, &barbican_kp.id, &ovh_files.id, &ovh.id]
    {
      kp::delete_key_provider(id.0.clone()).await.unwrap();
    }
    for id in [&public.id, &git.id, &racing.id] {
      fp::delete_filesystem_provider(id.0.clone()).await.unwrap();
    }
  }
}
