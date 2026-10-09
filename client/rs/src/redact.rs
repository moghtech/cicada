//! `Debug` for the api and entity types which carry secrets (a
//! password, a private key, a token, a master key, a secret's value,
//! a file's contents): their secret fields show whether they are
//! set, never what they hold, as mogh_auth_client's own types do. A
//! `{:?}` of a request or response (an `error!`, a `dbg!`, an
//! `#[instrument]` without `skip`, an `expect` on a `Result` holding
//! one) then never writes a secret into a log.
//!
//! [debug_redacting] writes the impl out from the type's fields,
//! marking the secret ones: the type is destructured without `..`,
//! so a field added to it fails to compile there until it is
//! listed, its secrecy decided.

use std::fmt;

use serde_json::value::RawValue;

use crate::entities::config::empty_or_redacted;

/// A secret field in a `Debug` output, see [SecretField].
pub(crate) struct Redacted<'a, T: ?Sized>(pub(crate) &'a T);

impl<T: SecretField + ?Sized> fmt::Debug for Redacted<'_, T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.0.fmt_secret(f)
  }
}

/// How a secret field shows in a `Debug` output: whether it holds
/// anything (the redaction marker, `REDACTED`), never what.
pub(crate) trait SecretField {
  fn fmt_secret(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result;
}

/// The marker, or `""` for an empty string ([empty_or_redacted]).
impl SecretField for String {
  fn fmt_secret(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(&empty_or_redacted(self), f)
  }
}

/// `None`, or the redacted value.
impl<T: SecretField> SecretField for Option<T> {
  fn fmt_secret(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Some(value) => {
        f.debug_tuple("Some").field(&Redacted(value)).finish()
      }
      None => f.write_str("None"),
    }
  }
}

/// The length only.
impl SecretField for Vec<u8> {
  fn fmt_secret(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "<{} bytes>", self.len())
  }
}

/// The length only: a request or response body.
impl SecretField for Box<RawValue> {
  fn fmt_secret(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "<{} bytes>", self.get().len())
  }
}

/// `Debug` for `$type`, its fields in the order given, those marked
/// `: secret` shown [Redacted]:
///
/// ```text
/// debug_redacting!(CreateUser { username, password: secret, enabled });
/// ```
///
/// Every field has to be listed: the type is destructured without
/// `..`, so a field added to it fails to compile here.
macro_rules! debug_redacting {
  ($type:ident { $($field:ident $(: $secret:ident)?),* $(,)? }) => {
    impl ::std::fmt::Debug for $type {
      fn fmt(
        &self,
        f: &mut ::std::fmt::Formatter<'_>,
      ) -> ::std::fmt::Result {
        let $type { $($field),* } = self;
        let mut debug = f.debug_struct(stringify!($type));
        $(
          $crate::redact::debug_redacting!(
            @field debug $field $($secret)?
          );
        )*
        debug.finish()
      }
    }
  };
  (@field $debug:ident $field:ident) => {
    $debug.field(stringify!($field), $field);
  };
  (@field $debug:ident $field:ident secret) => {
    $debug.field(
      stringify!($field),
      &$crate::redact::Redacted($field),
    );
  };
}

pub(crate) use debug_redacting;

#[cfg(test)]
mod tests {
  use serde::de::DeserializeOwned;
  use serde_json::{Value, json};

  use crate::{
    api::{read::*, write::*, ws::*},
    entities::{
      checkpoint::CheckpointEntity, config::REDACTED,
      encryption_key::EncryptionKeyRecord, node::NodeEntity,
      secret::SecretEntity,
    },
  };

  const SECRET: &str = "S3cr3t-value";

  /// `T` from `json`, whose `Debug` must show its secret redacted
  /// (or by its length), never the planted value.
  fn assert_redacted<T: DeserializeOwned + std::fmt::Debug>(
    name: &str,
    json: Value,
  ) {
    let value: T = serde_json::from_value(json)
      .unwrap_or_else(|e| panic!("{name}: {e}"));
    let debug = format!("{value:?}");
    assert!(!debug.contains(SECRET), "{name}: {debug}");
    assert!(
      debug.contains(REDACTED) || debug.contains(" bytes>"),
      "{name}: {debug}"
    );
    assert!(debug.starts_with(name), "{name}: {debug}");
  }

  /// Every type carrying a secret shows it redacted in its `Debug`
  /// output: requests, responses and entities.
  #[test]
  fn secrets_never_show_in_debug_output() {
    let at = "2026-01-01T00:00:00Z";
    let onboarding_key = json!({
      "id": "ok", "name": "n", "public_key": "p", "enabled": true,
      "groups": [], "created_at": at, "updated_at": at,
    });
    let recovery_key = json!({
      "id": "rk", "device": "d", "public_key": "p",
      "created_at": at, "updated_at": at,
    });
    assert_redacted::<CreateUser>(
      "CreateUser",
      json!({ "username": "u", "password": SECRET }),
    );
    assert_redacted::<CreateOnboardingKey>(
      "CreateOnboardingKey",
      json!({ "name": "n", "private_key": SECRET }),
    );
    assert_redacted::<CreateOnboardingKeyResponse>(
      "CreateOnboardingKeyResponse",
      json!({ "private_key": SECRET, "created": onboarding_key }),
    );
    assert_redacted::<CreateRecoveryKeyResponse>(
      "CreateRecoveryKeyResponse",
      json!({ "private_key": SECRET, "created": recovery_key }),
    );
    assert_redacted::<CreateApiTokenResponse>(
      "CreateApiTokenResponse",
      json!({
        "token": SECRET, "expires": at, "max_expires": at,
        "renewable": true,
      }),
    );
    assert_redacted::<CreateEncryptionKey>(
      "CreateEncryptionKey",
      json!({ "name": "n", "kind": "Memory", "key": SECRET }),
    );
    assert_redacted::<InitializeEncryptionKey>(
      "InitializeEncryptionKey",
      json!({ "id": "k", "key": SECRET }),
    );
    assert_redacted::<WrapKey>(
      "WrapKey",
      json!({ "key": "k", "plaintext": SECRET }),
    );
    assert_redacted::<WrapKeyResponse>(
      "WrapKeyResponse",
      json!({ "blob": SECRET }),
    );
    assert_redacted::<UnwrapKey>(
      "UnwrapKey",
      json!({ "key": "k", "blob": SECRET }),
    );
    assert_redacted::<UnwrapKeyResponse>(
      "UnwrapKeyResponse",
      json!({ "plaintext": SECRET }),
    );
    for (name, kind) in [
      ("CreateSecretProvider", "Vault"),
      ("CreateKeyProvider", "Vault"),
      ("CreateFilesystemProvider", "Git"),
    ] {
      let json = json!({
        "name": "n", "kind": kind, "endpoint": "https://e",
        "credential": SECRET,
      });
      match name {
        "CreateSecretProvider" => {
          assert_redacted::<CreateSecretProvider>(name, json)
        }
        "CreateKeyProvider" => {
          assert_redacted::<CreateKeyProvider>(name, json)
        }
        _ => assert_redacted::<CreateFilesystemProvider>(name, json),
      }
    }
    let update = json!({ "id": "p", "credential": SECRET });
    assert_redacted::<UpdateSecretProvider>(
      "UpdateSecretProvider",
      update.clone(),
    );
    assert_redacted::<UpdateKeyProvider>(
      "UpdateKeyProvider",
      update.clone(),
    );
    assert_redacted::<UpdateFilesystemProvider>(
      "UpdateFilesystemProvider",
      update,
    );
    assert_redacted::<CreateSecret>(
      "CreateSecret",
      json!({ "name": "n", "environment": "e", "data": SECRET }),
    );
    assert_redacted::<UpdateSecretData>(
      "UpdateSecretData",
      json!({ "id": "s", "data": SECRET }),
    );
    assert_redacted::<UpdateEnvironmentEnvFile>(
      "UpdateEnvironmentEnvFile",
      json!({ "environment": "e", "env_file": SECRET }),
    );
    assert_redacted::<GetEnvironmentEnvFileResponse>(
      "GetEnvironmentEnvFileResponse",
      json!({ "env_file": SECRET }),
    );
    assert_redacted::<EnvironmentSecretEntry>(
      "EnvironmentSecretEntry",
      json!({ "name": "N", "value": SECRET, "description": "" }),
    );
    assert_redacted::<CreateNode>(
      "CreateNode",
      json!({ "filesystem": "f", "parent": 0, "name": "n", "data": SECRET }),
    );
    assert_redacted::<UpdateNodeData>(
      "UpdateNodeData",
      json!({ "id": "n", "data": SECRET }),
    );
    assert_redacted::<UpdateNodeDataBytes>(
      "UpdateNodeDataBytes",
      json!({
        "filesystem": "f", "inode": 1, "offset": 0,
        "data": data_encoding::BASE64.encode(SECRET.as_bytes()),
      }),
    );
    assert_redacted::<SyncFilesystemFile>(
      "SyncFilesystemFile",
      json!({ "path": "p", "data": SECRET }),
    );
    assert_redacted::<FilesystemFileEntry>(
      "FilesystemFileEntry",
      json!({ "path": "p", "data": SECRET, "interpolation": "Inherit" }),
    );
    assert_redacted::<WsResponse>(
      "WsResponse",
      json!({ "id": 1, "status": 200, "body": { "value": SECRET } }),
    );
    let request = WsRequest::new(
      1,
      "UpdateSecretData",
      json!({ "data": SECRET }),
      None,
    )
    .unwrap();
    let debug = format!("{request:?}");
    assert!(!debug.contains(SECRET), "{debug}");
    assert!(debug.contains(" bytes>"), "{debug}");
    assert_redacted::<EncryptionKeyRecord>(
      "EncryptionKeyRecord",
      json!({
        "id": "k", "cipher": "XChaCha20Poly1305", "name": "n",
        "kind": "Memory", "key": SECRET, "verification": "v",
        "verification_encrypted": "v", "verification_nonce": "v",
        "created_at": at, "updated_at": at,
      }),
    );
    assert_redacted::<SecretEntity>(
      "SecretEntity",
      json!({
        "id": "s", "name": "N", "environment": "e",
        "description": "", "data": SECRET,
        "created_at": at, "updated_at": at,
      }),
    );
    assert_redacted::<CheckpointEntity>(
      "CheckpointEntity",
      json!({
        "id": "c", "target": { "type": "Secret", "id": "s" },
        "name": "n", "description": "", "encryption_key": "k",
        "data": SECRET, "created_at": at, "updated_at": at,
      }),
    );
    assert_redacted::<NodeEntity>(
      "NodeEntity",
      json!({
        "id": "n", "filesystem": "f", "inode": 1, "parent": 0,
        "name": "n", "kind": "File", "checkpointing": "Inherit",
        "interpolation": "Inherit", "data": SECRET,
        "created_at": at, "updated_at": at,
      }),
    );
  }

  /// An empty secret shows as empty, an absent one as `None`: what
  /// is set is told, never what it holds.
  #[test]
  fn unset_secrets_show_as_unset() {
    let user: CreateUser =
      serde_json::from_value(json!({ "username": "u" })).unwrap();
    assert!(format!("{user:?}").contains("password: None"));
    let entry: EnvironmentSecretEntry = serde_json::from_value(
      json!({ "name": "N", "value": "", "description": "" }),
    )
    .unwrap();
    assert!(format!("{entry:?}").contains(r#"value: """#));
  }
}
