//! Users' signing keys (mogh_auth's `CreateSigningKey`): key pairs
//! whose private key signs each request, recognized by the public
//! key Core stores (`signing_keys`). Found by their public key
//! ([CicadaAuthImpl](super::CicadaAuthImpl)'s `find_signing_key`).
//! First the post-quantum key: a key enrolled with the fingerprint
//! of its ML-DSA-65 key has to sign with that key too
//! ([post_quantum]), and one which is not is enrolled by its first
//! request signed with both which is taken. Then the key's own
//! state: a disabled or expired one is refused by the auth server
//! (`middleware::verify_signing_key`, from the status [stored]
//! carries). Then, like an api key: its own and its user's source ip
//! whitelists, the user enabled.

use std::net::IpAddr;

use axum::http::StatusCode;
use cicada_client::entities::{
  ClientType, signing_key::SigningKeyRecord,
};
use mogh_auth_server::{
  SignedBy, api_key::StoredSigningKey, middleware::verify_signing_key,
};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};

use super::post_quantum::{self, PostQuantumCheck};
use crate::db::query::signing_key::find_signing_key;

fn invalid() -> mogh_error::Error {
  anyhow!("Invalid client credentials")
    .status_code(StatusCode::UNAUTHORIZED)
}

/// The key as the auth server stores it ([StoredSigningKey]), with
/// its status: the auth server refuses a disabled or expired key once
/// its signature verified (uncounted: an authentic credential is no
/// guess).
pub fn stored(key: &SigningKeyRecord) -> StoredSigningKey {
  StoredSigningKey {
    user_id: key.user.0.clone(),
    enabled: key.enabled,
    expires: super::api_key::expires_ms(key.expires_at),
    cidr_whitelist: key.cidr_whitelist.clone(),
    post_quantum: key.post_quantum.clone(),
  }
}

/// The usable signing key a request signature verified with
/// (`signed_by`, found by its Ed25519 public key): 401 when there is
/// none (counted, by the auth server's [verify_signing_key]). Then
/// its post-quantum key, before anything is said of the key's state
/// (see [post_quantum]): refused (401, uncounted) where the request
/// isn't signed with the ML-DSA-65 key the signing key is enrolled
/// with, or not with one where Core takes only enrolled keys
/// ([post_quantum::check], by Core's
/// `signed_request_post_quantum_signatures`). Then the key's state:
/// 401 (uncounted) for one which is disabled or expired, by
/// [verify_signing_key] too. Shared by the request apis and the auth
/// management api's request authentication, which enroll a key which
/// is not ([PostQuantumCheck::enroll]) once the request passed their
/// checks too (the whitelists, the user enabled).
pub async fn find_verify_signing_key(
  signed_by: &SignedBy,
  ip: IpAddr,
) -> mogh_error::Result<(SigningKeyRecord, PostQuantumCheck)> {
  let key = find_signing_key(&signed_by.public_key).await?;
  verify(key, signed_by, ip)
}

/// [find_verify_signing_key], of the key found by the public key.
fn verify(
  key: Option<SigningKeyRecord>,
  signed_by: &SignedBy,
  ip: IpAddr,
) -> mogh_error::Result<(SigningKeyRecord, PostQuantumCheck)> {
  let Some(key) = key else {
    // The auth server refuses a key which doesn't exist (counted).
    verify_signing_key(None)?;
    return Err(invalid());
  };
  // Its post-quantum key first: a request whose signature doesn't
  // count learns nothing of the key's state.
  let pin = post_quantum::check(
    ClientType::User,
    &key.user.0,
    key.post_quantum.as_deref(),
    signed_by,
    ip,
  )?;
  verify_signing_key(Some(stored(&key)))?;
  Ok((key, pin))
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    Iso8601Timestamp, signing_key::SigningKeyId, user::UserId,
  };
  use mogh_auth_client::config::PostQuantumSignatures;

  use super::*;
  use crate::db::tests::TEST_IP;

  /// A signing key with the given state.
  fn key(
    enabled: bool,
    expires_at: Option<Iso8601Timestamp>,
    post_quantum: Option<&str>,
  ) -> SigningKeyRecord {
    let now = chrono::Utc::now();
    SigningKeyRecord {
      id: SigningKeyId(String::from("sigkey_unit")),
      user: UserId(String::from("user_unit")),
      name: String::from("unit"),
      public_key: String::from("unit-public-key"),
      post_quantum: post_quantum.map(String::from),
      enabled,
      expires_at,
      cidr_whitelist: Vec::new(),
      created_at: now,
      updated_at: now,
    }
  }

  /// The key in each state: usable, disabled, expired.
  fn states(
    post_quantum: Option<&str>,
  ) -> [(&'static str, SigningKeyRecord); 3] {
    let now = chrono::Utc::now();
    [
      (
        "usable",
        key(
          true,
          Some(now + chrono::TimeDelta::hours(1)),
          post_quantum,
        ),
      ),
      ("disabled", key(false, None, post_quantum)),
      (
        "expired",
        key(
          true,
          Some(now - chrono::TimeDelta::hours(1)),
          post_quantum,
        ),
      ),
    ]
  }

  /// The stored key carries the key's own status, so the auth
  /// server refuses a disabled or expired key (its signature
  /// verified) uncounted, and no key at all counted.
  #[test]
  fn stored_keys_carry_their_status() {
    let [(_, live), unusable @ ..] = states(None);
    assert!(stored(&live).enabled);
    verify_signing_key(Some(stored(&live))).unwrap();
    for (label, key) in unusable {
      assert_eq!(stored(&key).enabled, label != "disabled");
      let refused =
        verify_signing_key(Some(stored(&key))).unwrap_err();
      assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{label}");
      assert!(
        refused.is_uncounted(),
        "{label}: authentic, uncounted"
      );
    }
    let unknown = verify_signing_key(None).unwrap_err();
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert!(!unknown.is_uncounted(), "no such key counts");
  }

  /// The post-quantum key is checked before the key's state is
  /// told: a request whose signature doesn't count (the Ed25519 key
  /// alone, or another post-quantum key, for an enrolled key) is
  /// answered the same whether the key is usable, disabled or
  /// expired. One signed with the key it is enrolled with learns
  /// the state, in the texts and statuses each refusal had.
  #[test]
  fn the_post_quantum_key_is_checked_before_the_state() {
    use PostQuantumSignatures::{Enrolled, Optional, Required};
    let signed = |post_quantum: Option<&str>| {
      SignedBy::new("unit-public-key", post_quantum.map(String::from))
    };
    // What the request is answered: taken, or the refusal's text.
    let answer = |policy: PostQuantumSignatures,
                  key: Option<SigningKeyRecord>,
                  signed_by: SignedBy| {
      post_quantum::TEST_POLICY.sync_scope(policy, || {
        match verify(key, &signed_by, TEST_IP) {
          Ok(_) => String::from("taken"),
          Err(e) => {
            assert_eq!(e.status, StatusCode::UNAUTHORIZED);
            format!("{:#}", e.error)
          }
        }
      })
    };
    let state = "Invalid client credentials";

    // An enrolled key, signed with the Ed25519 key alone or with
    // another post-quantum key: the same answer in every state.
    for (policy, proved) in [
      (Enrolled, None),
      (Required, None),
      (Optional, Some("other")),
      (Enrolled, Some("other")),
      (Required, Some("other")),
    ] {
      let answers = states(Some("enrolled"))
        .map(|(_, key)| answer(policy, Some(key), signed(proved)));
      assert_ne!(answers[0], "taken", "{policy:?} {proved:?}");
      assert_ne!(answers[0], state, "{policy:?} {proved:?}");
      assert_eq!(answers[0], answers[1], "{policy:?} {proved:?}");
      assert_eq!(answers[0], answers[2], "{policy:?} {proved:?}");
    }
    // A key which is not enrolled, where only enrolled keys are
    // taken: the same answer in every state too.
    for proved in [None, Some("proved")] {
      let answers = states(None)
        .map(|(_, key)| answer(Required, Some(key), signed(proved)));
      assert_ne!(answers[0], "taken", "{proved:?}");
      assert_ne!(answers[0], state, "{proved:?}");
      assert_eq!(answers[0], answers[1], "{proved:?}");
      assert_eq!(answers[0], answers[2], "{proved:?}");
    }

    // A request whose signature counts learns the state: uncounted,
    // as before.
    for (policy, pinned, proved) in [
      (Enrolled, Some("enrolled"), Some("enrolled")),
      (Required, Some("enrolled"), Some("enrolled")),
      // The Ed25519 key alone, where Core takes it.
      (Optional, Some("enrolled"), None),
      (Enrolled, None, None),
      // Not enrolled yet: refused before its request enrolls it.
      (Enrolled, None, Some("proved")),
    ] {
      let what = format!("{policy:?} {pinned:?} {proved:?}");
      for (label, key) in states(pinned) {
        let expected =
          if label == "usable" { "taken" } else { state };
        assert_eq!(
          answer(policy, Some(key.clone()), signed(proved)),
          expected,
          "{what}: {label}"
        );
        if label != "usable" {
          let refused = post_quantum::TEST_POLICY
            .sync_scope(policy, || {
              verify(Some(key), &signed(proved), TEST_IP)
            })
            .err()
            .unwrap();
          assert!(refused.is_uncounted(), "{what}: {label}");
        }
      }
    }

    // No such key: counted, whatever it is signed with.
    for proved in [None, Some("proved")] {
      let unknown = post_quantum::TEST_POLICY
        .sync_scope(Enrolled, || {
          verify(None, &signed(proved), TEST_IP)
        })
        .err()
        .unwrap();
      assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
      assert_eq!(format!("{:#}", unknown.error), state);
      assert!(!unknown.is_uncounted(), "{proved:?}");
    }
  }
}
