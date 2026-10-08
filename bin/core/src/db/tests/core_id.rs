use sha2::Digest as _;

/// Core's id ([derive_core_id](crate::db::derive_core_id)): derived
/// from the database, so the same on every call (and for every
/// instance on this database), opaque (a hash: 64 lowercase hex
/// characters), and in the form of the random one a process which
/// could not derive it falls back to. Reads the catalog only.
pub(super) async fn core_id_suite() {
  let hex = |id: &str| {
    id.len() == 64
      && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
  };
  let pool = crate::db::pool();
  let id = crate::db::derive_core_id(pool).await.unwrap();
  assert!(hex(&id), "{id}");
  assert_eq!(crate::db::derive_core_id(pool).await.unwrap(), id);
  // The same two values, hashed: the derivation is what it says.
  let (cluster, database): (String, String) = sqlx::query_as(
    "SELECT system_identifier::text, (SELECT oid::text FROM \
    pg_database WHERE datname = current_database()) FROM \
    pg_control_system()",
  )
  .fetch_one(pool)
  .await
  .unwrap();
  assert!(!cluster.is_empty() && !database.is_empty());
  assert_eq!(
    id,
    data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(format!(
      "cicada-core-id\n{cluster}\n{database}"
    ))),
    "sha256 over the domain, the cluster id and the database oid"
  );

  let random = crate::config::random_core_id();
  assert!(hex(&random), "{random}");
  assert_ne!(random, id);
  assert_ne!(crate::config::random_core_id(), random);
}
