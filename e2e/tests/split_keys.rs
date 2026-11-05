//! Split keys against a throwaway Core and OpenBao, across restarts.
//! A key split across a Memory part and an External part on OpenBao
//! leaves no key on the database, only one share per part. After a
//! restart nothing under it reads until the Memory part is
//! initialized, and the key loads right after. Unloading the Memory
//! part unloads the key. The OpenBao part failing (a bad token)
//! keeps it unreadable although the Memory part is loaded. A key
//! split across self-loading parts (the OpenBao one and a Disk key)
//! loads by itself after a restart. Changing the parts, by a re-split
//! onto another Memory part and then a bulk move of that part onto a
//! third, keeps the data, readable only once the new parts are
//! initialized.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::time::Duration;

use cicada_client::reqwest::{Url, blocking::Client};
use cicada_e2e::{
  core::{Core, CoreOptions, database_url, refused_status},
  docker::Container,
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::{Value, json};

const BAO_PORT: u16 = 18203;
const BAO_TOKEN: &str = "root";
const SECS: Duration = Duration::from_secs(1);

/// Creates an encryption key, its create answer.
fn create_key(core: &Core, body: Value) -> Value {
  core.write_raw("CreateEncryptionKey", body).unwrap()
}

/// The key, as `GetEncryptionKey` serves it (null when refused).
fn key(core: &Core, id: &Value) -> Value {
  core
    .read_raw("GetEncryptionKey", json!({ "id": id }))
    .unwrap_or(Value::Null)
}

/// The secret's value as the environment's export serves it, or
/// what the read was refused with (`"<status> <error>"`).
fn secret(
  core: &Core,
  environment: &str,
  name: &str,
) -> Result<String, String> {
  let entries = core
    .read_raw(
      "GetEnvironmentSecrets",
      json!({ "environments": [environment] }),
    )
    .map_err(|e| {
      format!("{} {e:#}", refused_status(&e).unwrap_or(0))
    })?;
  entries
    .as_array()
    .and_then(|entries| {
      entries.iter().find(|entry| entry["name"] == name)
    })
    .and_then(|entry| entry["value"].as_str())
    .map(String::from)
    .ok_or_else(|| format!("no {name} in {entries}"))
}

/// Whether a [secret] read was refused with `status`.
fn refused(read: &Result<String, String>, status: u16) -> bool {
  matches!(read, Err(e) if e.starts_with(&format!("{status} ")))
}

/// Waits for the key to read as initialized: after an Initialize,
/// the keys loading through the initialized one load in the
/// background.
fn loads(core: &Core, id: &Value) -> bool {
  wait::until(15 * SECS, Duration::from_millis(250), || {
    (key(core, id)["initialized"] == json!(true)).then_some(())
  })
  .is_some()
}

/// Initializes a Memory key with its material.
fn initialize(core: &Core, key: &Value, material: &Value) {
  core
    .write_raw(
      "InitializeEncryptionKey",
      json!({ "id": key["id"], "key": material }),
    )
    .unwrap();
}

/// The rows of a query on the module's own database, every column
/// as text (cast in the query).
fn database_rows(statement: &str) -> Vec<Vec<Option<String>>> {
  use sqlx::{Connection as _, Row as _};
  let mut url = Url::parse(&database_url()).unwrap();
  url.set_path("/cicada_e2e_split_keys");
  let runtime = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  runtime.block_on(async {
    let mut connection =
      sqlx::PgConnection::connect(url.as_str()).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(statement.to_string()))
      .fetch_all(&mut connection)
      .await
      .unwrap()
      .iter()
      .map(|row| {
        (0..row.len())
          .map(|column| {
            row.try_get::<Option<String>, _>(column).unwrap()
          })
          .collect()
      })
      .collect()
  })
}

#[test]
#[ignore]
fn split_keys_across_restarts() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let mut core =
    Core::start(CoreOptions::new("split_keys", 9371)).unwrap();
  let http = Client::builder()
    .timeout(Duration::from_secs(30))
    .build()
    .unwrap();

  // ==== OpenBao, holding one of the parts ====
  let bao = Container::run(
    "cicada-e2e-bao-split",
    "ghcr.io/openbao/openbao:2",
    &[
      "-p",
      &format!("127.0.0.1:{BAO_PORT}:8200"),
      "-e",
      &format!("BAO_DEV_ROOT_TOKEN_ID={BAO_TOKEN}"),
      "-e",
      "BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200",
    ],
    &[],
  )
  .unwrap();
  let bao_address = format!("http://127.0.0.1:{BAO_PORT}");
  wait::until(60 * SECS, SECS, || {
    http
      .get(format!("{bao_address}/v1/sys/health"))
      .send()
      .ok()
      .filter(|response| response.status().is_success())
      .map(drop)
  })
  .expect("OpenBao did not come up");
  // The provider's token rests under the default key (the Local Disk
  // key every new install gets): the OpenBao part loads by itself.
  let provider = core
    .write_raw(
      "CreateProvider",
      json!({ "name": "bao", "kind": "Vault", "endpoint": bao_address, "credential": BAO_TOKEN }),
    )
    .unwrap();

  // ==== the parts, and the Split keys over them ====
  let alice =
    create_key(&core, json!({ "name": "alice", "kind": "Memory" }));
  let alice_material = alice["key"].clone();
  let bao_part = create_key(
    &core,
    json!({ "name": "bao-part", "kind": "External", "provider": provider["id"],
            "path": "secret/cicada/bao-part" }),
  );
  let disk_part =
    create_key(&core, json!({ "name": "disk-part", "kind": "Disk" }));
  let split = create_key(
    &core,
    json!({ "name": "prod-split", "kind": "Split",
            "parts": [alice["id"], bao_part["id"]] }),
  );
  checks.check(
    "a Split key's create hands out no key material",
    split["key"].is_null() && !split["id"].is_null(),
    || split.to_string(),
  );
  checks.check(
    "its parts read back in order, named",
    split["parts"] == json!([alice["id"], bao_part["id"]])
      && split["part_names"] == json!(["alice", "bao-part"]),
    || split.to_string(),
  );
  let auto = create_key(
    &core,
    json!({ "name": "auto-split", "kind": "Split",
            "parts": [bao_part["id"], disk_part["id"]] }),
  );
  let read = key(&core, &auto["id"]);
  checks.check(
    "over self-loading parts it loads by itself",
    read["self_loading"] == json!(true),
    || read.to_string(),
  );
  let read = key(&core, &split["id"]);
  checks.check(
    "over a Memory part it does not",
    read["self_loading"] == json!(false)
      && read["initialized"] == json!(true),
    || read.to_string(),
  );

  // ==== data under them ====
  let prod = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "prod", "encryption_key": split["id"] }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateSecret",
      json!({ "name": "DB_PASSWORD", "environment": prod["id"], "data": "split-secret" }),
    )
    .unwrap();
  let auto_env = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "auto", "encryption_key": auto["id"] }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateSecret",
      json!({ "name": "API_KEY", "environment": auto_env["id"], "data": "auto-secret" }),
    )
    .unwrap();
  let read = secret(&core, "prod", "DB_PASSWORD");
  checks.check(
    "a secret under the Split key reads back",
    read.as_deref() == Ok("split-secret"),
    || format!("{read:?}"),
  );

  // ==== at rest: no key on the row, one share per part ====
  let rows = database_rows(
    "SELECT k.key, k.path, k.key_id, \
      (SELECT COUNT(*) FROM encryption_key_parts p \
        WHERE p.split_key = k.id)::text \
    FROM encryption_keys k WHERE k.name = 'prod-split'",
  );
  checks.check(
    "the database holds no key for it, one share per part",
    rows == vec![vec![None, None, None, Some(String::from("2"))]],
    || format!("{rows:?}"),
  );

  // ==== a restart: the Memory part awaits initialization ====
  core.restart().unwrap();
  let read = secret(&core, "prod", "DB_PASSWORD");
  checks.check(
    "after a restart nothing under it reads (409)",
    refused(&read, 409),
    || format!("{read:?}"),
  );
  let read = key(&core, &split["id"]);
  checks.check(
    "it reads as uninitialized",
    read["initialized"] == json!(false),
    || read.to_string(),
  );
  let read = secret(&core, "auto", "API_KEY");
  checks.check(
    "the Split key over self-loading parts loaded by itself",
    read.as_deref() == Ok("auto-secret"),
    || format!("{read:?}"),
  );
  initialize(&core, &alice, &alice_material);
  checks.check(
    "initializing the Memory part loads the key right after",
    loads(&core, &split["id"]),
    || key(&core, &split["id"]).to_string(),
  );
  let read = secret(&core, "prod", "DB_PASSWORD");
  checks.check(
    "and the secret reads again",
    read.as_deref() == Ok("split-secret"),
    || format!("{read:?}"),
  );

  // ==== unloading the Memory part unloads the key ====
  let out = core
    .write_raw(
      "UninitializeEncryptionKey",
      json!({ "id": alice["id"] }),
    )
    .unwrap();
  checks.check(
    "unloading the part unloads the key with it",
    out["removed"] == json!(true)
      && out["dependents"] == json!([split["id"]]),
    || out.to_string(),
  );
  let read = secret(&core, "prod", "DB_PASSWORD");
  checks.check(
    "and nothing under it reads",
    refused(&read, 409),
    || format!("{read:?}"),
  );
  initialize(&core, &alice, &alice_material);
  checks.check(
    "initializing the part again loads it",
    loads(&core, &split["id"]),
    || key(&core, &split["id"]).to_string(),
  );

  // ==== the OpenBao part failing ====
  // A token OpenBao refuses, and the part unloaded (with the two
  // keys over it) so its next load goes through OpenBao.
  core
    .write_raw(
      "UpdateProvider",
      json!({ "id": provider["id"], "credential": "not-the-token" }),
    )
    .unwrap();
  let out = core
    .write_raw(
      "UninitializeEncryptionKey",
      json!({ "id": bao_part["id"] }),
    )
    .unwrap();
  let mut dependents = out["dependents"]
    .as_array()
    .cloned()
    .unwrap_or_default()
    .into_iter()
    .filter_map(|id| id.as_str().map(String::from))
    .collect::<Vec<_>>();
  dependents.sort();
  let mut expected = [&split["id"], &auto["id"]]
    .iter()
    .filter_map(|id| id.as_str().map(String::from))
    .collect::<Vec<_>>();
  expected.sort();
  checks.check(
    "unloading the OpenBao part unloads both keys over it",
    dependents == expected,
    || out.to_string(),
  );
  let read = secret(&core, "prod", "DB_PASSWORD");
  checks.check(
    "a failing part keeps the key unreadable (503), its Memory part loaded",
    refused(&read, 503),
    || format!("{read:?}"),
  );
  let read = secret(&core, "auto", "API_KEY");
  checks.check(
    "and the other Split key over it (503)",
    refused(&read, 503),
    || format!("{read:?}"),
  );
  core
    .write_raw(
      "UpdateProvider",
      json!({ "id": provider["id"], "credential": BAO_TOKEN }),
    )
    .unwrap();
  // A failed load is remembered for a few seconds.
  let read = wait::until(20 * SECS, SECS, || {
    secret(&core, "prod", "DB_PASSWORD").ok()
  });
  checks.check(
    "back once the part loads again",
    read.as_deref() == Some("split-secret"),
    || format!("{read:?}"),
  );

  // ==== a re-split onto another Memory part ====
  let bob =
    create_key(&core, json!({ "name": "bob", "kind": "Memory" }));
  let bob_material = bob["key"].clone();
  let updated = core
    .write_raw(
      "UpdateEncryptionKey",
      json!({ "id": split["id"], "parts": [alice["id"], bob["id"]] }),
    )
    .unwrap();
  checks.check(
    "the key re-splits onto alice and bob",
    updated["parts"] == json!([alice["id"], bob["id"]]),
    || updated.to_string(),
  );
  let read = secret(&core, "prod", "DB_PASSWORD");
  checks.check(
    "its data is untouched",
    read.as_deref() == Ok("split-secret"),
    || format!("{read:?}"),
  );
  core.restart().unwrap();
  initialize(&core, &alice, &alice_material);
  std::thread::sleep(2 * SECS);
  let read = secret(&core, "prod", "DB_PASSWORD");
  checks.check(
    "after a restart alice alone no longer loads it (409)",
    refused(&read, 409),
    || format!("{read:?}"),
  );
  initialize(&core, &bob, &bob_material);
  checks.check(
    "with bob it loads",
    loads(&core, &split["id"]),
    || key(&core, &split["id"]).to_string(),
  );
  let read = secret(&core, "prod", "DB_PASSWORD");
  checks.check(
    "and the secret reads",
    read.as_deref() == Ok("split-secret"),
    || format!("{read:?}"),
  );

  // ==== a bulk move of bob's share onto carol ====
  let carol =
    create_key(&core, json!({ "name": "carol", "kind": "Memory" }));
  let carol_material = carol["key"].clone();
  let moved = core
    .write_raw(
      "RotateEncryptionKey",
      json!({ "from": bob["id"], "to": carol["id"] }),
    )
    .unwrap();
  checks.check(
    "the move takes the share",
    moved["split_keys"] == json!(1),
    || moved.to_string(),
  );
  let read = key(&core, &split["id"]);
  checks.check(
    "carol is the part now",
    read["parts"] == json!([alice["id"], carol["id"]]),
    || read.to_string(),
  );
  let archived =
    core.write_raw("DeleteEncryptionKey", json!({ "id": bob["id"] }));
  checks.check(
    "bob, no part anymore, archives",
    archived.is_ok(),
    || format!("{archived:?}"),
  );
  let archived = core
    .write_raw("DeleteEncryptionKey", json!({ "id": alice["id"] }));
  checks.check(
    "alice, a part, does not (400)",
    archived.as_ref().err().and_then(refused_status) == Some(400),
    || format!("{archived:?}"),
  );
  core.restart().unwrap();
  initialize(&core, &alice, &alice_material);
  initialize(&core, &carol, &carol_material);
  checks.check(
    "after a restart alice and carol load it",
    loads(&core, &split["id"]),
    || key(&core, &split["id"]).to_string(),
  );
  let read = secret(&core, "prod", "DB_PASSWORD");
  checks.check(
    "and the secret reads",
    read.as_deref() == Ok("split-secret"),
    || format!("{read:?}"),
  );

  drop(bao);
  checks.finish();
}
