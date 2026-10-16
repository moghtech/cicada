//! The Vault API's dialect against a throwaway Core, with OpenBao as
//! the upstream store of a secret mapping and the `bao` CLI as a
//! client: KV v2 reads resolve mappings as the env file does, mapped
//! values carry a derived version, `cas` works against it, the LIST
//! names the mapping's names, an upstream rotation reaches the reads
//! after the cache ttl, a mapping looping through this Core's own
//! Vault API fails fast with 508, and the CLI's get, put, list,
//! metadata and delete work. Ported from the scratchpad recipe
//! (memory "Vault API mappings").

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::time::{Duration, Instant};

use cicada_client::reqwest::{Method, blocking::Client};
use cicada_e2e::{
  core::{Core, CoreOptions, refused_status},
  docker::Container,
  process,
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::{Value, json};

const BAO_PORT: u16 = 18200;
const BAO_TOKEN: &str = "root";
const SECS: Duration = Duration::from_secs(1);

/// What a request answered: the status, the body as json (or as
/// text), and how long it took.
struct Answer {
  status: u16,
  body: Value,
  took: Duration,
}

impl Answer {
  fn ok(&self) -> bool {
    (200..300).contains(&self.status)
  }

  fn short(&self) -> String {
    let text = self.body.to_string();
    format!(
      "{} {}",
      self.status,
      text.chars().take(300).collect::<String>()
    )
  }
}

/// The Vault API under `/vault/v1`, with a token (none when empty).
struct Kv {
  http: Client,
  base: String,
  token: String,
}

impl Kv {
  /// A request under `/vault/v1`.
  fn api(
    &self,
    method: &str,
    path: &str,
    query: &[(&str, String)],
    body: Option<Value>,
  ) -> Answer {
    let started = Instant::now();
    let mut request = self
      .http
      .request(
        Method::from_bytes(method.as_bytes()).unwrap(),
        format!("{}/{path}", self.base),
      )
      .query(query);
    if !self.token.is_empty() {
      request = request.header("X-Vault-Token", &self.token);
    }
    if let Some(body) = body {
      request = request.json(&body);
    }
    let response = request.send().expect("the Vault API answers");
    let status = response.status().as_u16();
    let text = response.text().unwrap_or_default();
    let body =
      serde_json::from_str(&text).unwrap_or(Value::String(text));
    Answer {
      status,
      body,
      took: started.elapsed(),
    }
  }

  /// A request on the KV engine (`secret/`).
  fn call(
    &self,
    method: &str,
    path: &str,
    query: &[(&str, String)],
    body: Option<Value>,
  ) -> Answer {
    self.api(method, &format!("secret/{path}"), query, body)
  }

  fn get(&self, path: &str) -> Answer {
    self.call("GET", path, &[], None)
  }

  fn get_version(&self, path: &str, version: u64) -> Answer {
    self.call("GET", path, &[("version", version.to_string())], None)
  }

  fn list(&self, path: &str) -> Answer {
    self.call("LIST", path, &[], None)
  }

  fn put(&self, path: &str, body: Value) -> Answer {
    self.call("PUT", path, &[], Some(body))
  }

  fn post(&self, path: &str, body: Value) -> Answer {
    self.call("POST", path, &[], Some(body))
  }

  fn delete(&self, path: &str) -> Answer {
    self.call("DELETE", path, &[], None)
  }
}

/// The single value of a path read.
fn value(answer: &Answer) -> Option<&str> {
  answer.body["data"]["data"]["value"].as_str()
}

/// The map of a path read.
fn map(answer: &Answer) -> Value {
  answer.body["data"]["data"].clone()
}

/// The version a read reports.
fn version(answer: &Answer) -> u64 {
  answer.body["data"]["metadata"]["version"]
    .as_u64()
    .unwrap_or(0)
}

#[test]
#[ignore]
fn kv_dialect_with_mappings_and_the_cli() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("vault_api", 9331);
  options.reachable_from_containers = true;
  let core = Core::start(options).unwrap();
  let http = Client::builder()
    .timeout(Duration::from_secs(30))
    .build()
    .unwrap();

  // ==== OpenBao, holding the upstream values ====
  let bao = Container::run(
    "cicada-e2e-bao",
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
  let seed = |data: Value| {
    http
      .post(format!("{bao_address}/v1/secret/data/app/prod"))
      .header("X-Vault-Token", BAO_TOKEN)
      .json(&json!({ "data": data }))
      .send()
      .unwrap()
      .error_for_status()
      .unwrap();
  };
  seed(json!({ "DB_PASSWORD": "from-bao", "API_KEY": "bao-key" }));

  // ==== the environments, and the mapping onto OpenBao ====
  let app = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "app", "encryption_key": null }),
    )
    .unwrap();
  let prod = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "prod", "parent": app["id"], "encryption_key": null }),
    )
    .unwrap();
  for (name, environment, data) in [
    ("SHARED", &app, "parent"),
    ("DB_PASSWORD", &app, "from-app"),
    ("OWN", &prod, "own"),
  ] {
    core
      .write_raw(
        "CreateSecret",
        json!({ "name": name, "environment": environment["id"], "data": data }),
      )
      .unwrap();
  }
  let provider = |name: &str, endpoint: &str, credential: &str| {
    core
      .write_raw(
        "CreateSecretProvider",
        json!({
          "name": name, "kind": "Vault", "endpoint": endpoint, "auth_endpoint": null,
          "credential_id": null, "namespace": null, "kv_mount": null, "approle_mount": null,
          "credential": credential, "encryption_key": null, "token_path": null, "cache_ttl_secs": 5,
        }),
      )
      .unwrap()
  };
  let mapping = |name: &str, provider: &Value| {
    core
      .write_raw(
        "CreateSecretMapping",
        json!({ "name": name, "environment": prod["id"], "provider": provider["id"],
                "mode": "Map", "path": "secret/app/prod", "field": null }),
      )
      .unwrap()
  };
  let upstream = provider("bao", &bao_address, BAO_TOKEN);
  mapping("bao-map", &upstream);
  let kv = Kv {
    http: http.clone(),
    base: format!("{}/vault/v1", core.address),
    token: core.jwt.clone(),
  };

  // ==== the map: the mapping's values over the parent's stored secret of the name ====
  let r = kv.get("data/app/prod");
  checks.check(
    "map read includes mapped values and inherited ones",
    r.ok() && map(&r) == json!({ "API_KEY": "bao-key", "DB_PASSWORD": "from-bao", "OWN": "own", "SHARED": "parent" }),
    || r.short(),
  );
  let r = kv.get("data/app");
  checks.check(
    "parent map stays stored only",
    r.ok()
      && map(&r)
        == json!({ "DB_PASSWORD": "from-app", "SHARED": "parent" }),
    || r.short(),
  );
  let native = core
    .read_raw(
      "GetEnvironmentSecrets",
      json!({ "environments": ["app/prod"] }),
    )
    .map(|entries| {
      entries
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|entry| {
          Some((
            entry["name"].as_str()?.to_string(),
            entry["value"].clone(),
          ))
        })
        .collect::<serde_json::Map<String, Value>>()
    });
  let r = kv.get("data/app/prod");
  checks.check(
    "vault map equals the native export",
    native
      .as_ref()
      .is_ok_and(|native| Value::Object(native.clone()) == map(&r)),
    || format!("{native:?}"),
  );

  // ==== path mode ====
  let r = kv.get("metadata/app/prod/API_KEY");
  let derived =
    r.body["data"]["current_version"].as_u64().unwrap_or(0);
  checks.check(
    "mapped metadata: one derived version",
    r.ok()
      && derived > 0
      && r.body["data"]["versions"].as_object().is_some_and(
        |versions| {
          versions.keys().collect::<Vec<_>>()
            == vec![&derived.to_string()]
        },
      ),
    || r.short(),
  );
  let r = kv.get("data/app/prod/DB_PASSWORD");
  checks.check(
    "mapped path read outranks the parent's stored secret",
    r.ok() && value(&r) == Some("from-bao") && version(&r) == derived,
    || r.short(),
  );
  let r = kv.get("data/app/DB_PASSWORD");
  checks.check(
    "parent path read serves its stored secret",
    r.ok() && value(&r) == Some("from-app"),
    || r.short(),
  );
  let r = kv.get_version("data/app/prod/API_KEY", derived);
  checks.check(
    "mapped ?version=<derived> reads",
    r.ok() && value(&r) == Some("bao-key"),
    || r.short(),
  );
  let r = kv.get_version("data/app/prod/API_KEY", derived + 1);
  checks.check(
    "mapped ?version=<other> is 404",
    r.status == 404,
    || r.short(),
  );
  let r = kv.get("metadata/app/prod");
  let env_version = r.body["data"]["current_version"].as_u64();
  let r2 = kv.get("data/app/prod");
  checks.check(
    "environment metadata matches the map read's version",
    r.ok() && r2.ok() && env_version == Some(version(&r2)),
    || r.short(),
  );
  let r = kv.list("metadata/app/prod");
  checks.check(
    "LIST names the mapping's names beside the own ones",
    r.ok()
      && r.body["data"]["keys"]
        == json!(["API_KEY", "DB_PASSWORD", "OWN"]),
    || r.short(),
  );

  // ==== cas against the mapped version ====
  let r = kv.put("data/app/prod/API_KEY", json!({ "data": { "value": "own-key" }, "options": { "cas": 0 } }));
  checks.check(
    "cas=0 refused on a mapped name",
    r.status == 400,
    || r.short(),
  );
  let r = kv.put("data/app/prod/API_KEY", json!({ "data": { "value": "own-key" }, "options": { "cas": derived } }));
  checks.check(
    "cas=<derived> creates the own override",
    r.ok() && r.body["data"]["version"] == 1,
    || r.short(),
  );
  let r = kv.get("data/app/prod/API_KEY");
  checks.check(
    "own override outranks the mapping",
    r.ok() && value(&r) == Some("own-key"),
    || r.short(),
  );
  let r = kv.delete("data/app/prod/DB_PASSWORD");
  checks.check(
    "delete of a mapped-only name is 404",
    r.status == 404,
    || r.short(),
  );
  let r = kv.delete("data/app/prod/API_KEY");
  checks
    .check("deleting the override", r.status == 204, || r.short());
  let r = kv.get("data/app/prod/API_KEY");
  checks.check(
    "mapping serves again after the override is deleted",
    r.ok() && value(&r) == Some("bao-key"),
    || r.short(),
  );

  // ==== an upstream rotation reaches the reads after the cache ttl ====
  seed(json!({ "DB_PASSWORD": "rotated", "API_KEY": "bao-key" }));
  let rotated = wait::until(20 * SECS, SECS, || {
    let r = kv.get("data/app/prod/DB_PASSWORD");
    (r.ok() && value(&r) == Some("rotated")).then_some(r)
  });
  checks.check(
    "rotated upstream value served after the cache ttl",
    rotated.is_some(),
    String::new,
  );
  checks.check(
    "the mapped version moved with the upstream rotation",
    rotated.as_ref().is_some_and(|r| version(r) != derived),
    || format!("still {derived}"),
  );
  let r = kv.get("metadata/app/prod");
  checks.check(
    "the environment version moved with the upstream rotation",
    r.ok()
      && r.body["data"]["current_version"].as_u64() != env_version,
    || r.short(),
  );

  // ==== a loop: this Core's own Vault API as a provider of app/prod ====
  let me =
    provider("self", &format!("{}/vault", core.address), &core.jwt);
  let looped = mapping("self-map", &me);
  let r = kv.get("data/app/prod");
  checks.check(
    "loop through the vault api fails fast with 508",
    r.status == 508 && r.took < 3 * SECS,
    || format!("{} in {:.2?}", r.short(), r.took),
  );
  checks.note(format!("loop answered in {:.2?}", r.took));
  let r = kv.get("data/app/prod/NOWHERE");
  checks.check(
    "path read reaching the loop fails with 508",
    r.status == 508 && r.took < 3 * SECS,
    || format!("{} in {:.2?}", r.short(), r.took),
  );
  let r = kv.get("data/app/prod/DB_PASSWORD");
  checks.check(
    "path read a nearer mapping resolves never reaches the loop",
    r.ok() && value(&r) == Some("rotated"),
    || r.short(),
  );
  let started = Instant::now();
  let native = core.read_raw(
    "GetEnvironmentSecrets",
    json!({ "environments": ["app/prod"] }),
  );
  let took = started.elapsed();
  checks.check(
    "native export through the loop answers 508 too",
    native.as_ref().err().and_then(refused_status) == Some(508)
      && took < 3 * SECS,
    || format!("{native:?} in {took:.2?}"),
  );
  core
    .write_raw("DeleteSecretMapping", json!({ "id": looped["id"] }))
    .unwrap();
  let r = kv.get("data/app/prod");
  checks.check(
    "map reads again once the loop mapping is gone",
    r.ok() && map(&r)["DB_PASSWORD"] == "rotated",
    || r.short(),
  );

  // ==== the bao CLI, from the OpenBao container, against this Core ====
  let address = format!(
    "BAO_ADDR={}/vault",
    core.container_address.as_deref().unwrap()
  );
  let token = format!("BAO_TOKEN={}", core.jwt);
  let cli = |args: &[&str]| -> Result<Value, String> {
    let mut all = vec![
      "exec",
      "-e",
      address.as_str(),
      "-e",
      token.as_str(),
      bao.name.as_str(),
      "bao",
      "kv",
    ];
    all.extend_from_slice(args);
    match process::run("docker", &all) {
      Ok(output) => {
        let text =
          String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
      }
      Err(e) => Err(format!("{e:#}")),
    }
  };
  let got =
    cli(&["get", "-format=json", "-mount=secret", "app/prod/OWN"]);
  checks.check(
    "bao kv get reads a secret",
    got
      .as_ref()
      .is_ok_and(|v| v["data"]["data"]["value"] == "own"),
    || format!("{got:?}"),
  );
  let put = cli(&[
    "put",
    "-format=json",
    "-mount=secret",
    "app/prod/CLI",
    "value=from-cli",
  ]);
  checks.check(
    "bao kv put writes one",
    put.as_ref().is_ok_and(|v| v["data"]["version"] == 1),
    || format!("{put:?}"),
  );
  let listed =
    cli(&["list", "-format=json", "-mount=secret", "app/prod"]);
  checks.check(
    "bao kv list names it",
    listed.as_ref().is_ok_and(|v| {
      v.as_array().is_some_and(|keys| {
        keys.contains(&json!("CLI")) && keys.contains(&json!("OWN"))
      })
    }),
    || format!("{listed:?}"),
  );
  let meta = cli(&[
    "metadata",
    "get",
    "-format=json",
    "-mount=secret",
    "app/prod/CLI",
  ]);
  checks.check(
    "bao kv metadata get reads its versions",
    meta
      .as_ref()
      .is_ok_and(|v| v["data"]["current_version"] == 1),
    || format!("{meta:?}"),
  );
  let two = cli(&[
    "put",
    "-mount=secret",
    "app/prod/CLI",
    "value=a",
    "other=b",
  ]);
  checks.check(
    "a put of two fields is refused rather than losing one",
    two.as_ref().is_err_and(|e| e.contains("400")),
    || format!("{two:?}"),
  );
  let deleted = cli(&["delete", "-mount=secret", "app/prod/CLI"]);
  checks.check("bao kv delete deletes it", deleted.is_ok(), || {
    format!("{deleted:?}")
  });
  let r = kv.get("data/app/prod/CLI");
  checks.check(
    "the deleted version reads as deleted",
    r.status == 404,
    || r.short(),
  );

  drop(bao);
  drop(core);
  checks.finish();
}

/// A time-free boolean: whether a metadata field is set and not
/// empty.
fn set(value: &Value) -> bool {
  value.as_str().is_some_and(|text| !text.is_empty())
}

/// What the docs table under Versions, delete, undelete, destroy
/// promises: versions as the checkpoint chain, `?version=` reading
/// one back, `cas` against the current version, DELETE as a soft
/// delete (404 with the deletion time, undelete bringing it back),
/// destroy erasing an old version's data but never the current one,
/// DELETE metadata as the two-stage delete, and a write to a deleted
/// path starting a new secret at version 1.
#[test]
#[ignore]
fn versions_delete_undelete_and_destroy() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("vault_versions", 9332)).unwrap();
  let http = Client::builder()
    .timeout(Duration::from_secs(30))
    .build()
    .unwrap();
  let app = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "app", "encryption_key": null }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "prod", "parent": app["id"], "encryption_key": null }),
    )
    .unwrap();
  let kv = Kv {
    http,
    base: format!("{}/vault/v1", core.address),
    token: core.jwt.clone(),
  };

  // ==== versions ====
  let written = ["v1", "v2", "v3"]
    .iter()
    .map(|value| {
      kv.put("data/app/prod/X", json!({ "data": { "value": value } }))
    })
    .collect::<Vec<_>>();
  checks.check(
    "writes count versions 1, 2, 3",
    written.iter().enumerate().all(|(i, r)| {
      r.ok() && r.body["data"]["version"] == (i as u64 + 1)
    }),
    || {
      written
        .iter()
        .map(Answer::short)
        .collect::<Vec<_>>()
        .join(" / ")
    },
  );
  let r = kv.get("data/app/prod/X");
  checks.check(
    "the current read is version 3",
    r.ok() && value(&r) == Some("v3") && version(&r) == 3,
    || r.short(),
  );
  let r = kv.get_version("data/app/prod/X", 1);
  checks.check(
    "?version=1 reads the first checkpoint back",
    r.ok() && value(&r) == Some("v1") && version(&r) == 1,
    || r.short(),
  );
  let r = kv.get("metadata/app/prod/X");
  let versions = r.body["data"]["versions"]
    .as_object()
    .cloned()
    .unwrap_or_default();
  checks.check(
    "the metadata lists the three versions with their times",
    r.ok()
      && r.body["data"]["current_version"] == 3
      && versions.keys().map(String::as_str).collect::<Vec<_>>()
        == ["1", "2", "3"]
      && versions.values().all(|v| set(&v["created_time"])),
    || r.short(),
  );
  let r = kv.put(
    "data/app/prod/X",
    json!({ "data": { "value": "v4" }, "options": { "cas": 1 } }),
  );
  checks.check(
    "cas naming an old version is refused with Vault's text",
    r.status == 400
      && r.body.to_string().contains(
        "check-and-set parameter did not match the current version",
      ),
    || r.short(),
  );

  // ==== soft delete and undelete ====
  let r = kv.delete("data/app/prod/X");
  checks.check(
    "DELETE soft deletes (archives) the secret",
    r.status == 204,
    || r.short(),
  );
  let r = kv.get("data/app/prod/X");
  checks.check(
    "the deleted secret reads 404 with its deletion time and no data",
    r.status == 404
      && set(&r.body["data"]["metadata"]["deletion_time"])
      && r.body["data"]["data"].is_null(),
    || r.short(),
  );
  let r = kv.get_version("data/app/prod/X", 3);
  checks.check(
    "naming the deleted version reads the same",
    r.status == 404 && set(&r.body["data"]["metadata"]["deletion_time"]),
    || r.short(),
  );
  let r = kv.get_version("data/app/prod/X", 2);
  checks.check(
    "an older version of it stays readable (to an admin)",
    r.ok() && value(&r) == Some("v2") && version(&r) == 2,
    || r.short(),
  );
  let r = kv.post("undelete/app/prod/X", json!({ "versions": [3] }));
  checks.check("undelete restores it", r.status == 204, || r.short());
  let r = kv.get("data/app/prod/X");
  checks.check(
    "and it reads again as version 3, no deletion time",
    r.ok()
      && value(&r) == Some("v3")
      && version(&r) == 3
      && !set(&r.body["data"]["metadata"]["deletion_time"]),
    || r.short(),
  );

  // ==== destroy ====
  let r = kv.post("destroy/app/prod/X", json!({ "versions": [1] }));
  checks.check(
    "destroy erases an old version's data",
    r.status == 204,
    || r.short(),
  );
  let r = kv.get_version("data/app/prod/X", 1);
  checks.check(
    "the destroyed version reads 404, marked destroyed, no data",
    r.status == 404
      && r.body["data"]["metadata"]["destroyed"] == true
      && r.body["data"]["data"].is_null(),
    || r.short(),
  );
  let r = kv.get("metadata/app/prod/X");
  checks.check(
    "the metadata keeps the destroyed version listed, and the others intact",
    r.ok() && r.body["data"]["versions"]["1"]["destroyed"] == true && r.body["data"]["versions"]["3"]["destroyed"] == false,
    || r.short(),
  );
  let r = kv.post("destroy/app/prod/X", json!({ "versions": [3] }));
  checks.check(
    "destroying the current version is refused",
    !r.ok() && r.status != 204,
    || r.short(),
  );
  checks.note(format!(
    "destroying the current version answered {}",
    r.status
  ));
  let r = kv.get("data/app/prod/X");
  checks.check(
    "the current version is still there",
    r.ok() && value(&r) == Some("v3"),
    || r.short(),
  );

  // ==== the two-stage delete through metadata ====
  let r = kv.delete("metadata/app/prod/X");
  checks.check(
    "DELETE metadata archives the active secret",
    r.status == 204,
    || r.short(),
  );
  let r = kv.get("data/app/prod/X");
  checks.check(
    "which then reads as deleted",
    r.status == 404
      && set(&r.body["data"]["metadata"]["deletion_time"]),
    || r.short(),
  );
  let r = kv.delete("metadata/app/prod/X");
  checks.check(
    "a second DELETE metadata removes it for good (admin)",
    r.status == 204,
    || r.short(),
  );
  let r = kv.get("metadata/app/prod/X");
  checks.check(
    "its metadata is gone",
    r.status == 404
      && !set(&r.body["data"]["metadata"]["deletion_time"]),
    || r.short(),
  );
  let r = kv.list("metadata/app/prod");
  checks.check(
    "and the LIST no longer names it",
    r.status == 404
      || r.body["data"]["keys"]
        .as_array()
        .is_some_and(|keys| !keys.contains(&json!("X"))),
    || r.short(),
  );

  // ==== a write to a deleted path starts a new secret ====
  let r =
    kv.put("data/app/prod/Y", json!({ "data": { "value": "y1" } }));
  checks.check(
    "Y starts at version 1",
    r.ok() && r.body["data"]["version"] == 1,
    || r.short(),
  );
  kv.delete("data/app/prod/Y");
  let r = kv
    .put("data/app/prod/Y", json!({ "data": { "value": "y-new" } }));
  checks.check(
    "a write to a deleted path starts a new secret at version 1",
    r.ok() && r.body["data"]["version"] == 1,
    || r.short(),
  );
  let r = kv.get("data/app/prod/Y");
  checks.check(
    "which reads the new value",
    r.ok() && value(&r) == Some("y-new"),
    || r.short(),
  );

  drop(core);
  checks.finish();
}

/// The Authentication table: AppRole login with an api key handing
/// out a renewable, revocable token, lookup-self, the static key
/// forms, a session token, Vault's texts on failure, and the
/// per-client-ip failure rate limit answering 429 once tripped.
#[test]
#[ignore]
fn logins_tokens_and_rate_limit() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("vault_logins", 9333);
  options.config_tail = String::from(
    "auth_rate_limit_max_attempts = 3\nauth_rate_limit_window_seconds = 120\n",
  );
  let core = Core::start(options).unwrap();
  let http = Client::builder()
    .timeout(Duration::from_secs(30))
    .build()
    .unwrap();
  let app = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "app", "encryption_key": null }),
    )
    .unwrap();
  core
    .write_raw("CreateSecret", json!({ "name": "OWN", "environment": app["id"], "data": "own" }))
    .unwrap();
  let key = core
    .manage_raw(
      "CreateApiKey",
      json!({ "name": "vault", "expires": 0, "cidr_whitelist": [] }),
    )
    .unwrap();
  let (key_id, secret) = (
    key["key"].as_str().unwrap().to_string(),
    key["secret"].as_str().unwrap().to_string(),
  );
  let base = format!("{}/vault/v1", core.address);
  let with = |token: String| Kv {
    http: http.clone(),
    base: base.clone(),
    token,
  };
  let anon = with(String::new());
  let login = |secret_id: &str| {
    anon.api(
      "POST",
      "auth/approle/login",
      &[],
      Some(json!({ "role_id": key_id, "secret_id": secret_id })),
    )
  };

  // ==== AppRole ====
  let r = login(&secret);
  let token = r.body["auth"]["client_token"]
    .as_str()
    .unwrap_or_default()
    .to_string();
  checks.check(
    "AppRole login with the api key returns a short lived, renewable token",
    r.ok()
      && token.starts_with("T_")
      && r.body["auth"]["lease_duration"] == 3600
      && r.body["auth"]["renewable"] == true
      && r.body["auth"]["metadata"]["username"] == "admin",
    || r.short(),
  );
  let minted = with(token);
  let r = minted.get("data/app/OWN");
  checks.check(
    "the token reads",
    r.ok() && value(&r) == Some("own"),
    || r.short(),
  );
  let r = minted.api("GET", "auth/token/lookup-self", &[], None);
  checks.check(
    "lookup-self reports the token with its ttl",
    r.ok()
      && r.body["data"]["ttl"]
        .as_u64()
        .is_some_and(|ttl| ttl > 0 && ttl <= 3600),
    || r.short(),
  );
  let r = minted.api("POST", "auth/token/renew-self", &[], None);
  checks.check(
    "renew-self renews it",
    r.ok()
      && r.body["auth"]["lease_duration"]
        .as_u64()
        .is_some_and(|d| d > 0),
    || r.short(),
  );
  let r = minted.api("POST", "auth/token/revoke-self", &[], None);
  checks
    .check("revoke-self revokes it", r.status == 204, || r.short());
  let r = minted.get("data/app/OWN");
  checks.check(
    "the revoked token is refused with 403",
    r.status == 403,
    || r.short(),
  );

  // ==== the static key forms, and a session token ====
  let r = with(format!("{key_id}:{secret}")).get("data/app/OWN");
  checks.check(
    "the api key as key:secret reads",
    r.ok() && value(&r) == Some("own"),
    || r.short(),
  );
  let r = with(format!("{key_id}{secret}")).get("data/app/OWN");
  checks.check(
    "and as the bare concatenation",
    r.ok() && value(&r) == Some("own"),
    || r.short(),
  );
  let r = with(core.jwt.clone()).api(
    "GET",
    "auth/token/lookup-self",
    &[],
    None,
  );
  checks.check(
    "a session token is accepted, lookup-self reports its ttl",
    r.ok() && r.body["data"]["ttl"].as_u64().is_some(),
    || r.short(),
  );
  let r = with(String::from("T_not_a_token_T")).get("data/app/OWN");
  checks.check(
    "a token nobody minted is refused with 403",
    r.status == 403,
    || r.short(),
  );

  // ==== failures, and the rate limit ====
  let r = login("S_wrong_S");
  checks.check(
    "a wrong secret answers 400 invalid role or secret ID",
    r.status == 400
      && r.body.to_string().contains("invalid role or secret ID"),
    || r.short(),
  );
  let mut statuses = vec![r.status];
  for _ in 0..4 {
    statuses.push(login("S_wrong_S").status);
  }
  checks.check(
    "after the configured attempts the answer is 429",
    statuses.last() == Some(&429),
    || format!("{statuses:?}"),
  );
  checks.note(format!(
    "five wrong logins with max_attempts 3 answered {statuses:?}"
  ));
  let r = login(&secret);
  checks.check(
    "a correct login is 429 too while the limit stands",
    r.status == 429,
    || r.short(),
  );
  let r = with(format!("{key_id}:{secret}")).get("data/app/OWN");
  checks.note(format!(
    "a static key read while the limit stands answered {}",
    r.status
  ));

  drop(core);
  checks.finish();
}

/// A Vault key provider on OpenBao: an External encryption key whose
/// material is a KV v2 secret there, secrets encrypted under it, a
/// second key adopting the location (super admin), a location
/// without a key field refused, and the environment moved to another
/// key.
#[test]
#[ignore]
fn vault_key_provider() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("vault_kms", 9334)).unwrap();
  let http = Client::builder()
    .timeout(Duration::from_secs(30))
    .build()
    .unwrap();
  let bao = Container::run(
    "cicada-e2e-bao-kms",
    "ghcr.io/openbao/openbao:2",
    &[
      "-p",
      "127.0.0.1:18202:8200",
      "-e",
      "BAO_DEV_ROOT_TOKEN_ID=root",
      "-e",
      "BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200",
    ],
    &[],
  )
  .unwrap();
  let bao_address = "http://127.0.0.1:18202";
  wait::until(60 * SECS, SECS, || {
    http
      .get(format!("{bao_address}/v1/sys/health"))
      .send()
      .ok()
      .filter(|response| response.status().is_success())
      .map(drop)
  })
  .expect("OpenBao did not come up");
  let bao_get = |path: &str| -> Value {
    http
      .get(format!("{bao_address}/v1/secret/data/{path}"))
      .header("X-Vault-Token", BAO_TOKEN)
      .send()
      .unwrap()
      .json()
      .unwrap_or(Value::Null)
  };

  // The provider's credential rests under a bootstrap key of this
  // Core (never under a key the provider itself holds): the Local
  // key every new install gets.
  let keys = core
    .read_raw("ListEncryptionKeys", json!({}))
    .unwrap_or_default();
  let local = keys
    .as_array()
    .and_then(|keys| keys.iter().find(|k| k["default"] == true))
    .map(|k| k["id"].clone())
    .unwrap_or_default();
  let provider = core.write_raw(
    "CreateKeyProvider",
    json!({
      "name": "bao", "kind": "Vault", "endpoint": bao_address, "auth_endpoint": null, "kms_id": null,
      "credential_id": null, "namespace": null, "kv_mount": null, "approle_mount": null, "credential": BAO_TOKEN,
      "certificate": null, "certificate_key": null, "encryption_key": local, "token_path": null,
      "certificate_path": null, "certificate_key_path": null,
    }),
  );
  checks.check(
    "a Vault key provider is created against OpenBao",
    provider.as_ref().is_ok_and(|p| p["id"].as_str().is_some()),
    || format!("{provider:?}"),
  );
  let provider = provider.unwrap_or_default();
  let external = |name: &str, path: &str| {
    core.write_raw(
      "CreateEncryptionKey",
      json!({ "name": name, "kind": "External", "key": null, "path": path, "provider": provider["id"],
              "key_id": null, "kms": false, "default": false, "app": false }),
    )
  };
  let key = external("ext", "secret/cicada/ext");
  checks.check(
    "an External key is created on it",
    key.as_ref().is_ok_and(|k| {
      k["id"].as_str().is_some() && k["kind"] == "External"
    }),
    || format!("{key:?}"),
  );
  let key = key.unwrap_or_default();
  let stored = bao_get("cicada/ext");
  checks.check(
    "the key material lives in OpenBao at the location",
    set(&stored["data"]["data"]["key"]),
    || stored.to_string(),
  );
  let environment = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "kms", "encryption_key": key["id"] }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateSecret",
      json!({ "name": "S", "environment": environment["id"], "data": "under-the-external-key" }),
    )
    .unwrap();
  let kv = Kv {
    http: http.clone(),
    base: format!("{}/vault/v1", core.address),
    token: core.jwt.clone(),
  };
  let r = kv.get("data/kms/S");
  checks.check(
    "a secret under the external key reads back",
    r.ok() && value(&r) == Some("under-the-external-key"),
    || r.short(),
  );
  let twin = external("ext-twin", "secret/cicada/ext");
  checks.check(
    "a key at a location already holding one adopts it (super admin)",
    twin.is_ok(),
    || format!("{twin:?}"),
  );
  http
    .post(format!("{bao_address}/v1/secret/data/cicada/other"))
    .header("X-Vault-Token", BAO_TOKEN)
    .json(&json!({ "data": { "not_key": "x" } }))
    .send()
    .unwrap()
    .error_for_status()
    .unwrap();
  let bad = external("ext-bad", "secret/cicada/other");
  checks.check(
    "a location holding a secret without a key field is refused with 409",
    bad.as_ref().err().and_then(refused_status) == Some(409),
    || format!("{bad:?}"),
  );
  let moved = core.write_raw(
    "UpdateEnvironment",
    json!({ "id": environment["id"], "encryption_key": local }),
  );
  let r = kv.get("data/kms/S");
  checks.check(
    "the environment moved to the default key still reads its secret",
    moved.is_ok()
      && r.ok()
      && value(&r) == Some("under-the-external-key"),
    || format!("{moved:?} {}", r.short()),
  );

  drop(bao);
  drop(core);
  checks.finish();
}
