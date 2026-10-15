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

/// The KV engine under `/vault/v1/secret/`, with a token.
struct Kv {
  http: Client,
  base: String,
  token: String,
}

impl Kv {
  fn call(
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
        format!("{}/secret/{path}", self.base),
      )
      .header("X-Vault-Token", &self.token)
      .query(query);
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
