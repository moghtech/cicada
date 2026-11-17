//! The requirement table against the OpenAPI document: every request
//! a client can be refused (a capability, an admin, its own or
//! another's) lists `403` in its documented `responses`, so `/docs`
//! and the clients generated from it present the refusal. The
//! request docs name a status by number only where they describe
//! it (cicada_client's `tests/openapi_statuses.rs` holds those), so
//! a gate the docs leave unnamed is caught here, from what Core
//! checks.
//!
//! The requirement of a request is read off a request of each type
//! built from its own documented schema: the least the schema
//! takes (its required fields, each the simplest value of its
//! type), deserialized as a client would send it. No list of the
//! requests is kept by hand.

use serde_json::{Map, Value, json};
use strum::IntoEnumIterator as _;
use utoipa::OpenApi as _;

use cicada_client::openapi::CicadaApi;

use crate::{
  api::{
    read::{ReadRequest, ReadRequestMethod},
    write::{WriteRequest, WriteRequestMethod},
  },
  permission::Requirement,
};

/// The OpenAPI document as JSON, for schemas to be walked.
fn document() -> Value {
  serde_json::to_value(CicadaApi::openapi())
    .expect("the OpenAPI document serializes")
}

/// The schema `reference` (`#/components/schemas/<name>`) names.
fn resolve<'a>(document: &'a Value, reference: &str) -> &'a Value {
  let name = reference
    .strip_prefix("#/components/schemas/")
    .unwrap_or_else(|| panic!("unexpected reference {reference}"));
  &document["components"]["schemas"][name]
}

/// The simplest value `schema` takes: its required properties only,
/// each the simplest value of its own type (the first of an enum or
/// a union, an empty string, array or zero). A date-time is a valid
/// one, which its deserializer checks.
fn sample(document: &Value, schema: &Value, depth: usize) -> Value {
  assert!(depth < 32, "a schema nested past 32 levels: {schema}");
  if let Some(reference) = schema["$ref"].as_str() {
    return sample(document, resolve(document, reference), depth + 1);
  }
  for union in ["allOf", "oneOf", "anyOf"] {
    if let Some(first) =
      schema[union].as_array().and_then(|schemas| {
        schemas.iter().find(|schema| schema["type"] != "null")
      })
    {
      if union != "allOf" {
        return sample(document, first, depth + 1);
      }
      // allOf: the members' required properties together.
      let mut merged = Map::new();
      for member in schema[union].as_array().unwrap() {
        if let Value::Object(object) =
          sample(document, member, depth + 1)
        {
          merged.extend(object);
        }
      }
      return Value::Object(merged);
    }
  }
  if let Some(first) =
    schema["enum"].as_array().and_then(|e| e.first())
  {
    return first.clone();
  }
  let kind = match &schema["type"] {
    Value::String(kind) => kind.as_str(),
    // OpenAPI 3.1 nullable: `["string", "null"]`.
    Value::Array(kinds) => kinds
      .iter()
      .filter_map(Value::as_str)
      .find(|kind| *kind != "null")
      .unwrap_or("null"),
    _ if schema["properties"].is_object() => "object",
    _ => "null",
  };
  match kind {
    "string" if schema["format"] == "date-time" => {
      json!("2026-01-01T00:00:00Z")
    }
    "string" => json!(""),
    "integer" | "number" => json!(0),
    "boolean" => json!(false),
    "array" => json!([]),
    "object" => {
      let mut object = Map::new();
      for name in schema["required"].as_array().into_iter().flatten()
      {
        let name = name.as_str().unwrap();
        object.insert(
          name.to_string(),
          sample(document, &schema["properties"][name], depth + 1),
        );
      }
      Value::Object(object)
    }
    _ => Value::Null,
  }
}

/// The documented request body schema of `path`, and the statuses
/// its responses list.
fn documented<'a>(
  document: &'a Value,
  path: &str,
) -> (&'a Value, Vec<&'a String>) {
  let post = &document["paths"][path]["post"];
  assert!(post.is_object(), "{path} is not documented");
  let schema =
    &post["requestBody"]["content"]["application/json"]["schema"];
  let statuses = post["responses"]
    .as_object()
    .map(|responses| responses.keys().collect())
    .unwrap_or_default();
  (schema, statuses)
}

/// Whether a client may be refused the request (`403`): it takes a
/// capability, an admin, or the capability for another's.
fn refusable(requirement: Requirement) -> bool {
  !matches!(requirement, Requirement::SelfService | Requirement::Open)
}

/// The gated requests whose gate refuses nobody: the listings
/// narrowed to what the client lists (a client listing nothing gets
/// an empty page), and the batch deletes of users' keys, which leave
/// out the keys the caller may not manage (a non-user's batch
/// deletes nothing). Their documented responses rightly hold no
/// 403. Kept true: each is gated, and lists none.
const NARROWED: [&str; 7] = [
  "/read/ListFilesystems",
  "/read/ListArchivedFilesystems",
  "/read/ListEnvironments",
  "/read/ListArchivedEnvironments",
  "/read/ListArchivedSecrets",
  "/write/BatchDeleteApiKeys",
  "/write/BatchDeleteSigningKeys",
];

#[test]
fn every_gated_request_documents_its_403() {
  let document = document();
  let mut missing = Vec::new();
  let mut checked = 0;
  let mut check = |path: String, requirement: Requirement| {
    checked += 1;
    let (_, statuses) = documented(&document, &path);
    let lists_403 = statuses.iter().any(|status| *status == "403");
    if NARROWED.contains(&path.as_str()) {
      assert!(
        refusable(requirement) && !lists_403,
        "{path} is no narrowed gate any more (requires {requirement}, lists {statuses:?}): drop it from NARROWED"
      );
      return;
    }
    if refusable(requirement) && !lists_403 {
      missing.push(format!(
        "{path} requires {requirement}, its responses list {statuses:?}"
      ));
    }
  };
  for method in ReadRequestMethod::iter() {
    let path = format!("/read/{method}");
    let (schema, _) = documented(&document, &path);
    let params = sample(&document, schema, 0);
    let request: ReadRequest = serde_json::from_value(
      json!({ "type": method.to_string(), "params": params }),
    )
    .unwrap_or_else(|e| {
      panic!("{path}: no request of its schema ({params}): {e}")
    });
    check(path, request.requirement());
  }
  for method in WriteRequestMethod::iter() {
    let path = format!("/write/{method}");
    let (schema, _) = documented(&document, &path);
    let params = sample(&document, schema, 0);
    let request: WriteRequest = serde_json::from_value(
      json!({ "type": method.to_string(), "params": params }),
    )
    .unwrap_or_else(|e| {
      panic!("{path}: no request of its schema ({params}): {e}")
    });
    check(path, request.requirement());
  }
  // The walk found the api (a schema walk gone wrong finds less).
  assert!(checked > 150, "only {checked} requests checked");
  assert!(
    missing.is_empty(),
    "gated requests whose OpenAPI responses list no 403:\n{}",
    missing.join("\n")
  );
}

/// The samples are what a client sends: a request of each kind of
/// schema deserializes (a nested struct, an enum, a timestamp).
#[test]
fn the_samples_follow_the_schemas() {
  let document = document();
  let schema = json!({
    "type": "object",
    "required": ["a", "b", "c", "d"],
    "properties": {
      "a": { "type": "string" },
      "b": { "type": ["integer", "null"] },
      "c": { "type": "string", "enum": ["X", "Y"] },
      "d": { "type": "string", "format": "date-time" },
      "e": { "type": "string" },
    },
  });
  assert_eq!(
    sample(&document, &schema, 0),
    json!({ "a": "", "b": 0, "c": "X", "d": "2026-01-01T00:00:00Z" })
  );
}
