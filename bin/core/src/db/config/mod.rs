//! The `config` columns: settings of a row held as one json object
//! and typed here. A new field of a table's config type is a new
//! setting, and it requires no migration.
//!
//! A setting is a column by default. It is a config field when it
//! applies to some rows only (the settings of one provider kind),
//! or when a maintenance release adds it: such a release cannot
//! bring a migration. The migrations README gives the full rule
//! ("Column or config field?").
//!
//! Every config type follows these rules (the migrations README
//! gives the reasons):
//!
//! - **Every field has a default** (`#[serde(default)]`). A row
//!   written before the field existed holds no value for it.
//! - **A default is never changed.** It is applied when the row is
//!   read, so a change would reach every stored row without the
//!   field. A create that means another value writes it.
//! - **A field is never renamed or retyped.** Nothing rewrites the
//!   stored objects: a row keeps the names and types it was written
//!   with.
//! - **A write merges.** An update changes the fields it names
//!   ([ConfigPatch]) and leaves every other one as it is stored,
//!   including the fields only a newer Cicada knows.
//! - **No null is stored.** An absent field reads as its default,
//!   and clearing a field removes it.
//! - **Unknown fields are ignored** on read (never
//!   `deny_unknown_fields`), so an older Cicada reads the rows a
//!   newer one wrote.
//! - **No secrets.** Credentials rest in an encrypted envelope.
//! - **Every field declares its compatibility** ([Compat]): whether
//!   an older Cicada may ignore it.

use std::marker::PhantomData;

use mogh_error::anyhow::{Context as _, anyhow};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use sqlx::{Row as _, postgres::PgRow};

pub mod provider;

pub use provider::ProviderConfig;

/// What adding a config field did to the schema's compatibility
/// level ([SCHEMA_COMPAT](super::SCHEMA_COMPAT)), as every migration
/// declares it too. A field comes with no migration of its own, so
/// its declaration is where the question gets asked: may a Cicada
/// that does not know the field run without it?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compat {
  /// An older Cicada may ignore the field. Adding it kept the
  /// level.
  Kept,
  /// An older Cicada must not ignore the field: it restricts
  /// something, or changes how other data reads. It came with a
  /// migration raising the level to this one.
  #[allow(dead_code)]
  Raised(i32),
}

/// The type of a table's `config` column.
pub trait Config: Serialize + DeserializeOwned {
  /// A row of the table, as messages name it ("provider").
  const NOUN: &'static str;

  /// Every field of the type, as the json names it, with what
  /// adding it did to the compatibility level. A [ConfigPatch] may
  /// write these and no other.
  const FIELDS: &'static [(&'static str, Compat)];

  /// What a row's values are checked against (the kind of a
  /// provider). `()` for a type with no such rule.
  type Context: Copy;

  /// Refuses (400) a value the row may not hold for the field.
  /// Every write passes through it: a create in [Config::to_json],
  /// an update in [ConfigPatch::set].
  fn check_field(
    context: Self::Context,
    field: &str,
    value: &Value,
  ) -> mogh_error::Result<()>;

  /// The `config` of a row of the table. A null reads as an absent
  /// field: none is ever stored, and a hand write of one does not
  /// make the row unreadable.
  fn read(row: &PgRow) -> mogh_error::Result<Self> {
    let mut config = row.try_get::<Value, _>("config")?;
    if let Value::Object(fields) = &mut config {
      fields.retain(|_, value| !value.is_null());
    }
    Ok(serde_json::from_value(config).with_context(|| {
      format!("Invalid {} config in database", Self::NOUN)
    })?)
  }

  /// The fields the value stores: the ones that are set, never a
  /// null.
  fn fields(&self) -> mogh_error::Result<Map<String, Value>> {
    let config = serde_json::to_value(self).with_context(|| {
      format!("Failed to serialize the {} config", Self::NOUN)
    })?;
    let Value::Object(mut fields) = config else {
      return Err(
        anyhow!("The {} config is not a json object", Self::NOUN)
          .into(),
      );
    };
    fields.retain(|_, value| !value.is_null());
    Ok(fields)
  }

  /// The json a new row stores, every field checked for the row
  /// ([Config::check_field]).
  fn to_json(
    &self,
    context: Self::Context,
  ) -> mogh_error::Result<Value> {
    let fields = self.fields()?;
    for (field, value) in &fields {
      Self::check_field(context, field, value)?;
    }
    Ok(Value::Object(fields))
  }
}

/// A partial write of a row's `config`: the fields an update sets
/// and the fields it clears. Every field it does not name stays as
/// it is stored, the fields this version does not know included
/// (see [UpdateBuilder::merge_config](super::sql::UpdateBuilder::merge_config)).
pub struct ConfigPatch<T: Config> {
  context: T::Context,
  /// The fields to set, never to null.
  set: Map<String, Value>,
  /// The fields to remove.
  cleared: Vec<String>,
  config: PhantomData<fn() -> T>,
}

impl<T: Config> ConfigPatch<T> {
  /// A patch of a row whose values are checked against `context`.
  pub fn new(context: T::Context) -> Self {
    ConfigPatch {
      context,
      set: Map::new(),
      cleared: Vec::new(),
      config: PhantomData,
    }
  }

  /// Sets a field, checked for the row ([Config::check_field]).
  /// The name must be a field of the type and the value one the
  /// type reads back: anything else is a bug in the caller, refused
  /// here instead of stored. A null clears the field.
  pub fn set(
    &mut self,
    field: &'static str,
    value: impl Into<Value>,
  ) -> mogh_error::Result<&mut Self> {
    let value = value.into();
    if value.is_null() {
      return self.clear(field);
    }
    Self::ensure_field(field)?;
    let alone = Map::from_iter([(field.to_string(), value.clone())]);
    serde_json::from_value::<T>(Value::Object(alone)).with_context(
      || format!("Invalid '{field}' for the {} config", T::NOUN),
    )?;
    T::check_field(self.context, field, &value)?;
    self.cleared.retain(|cleared| cleared != field);
    self.set.insert(field.to_string(), value);
    Ok(self)
  }

  /// Clears a field: the row then reads its default.
  pub fn clear(
    &mut self,
    field: &'static str,
  ) -> mogh_error::Result<&mut Self> {
    Self::ensure_field(field)?;
    self.set.remove(field);
    if !self.cleared.iter().any(|cleared| cleared == field) {
      self.cleared.push(field.to_string());
    }
    Ok(self)
  }

  fn ensure_field(field: &str) -> mogh_error::Result<()> {
    if T::FIELDS.iter().any(|(name, _)| *name == field) {
      return Ok(());
    }
    Err(
      anyhow!("'{field}' is not a field of the {} config", T::NOUN)
        .into(),
    )
  }

  /// Whether the patch names no field (the update then leaves the
  /// column alone).
  pub fn is_empty(&self) -> bool {
    self.set.is_empty() && self.cleared.is_empty()
  }

  /// The json object of the fields to set, and the names of the
  /// fields to remove.
  pub(super) fn into_parts(self) -> (Value, Vec<String>) {
    (Value::Object(self.set), self.cleared)
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use std::collections::BTreeSet;

  use cicada_client::entities::provider::ProviderKind;
  use serde_json::json;

  use super::*;

  /// The checks every config type passes, given a value with every
  /// field set: [Config::FIELDS] names exactly its fields, it
  /// stores no null, it reads an empty object (every field has a
  /// default) and an object with a field it does not know, and a
  /// field that raised the compatibility level raised it to one
  /// this version has.
  pub(crate) fn assert_config_rules<T>(full: &T)
  where
    T: Config + PartialEq + std::fmt::Debug,
  {
    let stored = full.fields().unwrap();
    assert_eq!(
      stored.keys().map(String::as_str).collect::<BTreeSet<_>>(),
      T::FIELDS
        .iter()
        .map(|(name, _)| *name)
        .collect::<BTreeSet<_>>(),
      "FIELDS names every field of the {} config (pass a value \
      with every field set)",
      T::NOUN
    );
    assert!(stored.values().all(|value| !value.is_null()));
    // What is stored reads back as it was written.
    let read: T =
      serde_json::from_value(Value::Object(stored.clone())).unwrap();
    assert_eq!(&read, full);
    // A row written before any field existed. Its unset fields are
    // left out, never written as null.
    let empty: T = serde_json::from_value(json!({})).unwrap();
    assert!(
      empty
        .fields()
        .unwrap()
        .values()
        .all(|value| !value.is_null())
    );
    // A row a newer Cicada wrote.
    let mut newer = stored;
    newer.insert(String::from("a_newer_field"), json!({ "x": 1 }));
    let read: T =
      serde_json::from_value(Value::Object(newer)).unwrap();
    assert_eq!(&read, full);
    for (field, compat) in T::FIELDS {
      if let Compat::Raised(level) = compat {
        // Level 1 is the first one: nothing raised to it.
        assert!(*level > 1, "'{field}' raised to level {level}");
        assert!(
          *level <= crate::db::SCHEMA_COMPAT,
          "'{field}' of the {} config raised the compatibility \
          level to {level}, which this version is not at: the \
          migration raising it comes with the field",
          T::NOUN
        );
      }
    }
  }

  #[test]
  fn patches_take_known_fields_and_readable_values() {
    let mut patch =
      ConfigPatch::<ProviderConfig>::new(ProviderKind::Vault);
    assert!(patch.is_empty());
    patch
      .set("namespace", "team-a")
      .unwrap()
      .set("cache_ttl_secs", 30u64)
      .unwrap()
      .clear("role")
      .unwrap()
      // A null value clears.
      .set("kv_mount", Value::Null)
      .unwrap()
      // The last word on a field counts.
      .clear("auth_mount")
      .unwrap()
      .set("auth_mount", "auth/approle")
      .unwrap()
      .set("credential_id", "role-id")
      .unwrap()
      .clear("credential_id")
      .unwrap();
    assert!(!patch.is_empty());
    let (set, mut cleared) = patch.into_parts();
    cleared.sort();
    assert_eq!(
      set,
      json!({
        "namespace": "team-a",
        "cache_ttl_secs": 30,
        "auth_mount": "auth/approle",
      })
    );
    assert_eq!(cleared, ["credential_id", "kv_mount", "role"]);

    // A misspelled field, or a value the type would not read back,
    // is a bug in the caller: refused, never stored.
    let mut patch =
      ConfigPatch::<ProviderConfig>::new(ProviderKind::Vault);
    let e = patch.set("namespce", "team-a").err().unwrap();
    assert!(format!("{:#}", e.error).contains("not a field"));
    let e = patch.clear("namespce").err().unwrap();
    assert!(format!("{:#}", e.error).contains("not a field"));
    let e = patch.set("namespace", 5u64).err().unwrap();
    assert!(format!("{:#}", e.error).contains("Invalid 'namespace'"));
    let e = patch.set("cache_ttl_secs", "soon").err().unwrap();
    assert!(
      format!("{:#}", e.error).contains("Invalid 'cache_ttl_secs'")
    );
    assert!(patch.is_empty());
  }
}
