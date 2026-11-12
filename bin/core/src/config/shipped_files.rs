//! The example config files in the repository's `config/` are the
//! reference of every config key, and Core's images load
//! `core.config.toml` as their default config. Unknown keys are
//! ignored at runtime (a key another release knows must not stop a
//! deployment), so a field renamed or removed in the structs would
//! leave a dead key in the file which every deployment copying it
//! inherits, silently doing nothing. These tests load each file the
//! way the binaries do and fail on any key its config struct
//! ignores. Periphery's file is checked here too, to share the key
//! tracker: Core is the crate with both config structs and the
//! loader at hand.

use std::{cell::RefCell, path::PathBuf};

use cicada_client::entities::config::{
  core::CoreConfig, periphery::PeripheryConfig,
};
use mogh_config::ConfigLoader;
use serde::{
  de::{
    self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess,
    Visitor, value::BorrowedStrDeserializer,
  },
  forward_to_deserialize_any,
};
use serde_json::Value;

#[test]
fn core_config_file_has_no_unknown_keys() {
  check::<CoreConfig>(
    "core.config.toml",
    ".ccoreinclude",
    Some(super::env::core_env_source),
  );
}

#[test]
fn periphery_config_file_has_no_unknown_keys() {
  check::<PeripheryConfig>(
    "periphery.config.toml",
    ".cicadainclude",
    None,
  );
}

/// A Core image's Dockerfile: its name and contents.
fn dockerfile(image: &str) -> (String, String) {
  let file = format!("{image}.Dockerfile");
  let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(&file);
  let dockerfile = std::fs::read_to_string(&path)
    .unwrap_or_else(|e| panic!("{file}: {e}"));
  (file, dockerfile)
}

/// The build stages of a Dockerfile and its last one, the image
/// that runs.
fn runtime_stage<'a>(
  file: &str,
  dockerfile: &'a str,
) -> (&'a str, &'a str) {
  dockerfile
    .rsplit_once("\nFROM ")
    .unwrap_or_else(|| panic!("{file} has no stage"))
}

/// Whether a line of `text` is exactly `wanted`, once trimmed.
fn has_line(text: &str, wanted: &str) -> bool {
  text.lines().any(|line| line.trim() == wanted)
}

/// Whether a line of `text` starts with `instruction`.
fn has_instruction(text: &str, instruction: &str) -> bool {
  text
    .lines()
    .any(|line| line.trim_start().starts_with(instruction))
}

/// Core's images run Core as a non-root user (65532, distroless's
/// `nonroot`), which owns the directories Core writes to: the first
/// encryption key goes to `/config/keys` (Core holds no key pair of
/// its own: requests are verified with the signers' public keys),
/// the git repository caches to `/repo-cache`. The healthcheck still
/// probes with `ccore --health`.
#[test]
fn core_images_run_as_non_root() {
  for image in ["aio", "single-arch", "multi-arch"] {
    let (file, dockerfile) = dockerfile(image);
    let (_, runtime) = runtime_stage(&file, &dockerfile);
    let user = runtime
      .lines()
      .filter_map(|line| line.trim().strip_prefix("USER "))
      .next_back();
    assert_eq!(user, Some("65532:65532"), "{file} must run as 65532");
    assert!(
      dockerfile.lines().any(|line| {
        line.contains("install -d -o 65532 -g 65532")
          && line.contains("/config/keys")
          && line.contains("/repo-cache")
      }),
      "{file} must create /config/keys and /repo-cache owned by 65532"
    );
    assert!(
      runtime.contains(r#"CMD [ "ccore", "--health" ]"#),
      "{file} lost its healthcheck"
    );
  }
}

/// Core's distroless images pin the Debian release of their base
/// (`cc-debian13`): the untagged image follows distroless's default
/// release, which may be older than the one the binary was built on
/// (aio builds on `rust:*-trixie`), and so its glibc.
#[test]
fn core_images_pin_their_runtime_debian() {
  for image in ["aio", "single-arch"] {
    let (file, dockerfile) = dockerfile(image);
    let bases = dockerfile
      .lines()
      .filter_map(|line| line.trim().strip_prefix("FROM "))
      .filter(|base| base.starts_with("gcr.io/distroless/"))
      .collect::<Vec<_>>();
    assert!(!bases.is_empty(), "{file} has no distroless stage");
    for base in bases {
      assert!(
        base.starts_with("gcr.io/distroless/cc-debian13"),
        "{file}: {base} is not pinned to the Debian release Core is built on"
      );
    }
  }
}

/// Core's images trust the root certificates mounted to
/// `/usr/local/share/ca-certificates` with no entrypoint running
/// `update-ca-certificates` (Core is not root, and the distroless
/// images have no shell): Core's TLS clients read the system bundle
/// (`SSL_CERT_FILE`) and every certificate file directly inside
/// `SSL_CERT_DIR` (the logger's `custom_ca` feature says what they
/// find there), which every image sets alike, to a directory it
/// has. (A missing one leaves the mounted certificates untrusted,
/// with a warning under the verifier's own log target, which the
/// logger drops.) The setup docs have the certificates mounted
/// there.
#[test]
fn core_images_read_the_mounted_root_cas() {
  const CUSTOM_CAS: &str = "/usr/local/share/ca-certificates";
  const SYSTEM_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
  for image in ["aio", "single-arch", "multi-arch"] {
    let (file, dockerfile) = dockerfile(image);
    let (stages, runtime) = runtime_stage(&file, &dockerfile);
    for env in [
      format!(r#"ENV SSL_CERT_FILE="{SYSTEM_BUNDLE}""#),
      format!(r#"ENV SSL_CERT_DIR="{CUSTOM_CAS}""#),
    ] {
      assert!(has_line(runtime, &env), "{file} must set {env}");
    }
    if runtime.starts_with("gcr.io/distroless/") {
      // The base has no such directory.
      assert!(
        has_line(
          stages,
          &format!("RUN install -d -m 0755 /dirs{CUSTOM_CAS}")
        ) && has_line(runtime, "COPY --from=dirs /dirs/ /"),
        "{file} must create {CUSTOM_CAS}"
      );
    } else {
      // The package creates it, with the bundle.
      assert!(
        runtime.contains("apt-get install -y ca-certificates"),
        "{file} must install ca-certificates"
      );
    }
    // Nothing to run before Core: it needs neither root nor a
    // shell to trust them.
    assert!(
      !has_instruction(runtime, "ENTRYPOINT"),
      "{file} runs an entrypoint"
    );
  }
  let docs = "docsite/docs/setup/advanced.mdx";
  let setup = std::fs::read_to_string(
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
      .join("../..")
      .join(docs),
  )
  .unwrap_or_else(|e| panic!("{docs}: {e}"));
  assert!(
    setup.contains(&format!(":{CUSTOM_CAS}\n")),
    "{docs} must mount the certificates to {CUSTOM_CAS}"
  );
}

/// `env` is the binary's environment source, whose rules let the
/// file spell the login provider tables flat (`oidc_enabled`):
/// the file loads with it, over no variables, and its keys are
/// folded as the loader folds them before they are checked.
fn check<T: DeserializeOwned>(
  file: &str,
  include_file_name: &'static str,
  env: Option<fn() -> mogh_config::EnvSource>,
) {
  let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("../../config")
    .join(file);
  // As the binaries load it.
  let paths = [path.as_path()];
  let load = || ConfigLoader {
    paths: &paths,
    match_wildcards: &[],
    include_file_name,
    merge_nested: true,
    extend_array: true,
    debug_print: false,
  };
  let no_vars =
    || env.map(|env| env().with_vars(Vec::<(String, String)>::new()));
  // Every value has to fit its field.
  let loaded = match no_vars() {
    Some(env) => load().load_with_env::<T>(&env),
    None => load().load::<T>(),
  };
  if let Err(e) = loaded {
    panic!("{file} doesn't load: {e}");
  }
  let mut source = load()
    .load::<Value>()
    .unwrap_or_else(|e| panic!("{file} doesn't load: {e}"));
  if let (Some(env), Some(object)) =
    (no_vars(), source.as_object_mut())
  {
    env
      .fold_flat_keys(&path, object)
      .unwrap_or_else(|e| panic!("{file}: {e}"));
  }
  // The loader only warns about a file it can't parse, and goes on
  // without it.
  assert!(
    source.as_object().is_some_and(|source| !source.is_empty()),
    "{file} doesn't parse"
  );
  let unknown = unknown_keys::<T>(&source);
  assert!(
    unknown.is_empty(),
    "{file} has keys {} doesn't know (renamed or removed fields?): {unknown:?}",
    std::any::type_name::<T>(),
  );
}

/// The paths (`oidc.client_id`, `logging.level`) of the
/// keys in `value` which deserializing a `T` skips.
fn unknown_keys<T: DeserializeOwned>(value: &Value) -> Vec<String> {
  let unknown = RefCell::new(Vec::new());
  T::deserialize(Tracked {
    value,
    path: String::new(),
    unknown: &unknown,
  })
  .unwrap_or_else(|e| panic!("{e}"));
  unknown.into_inner()
}

/// Deserializes a json value, recording the path of every value the
/// target type skips: the derived `Deserialize` of a struct without
/// `deny_unknown_fields` reads a key no field takes as `IgnoredAny`.
/// Enum contents are not followed (no config enum holds a struct).
struct Tracked<'a> {
  value: &'a Value,
  path: String,
  unknown: &'a RefCell<Vec<String>>,
}

impl<'a> Tracked<'a> {
  fn child(&self, value: &'a Value, path: String) -> Self {
    Tracked {
      value,
      path,
      unknown: self.unknown,
    }
  }
}

impl<'de> de::Deserializer<'de> for Tracked<'de> {
  type Error = serde_json::Error;

  fn deserialize_any<V: Visitor<'de>>(
    self,
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    match self.value {
      Value::Array(items) => visitor.visit_seq(TrackedSeq {
        items: items.iter().enumerate(),
        parent: &self,
      }),
      Value::Object(entries) => visitor.visit_map(TrackedMap {
        entries: entries.iter(),
        value: None,
        parent: &self,
      }),
      leaf => leaf.deserialize_any(visitor),
    }
  }

  fn deserialize_ignored_any<V: Visitor<'de>>(
    self,
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    self.unknown.borrow_mut().push(self.path);
    visitor.visit_unit()
  }

  fn deserialize_option<V: Visitor<'de>>(
    self,
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    match self.value {
      Value::Null => visitor.visit_none(),
      _ => visitor.visit_some(self),
    }
  }

  fn deserialize_newtype_struct<V: Visitor<'de>>(
    self,
    _name: &'static str,
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }

  fn deserialize_enum<V: Visitor<'de>>(
    self,
    name: &'static str,
    variants: &'static [&'static str],
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    self.value.deserialize_enum(name, variants, visitor)
  }

  forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str
    string bytes byte_buf unit unit_struct seq tuple tuple_struct
    map struct identifier
  }
}

struct TrackedSeq<'a, 'p> {
  items: std::iter::Enumerate<std::slice::Iter<'a, Value>>,
  parent: &'p Tracked<'a>,
}

impl<'a> SeqAccess<'a> for TrackedSeq<'a, '_> {
  type Error = serde_json::Error;

  fn next_element_seed<S: DeserializeSeed<'a>>(
    &mut self,
    seed: S,
  ) -> Result<Option<S::Value>, Self::Error> {
    let Some((index, value)) = self.items.next() else {
      return Ok(None);
    };
    let path = format!("{}[{index}]", self.parent.path);
    seed.deserialize(self.parent.child(value, path)).map(Some)
  }
}

struct TrackedMap<'a, 'p> {
  entries: serde_json::map::Iter<'a>,
  value: Option<(&'a str, &'a Value)>,
  parent: &'p Tracked<'a>,
}

impl<'a> MapAccess<'a> for TrackedMap<'a, '_> {
  type Error = serde_json::Error;

  fn next_key_seed<S: DeserializeSeed<'a>>(
    &mut self,
    seed: S,
  ) -> Result<Option<S::Value>, Self::Error> {
    let Some((key, value)) = self.entries.next() else {
      return Ok(None);
    };
    self.value = Some((key, value));
    seed
      .deserialize(BorrowedStrDeserializer::new(key))
      .map(Some)
  }

  fn next_value_seed<S: DeserializeSeed<'a>>(
    &mut self,
    seed: S,
  ) -> Result<S::Value, Self::Error> {
    let (key, value) =
      self.value.take().expect("a value follows its key");
    let path = if self.parent.path.is_empty() {
      key.to_string()
    } else {
      format!("{}.{key}", self.parent.path)
    };
    seed.deserialize(self.parent.child(value, path))
  }
}
