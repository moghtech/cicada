use std::{
  collections::HashMap,
  path::{Component, Path, PathBuf},
  str::FromStr,
  time::Duration,
};

use anyhow::anyhow;
use cicada_client::entities::filesystem::{
  FilesystemId, FilesystemRecord,
};

use crate::config::periphery_config;

#[derive(Debug, Clone)]
pub struct FilesystemMountOptions {
  pub name: String,
  pub filesystem: FilesystemId,
  pub remote_path: Option<PathBuf>,
  /// The mountpoint on the device; for [MountKind::Kubernetes]
  /// the object's `<namespace>/<name>`, never a path on the device
  /// but what names the mount in logs, hook selectors, the
  /// declaration to Core and the duplicate check.
  pub local_mountpoint: PathBuf,
  pub kind: MountKind,
  /// The Secret or ConfigMap the files are written into, for
  /// [MountKind::Kubernetes] (and only then).
  pub kubernetes: Option<crate::kubernetes::ObjectTarget>,
  pub rw: bool,
  pub interpolated: bool,
  /// The secret environments to interpolate, in order.
  /// Later environments win on secret name collisions.
  pub environments: Vec<String>,
  pub uid: Option<u32>,
  pub gid: Option<u32>,
  /// How often tmpfs mounts re-sync contents
  /// from the source filesystem. Unused for fuse.
  pub sync_interval: Duration,
  /// Whether tmpfs mounts have their contents cleared
  /// (files truncated) on shutdown. Unused for fuse.
  pub clear_on_shutdown: bool,
  /// Additional allowed uids,
  /// in comma seperated list.
  ///
  /// By default these users are read only.
  /// To give user rw, add ':rw' to a uid entry.
  pub allow: Vec<(u32, bool)>,
  /// Which transport this mount's Core requests ride.
  pub transport: Transport,
}

/// Which transport a mount's Core requests ride: the supervised
/// websocket (default — pushed change events, fail-fast while
/// disconnected) or plain signed HTTP requests, for deployments
/// whose proxies cannot carry websockets. Http mounts still
/// benefit from pushed wakes whenever the websocket happens to be
/// connected; without it they fall back to their `sync` interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
  Ws,
  Http,
}

impl FromStr for Transport {
  type Err = anyhow::Error;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    match s.to_ascii_lowercase().as_str() {
      "ws" | "websocket" => Ok(Transport::Ws),
      "http" => Ok(Transport::Http),
      other => Err(anyhow!(
        "Unexpected transport: {other}, expected ws or http"
      )),
    }
  }
}

/// Makes sure that Periphery can read `default_transport` and
/// `default_sync_interval` of the configuration. A mount spec with
/// no `transport=` or no `sync=` gets these values. Periphery calls
/// this function when it starts, and an error stops the start.
pub fn check_config() -> anyhow::Result<()> {
  let config = periphery_config();
  check_defaults(
    &config.default_transport,
    &config.default_sync_interval,
  )
}

/// Refer to [check_config].
fn check_defaults(
  transport: &str,
  interval: &str,
) -> anyhow::Result<()> {
  transport.parse::<Transport>().map_err(|e| {
    anyhow!(
      "Invalid default_transport {transport:?} (CICADA_DEFAULT_TRANSPORT) | {e:#}"
    )
  })?;
  let parsed = parse_duration(interval).map_err(|e| {
    anyhow!(
      "Invalid default_sync_interval {interval:?} (CICADA_DEFAULT_SYNC_INTERVAL) | {e:#}"
    )
  })?;
  if parsed.is_zero() {
    return Err(anyhow!(
      "Invalid default_sync_interval {interval:?} (CICADA_DEFAULT_SYNC_INTERVAL) | the minimum is one second"
    ));
  }
  Ok(())
}

/// The configured `default_transport`. Periphery does not start
/// with a value that it cannot read ([check_config]). The fallback
/// to ws is only for a caller before that check.
pub fn default_transport() -> Transport {
  let transport = &periphery_config().default_transport;
  transport.parse().unwrap_or_else(|e| {
    warn!(
      "Failed to parse default_transport from {transport} | {e:#} | using ws"
    );
    Transport::Ws
  })
}

/// Reads the `transport=` parameter. The result is
/// `default_transport` for a spec with no `transport=`. A value that
/// is not a transport is an error.
fn parse_transport(
  kv_map: &HashMap<&str, &str>,
) -> anyhow::Result<Transport> {
  match kv_map.get("transport") {
    Some(transport) => transport.parse().map_err(|_| {
      anyhow!(
        "Invalid transport={} | expected ws or http",
        shown(transport)
      )
    }),
    None => Ok(default_transport()),
  }
}

/// Whether any configured mount rides the websocket (the raw
/// specs alone decide, resolving mount options itself needs a
/// working transport). When nothing does, startup must not block
/// on the first websocket connection. An all-http configuration
/// exists exactly for environments where it may never succeed.
/// With no mounts at all, the default transport decides.
///
/// A spec that the parser refuses gives no mount, and it does not
/// count ([refuses_filesystem_spec]). If Periphery waited for the
/// websocket for such a spec, it did not get to the step that tells
/// the error of the spec.
pub fn any_ws_transport() -> bool {
  ws_needed(
    crate::config::filesystem_specs(),
    crate::config::environment_specs(),
    default_transport(),
  )
}

/// Refer to [`any_ws_transport`], for the specs of a configuration.
fn ws_needed<'a>(
  filesystem_specs: impl Iterator<Item = &'a str>,
  environment_specs: impl Iterator<Item = &'a str>,
  default: Transport,
) -> bool {
  specs_need_ws(
    filesystem_specs
      .map(|spec| (spec, refuses_filesystem_spec(spec)))
      .chain(environment_specs.map(|spec| {
        (spec, EnvironmentMountOptions::parse(spec).is_err())
      })),
    default,
  )
}

/// Tells if the parser refuses the options of a filesystem spec.
/// The function uses no list of the filesystems of Core. A spec with
/// a filesystem that is not in that list is not refused here
/// ([NotListed]).
fn refuses_filesystem_spec(spec: &str) -> bool {
  FilesystemMountOptions::parse(spec, &[])
    .is_err_and(|e| e.downcast_ref::<NotListed>().is_none())
}

/// The transport for a request tied to no particular mount (the
/// startup filesystem listing, hook run reports): the default,
/// except that in an all-http configuration the websocket may
/// never connect — such a request rides http with the mounts
/// instead.
pub fn unbound_transport() -> Transport {
  if any_ws_transport() {
    default_transport()
  } else {
    Transport::Http
  }
}

/// Refer to [`any_ws_transport`]. Each spec comes with `true` if the
/// parser refuses it.
fn specs_need_ws<'a>(
  specs: impl Iterator<Item = (&'a str, bool)>,
  default: Transport,
) -> bool {
  let mut any_spec = false;
  for (spec, refused) in specs {
    any_spec = true;
    if refused {
      continue;
    }
    let rest = spec
      .split_once('|')
      .map(|(_, rest)| rest.trim())
      .unwrap_or("");
    let transport = lossy_kv_map(rest)
      .get("transport")
      .and_then(|transport| transport.parse().ok())
      .unwrap_or(default);
    if transport == Transport::Ws {
      return true;
    }
  }
  !any_spec && default == Transport::Ws
}

/// The configured `default_sync_interval`. Periphery does not start
/// with a value that it cannot read ([check_config]). The fallback
/// is only for a caller before that check.
fn default_sync_interval() -> Duration {
  let interval = &periphery_config().default_sync_interval;
  parse_duration(interval).unwrap_or_else(|e| {
    warn!(
      "Failed to parse default_sync_interval from {interval} | {e:#} | using 300s"
    );
    Duration::from_secs(300)
  })
}

/// The duration syntax of `sync=`, `default_sync_interval` and
/// `auto_shutdown` (`60`, `60s`, `5m`, `2h`, `1d`), shared with the
/// other config fields that take one.
pub use cicada_client::entities::config::parse_duration;

/// Splits a spec's parameters (everything after the first `|`) into
/// `(key, value)` pairs, in order, repeats included (the hook specs
/// take a repeatable `header=`).
///
/// A parameter with no `=` is an error: `app|rw` must not have a
/// different effect from `app|rw=true`. The error shows the
/// parameter only when it reads as a parameter name
/// ([reads_as_key]). An empty parameter (`app|`) is not an error.
pub(crate) fn parse_kv_pairs(
  rest: &str,
) -> anyhow::Result<Vec<(&str, &str)>> {
  let mut pairs = Vec::new();
  for kv_pair in rest.split('|') {
    let kv_pair = kv_pair.trim();
    if kv_pair.is_empty() {
      continue;
    }
    let Some((key, value)) = kv_pair.split_once('=') else {
      return Err(if reads_as_key(kv_pair) {
        anyhow!(
          "Invalid spec parameter '{kv_pair}' | it has no value: write '{kv_pair}=<value>'"
        )
      } else {
        anyhow!(
          "Invalid spec parameter (not shown: it does not read as a parameter name) | it has no '=': a parameter is key=value"
        )
      });
    };
    pairs.push((key.trim(), value.trim()));
  }
  Ok(pairs)
}

/// Reads the parameters of a spec (`rest`) with no check. A
/// parameter with no `=` is not in the result. If a parameter is in
/// the spec two times, the result has its last value.
///
/// Use this function only for a first estimate ([`specs_need_ws`],
/// [`preliminary_mount_infos`]). The parser of the spec gives the
/// errors ([parse_kv_map]).
fn lossy_kv_map(rest: &str) -> HashMap<&str, &str> {
  rest
    .split('|')
    .filter_map(|parameter| parameter.trim().split_once('='))
    .map(|(key, value)| (key.trim(), value.trim()))
    .collect()
}

/// Whether a spec segment that is not a known parameter may be
/// shown in a log line: only when it reads as a parameter name
/// (lowercase letters and `_`, at most 20), a typo of one. Anything
/// else may be a credential that lost its key: `Authorization:
/// Bearer ...` pasted without `header=`, or a token whose base64
/// `=` padding makes the segment parse as `token=` with the token
/// as its key.
pub(crate) fn reads_as_key(text: &str) -> bool {
  !text.is_empty()
    && text.len() <= 20
    && text
      .bytes()
      .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

/// Writes the value of a spec parameter for an error. The result is
/// the value only when it reads as one value: at most 64 bytes, with
/// no space, no `=`, and no control character. A different text is
/// possibly a credential, for example from a spec with no `|` before
/// its next parameter (`timeout=5s bearer=...`). The result then
/// gives only the number of its characters.
pub(crate) fn shown(value: &str) -> String {
  let one_value = value.len() <= 64
    && !value
      .chars()
      .any(|c| c.is_whitespace() || c.is_control() || c == '=');
  if one_value {
    value.to_string()
  } else {
    format!("<not shown: {} characters>", value.chars().count())
  }
}

/// Writes the cause of a value that Periphery cannot read. The
/// error `e` of the parser has the text of the value. The result is
/// that error only when the value reads as one value ([shown]). If
/// not, the result is `expected`.
pub(crate) fn cause(
  value: &str,
  e: &anyhow::Error,
  expected: &str,
) -> String {
  if shown(value) == value {
    format!("{e:#}")
  } else {
    expected.to_string()
  }
}

/// Writes the value of a spec parameter for the label of the spec:
/// [spec_label], and the label of a hook spec. The rule is the rule
/// of [shown], with two differences for the values of a correct
/// spec. A list can have spaces before and after each `,` and `+`:
/// the result has the list with no spaces. A value can be long, as a
/// list of names or a path is.
pub(crate) fn shown_in_a_label(value: &str) -> String {
  let compact = value
    .split_inclusive([',', '+'])
    .map(|part| match part.strip_suffix([',', '+']) {
      Some(item) => {
        format!("{}{}", item.trim(), &part[item.len()..])
      }
      None => part.trim().to_string(),
    })
    .collect::<String>();
  let one_value = compact.len() <= 4096
    && !compact
      .chars()
      .any(|c| c.is_whitespace() || c.is_control() || c == '=');
  if one_value {
    compact
  } else {
    format!("<not shown: {} characters>", value.chars().count())
  }
}

/// Writes a mount spec for the log and for the refused marker. A
/// spec that Periphery cannot read possibly has a credential in an
/// incorrect position. The result has the source of the spec, and
/// its parameters with these changes:
///
/// * the source is there up to its first word with `=`, if it has
///   one ([word_with_an_equals_sign]),
/// * the value of a parameter is there only when it reads as one
///   value or as one list ([shown_in_a_label]),
/// * a parameter that no mount has is there with no value, and only
///   when it reads as a parameter name ([reads_as_key]).
pub(crate) fn spec_label(spec: &str) -> String {
  use cicada_client::entities::config::REDACTED;
  let known = |key: &str| mount_params().any(|name| name == key);
  let mut segments = spec.trim().split('|');
  let source = segments.next().unwrap_or_default().trim();
  // A source with `=`: the label has the text before the word with
  // `=`. That word is possibly a parameter, or not a name.
  let mut label = match word_with_an_equals_sign(source) {
    Some(at) => format!("{}{REDACTED}", &source[..at]),
    None => source.to_string(),
  };
  for segment in segments {
    let segment = segment.trim();
    if segment.is_empty() {
      continue;
    }
    label.push('|');
    match segment.split_once('=') {
      Some((key, value)) if known(key.trim()) => label.push_str(
        &format!("{}={}", key.trim(), shown_in_a_label(value.trim())),
      ),
      Some((key, _)) if reads_as_key(key.trim()) => {
        label.push_str(&format!("{}={REDACTED}", key.trim()))
      }
      None if reads_as_key(segment) => label.push_str(segment),
      _ => label.push_str(REDACTED),
    }
  }
  label
}

/// The characters that start a word in the value of a parameter,
/// other than a space ([`later_words`]). Some operators put `,` or
/// `;` between two parameters. An operator can also get `\` for `|`:
/// the two are on one key.
pub(crate) const SEPARATORS: [char; 3] = [',', ';', '\\'];

/// Gives the position of each word of `value` after its first word.
/// A word starts after a space, and after a character of
/// `separators`.
fn later_words<'a>(
  value: &'a str,
  separators: &'a [char],
) -> impl Iterator<Item = usize> + 'a {
  let separates =
    move |c: char| c.is_whitespace() || separators.contains(&c);
  let mut at = 0;
  std::iter::from_fn(move || {
    let next = value[at..].find(separates)?;
    let rest = value[at + next..].trim_start_matches(separates);
    at = value.len() - rest.len();
    Some(at)
  })
}

/// Tells the parameter of `known` that `text` starts with: the name
/// of the parameter as the parser reads it, then `=`. `=` can come
/// after spaces. A name with capital letters is not a parameter
/// (`UID=` in the name of a file).
fn parameter_at<'a>(
  text: &str,
  known: &[&'a str],
) -> Option<&'a str> {
  known.iter().copied().find(|name| {
    text
      .strip_prefix(name)
      .is_some_and(|after| after.trim_start().starts_with('='))
  })
}

/// Finds a second parameter in the value of a parameter. A second
/// parameter is a parameter of `known` at the start of a word that
/// is not the first word of the value ([`later_words`],
/// [`parameter_at`]). The result is the name of that parameter.
///
/// Periphery reads such a text as one value (`local=x.env uid=1000`,
/// `timeout=5s,bearer=...`). As a result, the second parameter has
/// no effect, and the first one has a value that its author did not
/// give. A word with `=` that is not a parameter of `known` is not
/// found: a path and a url can have such a word.
pub(crate) fn parameter_in_a_value<'a>(
  value: &str,
  known: &[&'a str],
  separators: &[char],
) -> Option<&'a str> {
  later_words(value, separators)
    .find_map(|at| parameter_at(&value[at..], known))
}

/// Makes the error of a spec that has the parameter `found` in the
/// value of the parameter `key` ([parameter_in_a_value]). The error
/// has `key` only when it reads as a parameter name
/// ([reads_as_key]). It does not have the value.
pub(crate) fn second_parameter_error(
  key: &str,
  found: &str,
) -> anyhow::Error {
  if reads_as_key(key) {
    anyhow!(
      "Invalid spec parameter {key}= | its value has '{found}=' in it: put '|' before {found}="
    )
  } else {
    anyhow!(
      "Invalid spec parameter (not shown: it does not read as a parameter name) | its value has '{found}=' in it: put '|' before {found}="
    )
  }
}

/// Makes sure that no value of a mount spec has a second parameter
/// in it ([parameter_in_a_value]). The `|` before that parameter is
/// not there (`local=x.env uid=1000`), or the spec has `,` in its
/// position (`local=x.env,uid=1000`).
fn no_parameter_in_a_value(
  pairs: &[(&str, &str)],
) -> anyhow::Result<()> {
  let known = mount_params().collect::<Vec<_>>();
  for (key, value) in pairs {
    if let Some(found) =
      parameter_in_a_value(value, &known, &SEPARATORS)
    {
      return Err(second_parameter_error(key, found));
    }
  }
  Ok(())
}

/// Finds a parameter of a mount in the source of a mount spec, also
/// as its first word ([`later_words`], [`parameter_at`]). The source
/// is the text before the first `|`. A spec with `,` in the position
/// of each `|` has its parameters there (`app,kind=fuse`). In a
/// variable, `;` is between two specs. With `;` in the position of a
/// `|`, the text after it is a spec with a parameter as its source
/// (`app|local=/x;uid=1000`).
fn parameter_in_a_source(source: &str) -> Option<&'static str> {
  let known = mount_params().collect::<Vec<_>>();
  std::iter::once(0)
    .chain(later_words(source, &SEPARATORS))
    .find_map(|at| parameter_at(&source[at..], &known))
}

/// The error of a source with the parameter `found` in it. The error
/// does not have the source.
fn parameter_in_the_source(found: &str) -> anyhow::Error {
  anyhow!(
    "Invalid spec | the text before its first '|' has '{found}=' in it: put '|' before {found}= (in a variable, ';' is between two specs)"
  )
}

/// Makes sure that the source of a filesystem spec has no parameter
/// of a mount in it ([parameter_in_a_source]). The source is the
/// name or the id of the filesystem.
///
/// The name of a filesystem can have `=` and a space. Do not call
/// this function for a name that Core lists.
pub(crate) fn no_parameter_in_the_filesystem(
  source: &str,
) -> anyhow::Result<()> {
  match parameter_in_a_source(source) {
    Some(found) => Err(parameter_in_the_source(found)),
    None => Ok(()),
  }
}

/// Makes sure that the source of an environment spec has the names
/// of environments only. The source is the text before the first
/// `|`. No environment has `=` in its name. A source with `=` has a
/// parameter in it ([parameter_in_a_source]), or it is not a source.
/// The error does not have the source.
pub(crate) fn no_parameter_in_the_environments(
  source: &str,
) -> anyhow::Result<()> {
  match parameter_in_a_source(source) {
    Some(found) => Err(parameter_in_the_source(found)),
    None if source.contains('=') => Err(anyhow!(
      "Invalid spec | the text before its first '|' has '=' in it: no environment has '=' in its name (in a variable, ';' is between two specs)"
    )),
    None => Ok(()),
  }
}

/// Gives the position of the first word of `text` that has `=`
/// ([`later_words`]). The label of a mount spec does not show its
/// source from that word ([spec_label]).
fn word_with_an_equals_sign(text: &str) -> Option<usize> {
  std::iter::once(0)
    .chain(later_words(text, &SEPARATORS))
    .find(|at| {
      let word = &text[*at..];
      let end = word
        .find(|c: char| c.is_whitespace() || SEPARATORS.contains(&c))
        .unwrap_or(word.len());
      word[..end].contains('=')
    })
}

/// Tells if `url` reads as one url, for a label and for an error.
/// The url has no control character. Its text before the query has
/// no space, no `=` and no `\`, and its fragment has none. The query
/// is not examined: [mogh_logger::redact_url_credentials] does not
/// show it. A different text is possibly more than a url
/// (`tcp://proxy:2375 token`, `https://x/hook&bearer=...`).
pub(crate) fn reads_as_a_url(url: &str) -> bool {
  let (head, tail) = match url.find(['?', '#']) {
    Some(at) => url.split_at(at),
    None => (url, ""),
  };
  let fragment =
    tail.split_once('#').map_or("", |(_, fragment)| fragment);
  let plain = |text: &str| {
    !text.contains(|c: char| {
      c.is_whitespace() || matches!(c, '=' | '\\')
    })
  };
  !url.contains(char::is_control) && plain(head) && plain(fragment)
}

/// Writes a url for an error. The result is the url with its
/// credentials and its query redacted, and only when the text reads
/// as one url ([reads_as_a_url]). If not, the result gives only the
/// number of its characters.
pub(crate) fn shown_url(url: &str) -> String {
  if reads_as_a_url(url) {
    mogh_logger::redact_url_credentials(url)
  } else {
    format!("<not shown: {} characters>", url.chars().count())
  }
}

/// Writes the name of a filesystem that Core does not list, for an
/// error. A name with `=` is not shown: it is possibly not a name
/// (`token=...`, the text after a `;` in a variable). The result
/// then gives only the number of its characters.
pub(crate) fn shown_name(name: &str) -> String {
  if name.contains(|c: char| c == '=' || c.is_control()) {
    format!("<not shown: {} characters>", name.chars().count())
  } else {
    name.to_string()
  }
}

/// The names of each parameter of a mount spec, for [spec_label].
fn mount_params() -> impl Iterator<Item = &'static str> {
  [
    FILESYSTEM_PARAMS,
    FILESYSTEM_KUBERNETES_PARAMS,
    ENVIRONMENT_PARAMS,
    ENVIRONMENT_KUBERNETES_PARAMS,
  ]
  .into_iter()
  .flatten()
  .copied()
}

/// [parse_kv_pairs] as a `key -> value` map. A parameter that is in
/// the spec two times is an error (`rw=true|rw=false`): only one of
/// the two values can have an effect. A value with a second
/// parameter in it is also an error ([no_parameter_in_a_value]).
fn parse_kv_map(rest: &str) -> anyhow::Result<HashMap<&str, &str>> {
  let pairs = parse_kv_pairs(rest)?;
  no_parameter_in_a_value(&pairs)?;
  let mut kv_map = HashMap::new();
  for (key, value) in pairs {
    if kv_map.insert(key, value).is_some() {
      return Err(if reads_as_key(key) {
        anyhow!(
          "Invalid spec | it gives {key}= more than one time: give it one time"
        )
      } else {
        anyhow!(
          "Invalid spec | it gives a parameter more than one time (not shown: it does not read as a parameter name)"
        )
      });
    }
  }
  Ok(kv_map)
}

/// The names of the parameters of a filesystem spec that have more
/// than one name ([one_name]).
const FILESYSTEM_NAMES: &[&[&str]] = &[
  &["remote", "path", "folder", "file"],
  &["kind", "type"],
  &["local", "mount"],
  &["env", "envs", "environments"],
  &["sync", "interval"],
  &["namespace", "ns"],
];

/// The names of the parameters of an environment spec that have
/// more than one name ([one_name]). `keys=` and `key=` are not in
/// the list: [selections] counts them.
const ENVIRONMENT_NAMES: &[&[&str]] = &[
  &["kind", "format"],
  &["local", "mount"],
  &["mode", "perm"],
  &["sync", "interval"],
  &["secret", "name"],
  &["namespace", "ns"],
];

/// Makes sure that a spec gives each parameter with one of its
/// names only. `names` has the names of each parameter that has more
/// than one name. A spec with two names of one parameter
/// (`remote=a|path=b`) is an error, as a parameter that is in the
/// spec two times ([parse_kv_map]).
fn one_name(
  kv_map: &HashMap<&str, &str>,
  names: &[&[&str]],
) -> anyhow::Result<()> {
  for names in names {
    let mut given =
      names.iter().filter(|name| kv_map.contains_key(**name));
    if let (Some(first), Some(second)) = (given.next(), given.next())
    {
      return Err(anyhow!(
        "Invalid spec | {first}= and {second}= are two names of one parameter: give one of them"
      ));
    }
  }
  Ok(())
}

/// The two spellings of the parameter that selects the secrets of
/// an environment mount ([parse_keys]).
const KEYS_PARAMS: [&str; 2] = ["keys", "key"];

/// Tells if `name` is the parameter that selects the secrets of an
/// environment mount ([KEYS_PARAMS]).
pub(crate) fn selects_secrets(name: &str) -> bool {
  KEYS_PARAMS.contains(&name)
}

/// Writes the names of a `keys=` value (`value`) in one sequence,
/// with `,` between them: no spaces, no empty name, and each name
/// one time. The result is an empty text for a value with no name.
///
/// A workload and a Swarm secret declare their mount in a spec. Two
/// specs with the same secrets are then the same mount, also with
/// the names in a different sequence
/// ([crate::declared::kubernetes], [crate::declared::swarm]).
pub(crate) fn canonical_key_names(value: &str) -> String {
  let mut names = value
    .split(',')
    .map(str::trim)
    .filter(|name| !name.is_empty())
    .collect::<Vec<_>>();
  names.sort_unstable();
  names.dedup();
  names.join(",")
}

/// The maximum number of names in `keys=`. Core refuses a read with
/// more names in its `keys`.
const MAX_KEYS: usize = 1024;
/// The maximum length of a name in `keys=`, in bytes. No secret has
/// a longer name, and Core refuses a read with such a name.
const MAX_KEY_BYTES: usize = 1024;

/// The words of an error for a name that env syntax cannot hold
/// ([mogh_env_parser::representable_env_name]).
pub(crate) const NOT_AN_ENV_NAME: &str = "a name in an env file does not start with '#', 'export ' or a byte order mark, and has no '=' and no line break";

/// Counts the selections of secrets (`keys=`, `key=`) in the
/// parameters of a spec (`rest`).
///
/// A selection in a spelling that the parser does not read is an
/// error: capital letters (`Keys=`), or no `=` (`keys:A`, `keys A`,
/// `keys`). The parser refuses each parameter that it does not read
/// ([refuse_unknown_params], [parse_kv_pairs]). The error of this
/// function tells how to write the selection.
fn selections(rest: &str) -> anyhow::Result<usize> {
  let mut count = 0;
  for parameter in rest.split('|').map(str::trim) {
    let (name, read) = match parameter.split_once('=') {
      Some((name, _)) => {
        let name = name.trim();
        (name, KEYS_PARAMS.contains(&name))
      }
      // The first word of a parameter with no `=`.
      None => (
        parameter
          .split(|c: char| !c.is_ascii_alphabetic())
          .next()
          .unwrap_or_default(),
        false,
      ),
    };
    if read {
      count += 1;
    } else if KEYS_PARAMS
      .iter()
      .any(|known| name.eq_ignore_ascii_case(known))
    {
      // The text of the parameter is not in the message: it is
      // possibly not the name of a secret.
      return Err(anyhow!(
        "Invalid spec | a parameter reads as keys= in a spelling that Periphery does not read: write keys=NAME,NAME in lower case, with '='"
      ));
    }
  }
  Ok(count)
}

/// Reads `keys=` (or `key=`) of an environment spec: the names of
/// the secrets that the mount gets, with `,` between two names. A
/// name is the name of the secret in Cicada. The result has each
/// name one time, in the sequence of the spec. The result is `None`
/// for a spec with no `keys=`: the mount then gets each secret of
/// the environments.
///
/// A value with no name is an error: a mount with no secrets has no
/// use. A secret with `,` or `|` in its name cannot be in the list.
/// More than [MAX_KEYS] names, or a name of more than
/// [MAX_KEY_BYTES] bytes, is also an error: Core refuses a read with
/// such `keys`, and the mount cannot complete a sync.
///
/// In a secret directory, each name must get a file of its own. In
/// a Kubernetes Secret, each name must get a key of its own
/// (`format`). Two names can get the same file or the same key
/// (`app/db` and `app_db`). A name can also be too long for a file
/// or a key. The mount then cannot have each secret of the list: the
/// result is an error.
///
/// An env file has each name as it is. A name that env syntax cannot
/// hold is an error ([mogh_env_parser::representable_env_name]): the
/// file cannot have a line for it.
fn parse_keys(
  kv_map: &HashMap<&str, &str>,
  format: EnvironmentFormat,
) -> anyhow::Result<Option<Vec<String>>> {
  let Some((key, value)) = spec_param(kv_map, &KEYS_PARAMS) else {
    return Ok(None);
  };
  let mut names = Vec::<String>::new();
  for name in value.split(',').map(str::trim) {
    if !name.is_empty() && !names.iter().any(|known| known == name) {
      names.push(name.to_string());
    }
  }
  if names.is_empty() {
    return Err(anyhow!(
      "Invalid {key}= | it gives no name: give the names of the secrets with ',' between them, or remove {key}= to get each secret of the environments"
    ));
  }
  // A name that is a parameter of a mount with `=`
  // (`keys=A,sync=5m`): the `|` before that parameter is not there.
  // A workload gives its names in a different sequence
  // (canonical_key_names), and such a name can be the first one
  // there.
  let known = mount_params().collect::<Vec<_>>();
  if let Some(found) =
    names.iter().find_map(|name| parameter_at(name, &known))
  {
    return Err(second_parameter_error(key, found));
  }
  if names.len() > MAX_KEYS {
    return Err(anyhow!(
      "Invalid {key}= | it gives {} names: the maximum is {MAX_KEYS}",
      names.len()
    ));
  }
  // The name is not in the message: it is too long for a line.
  if let Some(name) =
    names.iter().find(|name| name.len() > MAX_KEY_BYTES)
  {
    return Err(anyhow!(
      "Invalid {key}= | a name has {} bytes: no secret has a name of more than {MAX_KEY_BYTES} bytes",
      name.len()
    ));
  }
  let mut written = HashMap::<String, &str>::new();
  for name in &names {
    // The file or the key that the mount has for the name.
    let (written_as, what) = match format {
      EnvironmentFormat::EnvFile => {
        if !mogh_env_parser::representable_env_name(name) {
          return Err(anyhow!(
            "Invalid {key}= | an env file cannot have the secret \"{}\": {NOT_AN_ENV_NAME}",
            shown(name)
          ));
        }
        continue;
      }
      EnvironmentFormat::Dir => (
        crate::environment::file_name_of_secret(name).ok_or_else(
          || {
            anyhow!(
              "Invalid {key}= | the mount cannot have a file for the secret \"{}\": its name is too long for a file name, or Periphery keeps the name for its own files",
              shown(name)
            )
          },
        )?,
        "file",
      ),
      EnvironmentFormat::Kubernetes => (
        crate::environment::key_of_secret(name).ok_or_else(|| {
          anyhow!(
            "Invalid {key}= | the mount cannot have a key for the secret \"{}\": its name is too long for a key",
            shown(name)
          )
        })?,
        "key",
      ),
    };
    if let Some(other) = written.insert(written_as.clone(), name) {
      return Err(anyhow!(
        "Invalid {key}= | the secrets \"{}\" and \"{}\" get the same {what} \"{}\": give only one of them",
        shown(other),
        shown(name),
        shown(&written_as)
      ));
    }
  }
  Ok(Some(names))
}

/// Reads a boolean parameter: `true` or `false`, in capital or small
/// letters. The result is `default` for a spec with no such
/// parameter. A different value is an error. If Periphery used the
/// default for it, an error in the spelling (`interpolated=flase`)
/// gives the opposite effect.
fn parse_bool(
  kv_map: &HashMap<&str, &str>,
  key: &str,
  default: bool,
) -> anyhow::Result<bool> {
  parse_bool_value(key, kv_map.get(key).copied(), default)
}

/// Refer to [parse_bool].
pub(crate) fn parse_bool_value(
  key: &str,
  value: Option<&str>,
  default: bool,
) -> anyhow::Result<bool> {
  match value {
    None => Ok(default),
    Some(value) => match value.to_ascii_lowercase().as_str() {
      "true" => Ok(true),
      "false" => Ok(false),
      _ => Err(anyhow!(
        "Invalid {key}={} | expected true or false",
        shown(value)
      )),
    },
  }
}

/// The parameters a tmpfs or FUSE filesystem mount takes, aliases
/// included (see [FilesystemMountOptions::parse]).
pub(crate) const FILESYSTEM_PARAMS: &[&str] = &[
  "remote",
  "path",
  "folder",
  "file",
  "kind",
  "type",
  "local",
  "mount",
  "rw",
  "interpolated",
  "env",
  "envs",
  "environments",
  "uid",
  "gid",
  "allow",
  "sync",
  "interval",
  "clear",
  "transport",
];

/// The parameters a `kind=kubernetes` filesystem mount takes,
/// aliases included (see [FilesystemMountOptions::parse_kubernetes]).
/// `local=`, `rw=` and the file parameters (`uid=`, `gid=`,
/// `allow=`, `clear=`) are in the list: the parser refuses them with
/// an error of their own.
pub(crate) const FILESYSTEM_KUBERNETES_PARAMS: &[&str] = &[
  "remote",
  "path",
  "folder",
  "file",
  "kind",
  "type",
  "secret",
  "configmap",
  "namespace",
  "ns",
  "secret_type",
  "interpolated",
  "env",
  "envs",
  "environments",
  "sync",
  "interval",
  "transport",
  "local",
  "mount",
  "rw",
  "uid",
  "gid",
  "allow",
  "clear",
];

/// The parameters an environment file or secret directory mount
/// takes, aliases included (see [EnvironmentMountOptions::parse]).
pub(crate) const ENVIRONMENT_PARAMS: &[&str] = &[
  "kind",
  "format",
  "local",
  "mount",
  "uid",
  "gid",
  "mode",
  "perm",
  "sync",
  "interval",
  "clear",
  "transport",
  "keys",
  "key",
];

/// The parameters a `kind=kubernetes` environment mount takes,
/// aliases included (see [EnvironmentMountOptions::parse_kubernetes]).
/// `local=` and the file parameters (`uid=`, `gid=`, `mode=`,
/// `clear=`) are in the list: the parser refuses them with an error
/// of their own.
pub(crate) const ENVIRONMENT_KUBERNETES_PARAMS: &[&str] = &[
  "kind",
  "format",
  "secret",
  "name",
  "namespace",
  "ns",
  "secret_type",
  "keys",
  "key",
  "sync",
  "interval",
  "transport",
  "local",
  "mount",
  "uid",
  "gid",
  "mode",
  "perm",
  "clear",
];

/// The parameters of a spec its kind of mount does not take (not in
/// `takes`), sorted: a typo (`uuid=`, `intepolated=`), or one of
/// another kind of mount (`mode=` on a filesystem mount, whose files
/// take Cicada's perm; `allow=` on an environment mount).
fn unknown_params<'a>(
  kv_map: &HashMap<&'a str, &str>,
  takes: &[&str],
) -> Vec<&'a str> {
  let mut unknown = kv_map
    .keys()
    .copied()
    .filter(|key| !takes.contains(key))
    .collect::<Vec<_>>();
  unknown.sort_unstable();
  unknown
}

/// Rejects a spec that has a parameter of [unknown_params], as the
/// hook specs do. If Periphery only gave a warning, an error in the
/// spelling of a parameter changes the effect of the spec. The mount
/// keeps the default owner or mode. `intepolated=false` gives the
/// secrets and not the templates. `kyes=` gives each secret of the
/// environments.
///
/// The error shows a parameter only when it reads as a parameter
/// name ([reads_as_key]). `mount` is the mount of the spec as the
/// configuration gives it (`filesystem app`, `environment app/prod`).
/// `hint` tells the parameters of this type of mount.
fn refuse_unknown_params(
  kv_map: &HashMap<&str, &str>,
  takes: &[&str],
  mount: &str,
  hint: &str,
) -> anyhow::Result<()> {
  let unknown = unknown_params(kv_map, takes);
  if unknown.is_empty() {
    return Ok(());
  }
  Err(anyhow!(
    "The {mount} mount does not take the spec parameter(s) {} | {hint}",
    names_for_an_error(&unknown)
  ))
}

/// Writes the names of the parameters `unknown` for an error:
/// `'kyes=', 'uuid='`. A name is in the text only when it reads as a
/// parameter name ([reads_as_key]). The text gives the number of the
/// other names.
pub(crate) fn names_for_an_error(unknown: &[&str]) -> String {
  let shown = unknown
    .iter()
    .filter(|key| reads_as_key(key))
    .map(|key| format!("'{key}='"))
    .collect::<Vec<_>>();
  let hidden = unknown.len() - shown.len();
  match (shown.is_empty(), hidden) {
    (false, 0) => shown.join(", "),
    (false, _) => format!(
      "{} and {hidden} more (not shown: they do not read as parameter names)",
      shown.join(", ")
    ),
    (true, _) => format!(
      "{hidden} parameter(s) (not shown: they do not read as parameter names)"
    ),
  }
}

/// The first of `keys` present in a spec, with the key as the spec
/// spelled it, so a refusal can name the parameter that was used.
/// The primary spelling comes first and wins when a spec gives both.
fn spec_param<'a>(
  kv_map: &HashMap<&'a str, &'a str>,
  keys: &[&'static str],
) -> Option<(&'static str, &'a str)> {
  keys
    .iter()
    .find_map(|key| kv_map.get(*key).map(|value| (*key, *value)))
}

/// The `local=` (or `mount=`) parameter. An absolute value is taken
/// as is, without `..`: every check on a mountpoint (never the
/// mount root or one of its parents, never inside another mount, a
/// secret directory's foreign entries) compares paths component by
/// component, so `/run/cicada/..` would pass them all while meaning
/// `/run`. A relative one resolves under the mount root (for
/// filesystems, under the filesystem's own directory there), so it
/// must stay inside: `..` would escape it, defeating the
/// per-filesystem layout. Only plain name components are accepted
/// below the root. An empty value is refused rather than silently
/// meaning "the directory it would have resolved under".
fn validate_relative_mount<'a>(
  key: &str,
  mount: &'a str,
) -> anyhow::Result<&'a Path> {
  if mount.is_empty() {
    return Err(anyhow!(
      "Invalid empty {key}= | remove the parameter to use the default mountpoint, or give it a path"
    ));
  }
  let path = Path::new(mount);
  if path.is_absolute() {
    if has_parent_dir(path) {
      return Err(anyhow!(
        "Invalid {key}={} | an absolute mountpoint may not contain '..', which the checks on mountpoints cannot see through | give the path without it",
        shown(mount)
      ));
    }
    return Ok(path);
  }
  if path.components().any(|component| {
    !matches!(component, Component::Normal(_) | Component::CurDir)
  }) {
    return Err(anyhow!(
      "Invalid {key}={} | a relative mountpoint resolves under the mount root and may not contain '..' | use an absolute path to mount elsewhere",
      shown(mount)
    ));
  }
  Ok(path)
}

/// The filesystem name as Core reports it, used as the mount's own
/// directory below the mount root. Core validates the name on
/// write, but it decides where this device writes files, so a name
/// from an older Core (or one edited straight in the database) is
/// checked here as well: `../../root/.ssh` would otherwise point a
/// mount (with `rw=true`, a two way one) anywhere on the host. The
/// name is one entry of the mount root, so it follows the rule of
/// any entry a mount writes ([is_plain_file_name]), the length
/// included: Core does not limit it, but a longer entry cannot be
/// created. Only checked where the name places the mount: an
/// absolute `local=` does not use it.
///
/// [is_plain_file_name]: crate::filesystem::is_plain_file_name
fn validate_filesystem_name(name: &str) -> anyhow::Result<&Path> {
  if crate::filesystem::is_plain_file_name(name) {
    return Ok(Path::new(name));
  }
  Err(anyhow!(
    "Invalid filesystem name {:?} | it is mounted at <default_mount_root>/<name>, which requires a single plain path component (not empty, not '.' or '..', no '/' or NUL, at most {} bytes) | rename the filesystem in Cicada, or give the mount an absolute mount=",
    shown_name(name),
    crate::filesystem::NAME_MAX
  ))
}

/// A configured environment item (an id like `env_01...`, or a
/// path like `app/prod`) as a relative filesystem path, for the
/// default mountpoint of an environment mount. The item is sent to
/// Core verbatim; only when it decides where this device writes
/// files is it checked here, segment by segment: `..` or an empty
/// segment would otherwise place the file outside its directory
/// under the mount root. Unlike a filesystem name, the item may
/// hold several segments (the `/` of an environment path nests its
/// directories), so each segment between the `/`s follows the
/// entry rule of [is_plain_file_name]. Core enforces the same leaf
/// name rule (not empty, not `.` / `..`, no `/` or NUL) on
/// environment names, so a valid path always passes.
///
/// [is_plain_file_name]: crate::filesystem::is_plain_file_name
fn environment_path(item: &str) -> anyhow::Result<PathBuf> {
  let mut path = PathBuf::new();
  for segment in item.split('/') {
    if !crate::filesystem::is_plain_file_name(segment) {
      return Err(anyhow!(
        "Invalid environment {item:?} | it is mounted under <default_mount_root>/{item}, so every segment of the path must be a plain name (not empty, not '.' or '..', no NUL, at most {} bytes) | set an explicit mount= on this spec to place it elsewhere",
        crate::filesystem::NAME_MAX
      ));
    }
    path.push(segment);
  }
  Ok(path)
}

/// Gets the mountpoint of an environment mount with no `local=`.
///
/// One environment has its path as directories. The directory of
/// `app/prod` is `<root>/app/prod`, and its env file (`kind=file`) is
/// `<root>/app/prod/.env`. The two are in `<root>/app`, the
/// directory of the parent. A directory mount removes each file in
/// its directory that is not one of its secrets. Because of this,
/// Periphery rejects the mount of the child when the mount of the
/// parent is a directory (refer to `refusal` in [crate::mount]). The
/// mountpoint of an env file mount is the file. With an env file
/// for the parent, Periphery accepts the mount of the child.
///
/// A mount of more than one environment has one directory below the
/// root. Its name has the environments with `-` between them, and
/// `-` for each `/` (`base,app/prod` gives `<root>/base-app-prod`).
/// It is better to give `local=` for such a mount.
/// [environment_path] examines each item first.
fn default_mountpoint(
  root: &Path,
  environments: &[String],
  format: EnvironmentFormat,
) -> anyhow::Result<PathBuf> {
  let paths = environments
    .iter()
    .map(|environment| environment_path(environment))
    .collect::<anyhow::Result<Vec<_>>>()?;
  let dir = match paths.as_slice() {
    [path] => root.join(path),
    _ => root.join(
      environments
        .iter()
        .map(|environment| environment.replace('/', "-"))
        .collect::<Vec<_>>()
        .join("-"),
    ),
  };
  Ok(match format {
    EnvironmentFormat::EnvFile => dir.join(".env"),
    EnvironmentFormat::Dir | EnvironmentFormat::Kubernetes => dir,
  })
}

/// Whether the path has a `..` component.
fn has_parent_dir(path: &Path) -> bool {
  path
    .components()
    .any(|component| component == Component::ParentDir)
}

/// The resolved mountpoint may not be the mount root itself, nor
/// one of its parents. A mount owns everything at its mountpoint:
/// a tmpfs filesystem mount prunes what is not in its source, a
/// secret directory holds exactly its secrets. So a mountpoint of
/// `/run/cicada` (or `/run`, or `/`) would put every other mount's
/// files, and whatever else lives there, under one mount's control.
/// Compared component by component, so a mount root holding `..`
/// is refused too (see [validate_relative_mount]).
fn validate_mountpoint(
  mountpoint: &Path,
  root: &Path,
) -> anyhow::Result<()> {
  if has_parent_dir(root) {
    return Err(anyhow!(
      "Invalid default_mount_root {root:?} | it may not contain '..', which the checks on mountpoints cannot see through | give the path without it"
    ));
  }
  if root.starts_with(mountpoint) {
    return Err(anyhow!(
      "Invalid mountpoint {mountpoint:?} | it is the mount root {root:?} itself, or one of its parents, which the mount would take ownership of | mount into a directory below the root instead"
    ));
  }
  Ok(())
}

/// The owner of a mount's files: its `uid=` / `gid=`, each
/// defaulting to periphery's own.
pub fn owner(uid: Option<u32>, gid: Option<u32>) -> (u32, u32) {
  (
    uid.unwrap_or_else(|| unsafe { libc::getuid() }),
    gid.unwrap_or_else(|| unsafe { libc::getgid() }),
  )
}

/// Reads the `uid=` and `gid=` parameters. A spec with no `gid=`
/// gets the value of `uid=` as its group. A value that is not a
/// number is an error. If Periphery used the default for it, the
/// files have the owner of Periphery.
fn parse_uid_gid(
  kv_map: &HashMap<&str, &str>,
) -> anyhow::Result<(Option<u32>, Option<u32>)> {
  let id = |key: &str| {
    kv_map
      .get(key)
      .map(|id| {
        id.parse::<u32>().map_err(|_| {
          anyhow!(
            "Invalid {key}={} | expected a numeric id",
            shown(id)
          )
        })
      })
      .transpose()
  };
  let uid = id("uid")?;
  // gid inherits uid if not defined
  let gid = id("gid")?.or(uid);
  Ok((uid, gid))
}

/// Reads the `sync=` (or `interval=`) parameter. The result is
/// `default_sync_interval` for a spec with no such parameter. A value
/// that is not a time (`30s`, `5m`) is an error. A time of zero is
/// also an error: with no time between two syncs, the mount sends
/// requests to Core with no stop.
fn parse_sync_interval(
  kv_map: &HashMap<&str, &str>,
) -> anyhow::Result<Duration> {
  let interval = match spec_param(kv_map, &["sync", "interval"]) {
    Some((key, interval)) => {
      let parsed = parse_duration(interval).map_err(|e| {
        anyhow!(
          "Invalid {key}={} | {}",
          shown(interval),
          cause(interval, &e, "expected a time like 30s, 5m or 2h")
        )
      })?;
      if parsed.is_zero() {
        return Err(anyhow!(
          "Invalid {key}={} | the minimum is one second",
          shown(interval)
        ));
      }
      parsed
    }
    None => default_sync_interval(),
  };
  // A zero interval would hot loop against Core.
  Ok(interval.max(Duration::from_secs(1)))
}

/// Reads the `clear=` parameter: the mount clears its files in the
/// shutdown unless the spec has `clear=false`.
fn parse_clear_on_shutdown(
  kv_map: &HashMap<&str, &str>,
) -> anyhow::Result<bool> {
  parse_bool(kv_map, "clear", true)
}

/// The `env=` (or `envs=` / `environments=`) parameter: the
/// secret environments, in application order. A name with `=` is an
/// error: no environment has `=` in its name. Such a text is
/// possibly the next parameter (`env=app/prod,uid=1000`), or not a
/// name. The error does not have it.
fn parse_environments(
  kv_map: &HashMap<&str, &str>,
) -> anyhow::Result<Vec<String>> {
  let Some((key, environments)) =
    spec_param(kv_map, &["env", "envs", "environments"])
  else {
    return Ok(Vec::new());
  };
  if environments.contains('=') {
    return Err(anyhow!(
      "Invalid {key}= | a name has '=' in it: no environment has '=' in its name, put '|' before the next parameter"
    ));
  }
  Ok(
    environments
      .split([',', '+'])
      .map(str::trim)
      .filter(|environment| !environment.is_empty())
      .map(String::from)
      .collect(),
  )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountKind {
  Tmpfs,
  Fuse,
  /// The files directly under the mounted path written into a
  /// Kubernetes Secret or ConfigMap, see
  /// [FilesystemMountOptions::kubernetes].
  Kubernetes,
}

impl From<MountKind> for cicada_client::api::ws::MountKind {
  fn from(kind: MountKind) -> Self {
    match kind {
      MountKind::Tmpfs => cicada_client::api::ws::MountKind::Tmpfs,
      MountKind::Fuse => cicada_client::api::ws::MountKind::Fuse,
      // The resolved options tell a ConfigMap from a Secret, see
      // [FilesystemMountOptions::ws_kind].
      MountKind::Kubernetes => {
        cicada_client::api::ws::MountKind::KubernetesSecret
      }
    }
  }
}

impl FromStr for MountKind {
  type Err = anyhow::Error;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    // Case insensitive like every other spec value (transport=,
    // rw=, the environment formats).
    match s.to_ascii_lowercase().as_str() {
      "tmpfs" => Ok(MountKind::Tmpfs),
      "fuse" => Ok(MountKind::Fuse),
      "kubernetes" | "k8s" => Ok(MountKind::Kubernetes),
      other => Err(anyhow!(
        "Unexpected mount kind: {} | expected tmpfs, fuse or kubernetes",
        shown(other)
      )),
    }
  }
}

/// The error of a filesystem mount spec with a filesystem that is
/// not in the list from Core. Core lists a filesystem for a device
/// only if the device has access to it. As a result, Periphery
/// cannot tell if the device has no access, or if the name is
/// incorrect.
///
/// The other parts of such a spec are correct: an error in them
/// comes before this error ([FilesystemMountOptions::parse]).
#[derive(Debug)]
pub struct NotListed {
  /// The name or the id that the spec gives.
  pub filesystem: String,
}

impl std::fmt::Display for NotListed {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "No filesystem found matching {}",
      shown_name(&self.filesystem)
    )
  }
}

impl std::error::Error for NotListed {}

/// The filesystem of a mount spec: its id and its name.
struct SpecFilesystem {
  id: FilesystemId,
  name: String,
}

impl FilesystemMountOptions {
  pub fn parse(
    filesystem_spec: &str,
    filesystems: &[FilesystemRecord],
  ) -> anyhow::Result<FilesystemMountOptions> {
    let filesystem_spec = filesystem_spec.trim();

    // A bare `name-or-id` spec is the same as one with no
    // parameters: every default applies, the mountpoint included.
    let (name_or_id, rest) = filesystem_spec
      .split_once('|')
      .map(|(f, s)| (f.trim(), s.trim()))
      .unwrap_or((filesystem_spec, ""));

    // An id wins over a name spelling it, as in Core: a name is any
    // single component, an id's included, and one write grant is
    // enough to rename a filesystem. Matched in one pass (in Core's
    // list order, by name), a filesystem renamed to another's id
    // would take over that one's mounts.
    let listed =
      filesystems.iter().find(|fs| fs.id.0 == name_or_id).or_else(
        || filesystems.iter().find(|fs| fs.name == name_or_id),
      );
    let Some(listed) = listed else {
      // The rest of the spec is parsed as for a filesystem with the
      // name the spec gives: a spec which is wrong whatever Core
      // lists says so now, not once the filesystem is granted.
      Self::parse_unlisted(filesystem_spec)?;
      return Err(
        NotListed {
          filesystem: name_or_id.to_string(),
        }
        .into(),
      );
    };
    Self::parse_options(
      name_or_id,
      rest,
      &SpecFilesystem {
        id: listed.id.clone(),
        name: listed.name.clone(),
      },
    )
  }

  /// Reads a filesystem mount spec with no list from Cicada. The
  /// function reads the first part of the spec as the name of the
  /// filesystem. The result has the mountpoint of the spec for a
  /// filesystem with that name.
  ///
  /// A spec can give the id of a filesystem and not its name. Without
  /// an absolute `local=`, the result then does not have the
  /// mountpoint of the mount: the default mountpoint has the name of
  /// the filesystem.
  pub fn parse_unlisted(
    filesystem_spec: &str,
  ) -> anyhow::Result<FilesystemMountOptions> {
    let filesystem_spec = filesystem_spec.trim();
    let (name_or_id, rest) = filesystem_spec
      .split_once('|')
      .map(|(f, s)| (f.trim(), s.trim()))
      .unwrap_or((filesystem_spec, ""));
    // The name of a filesystem that Core lists is correct as it is.
    // A different text is examined: `app,kind=fuse` is a spec with
    // `,` in the position of `|`.
    no_parameter_in_the_filesystem(name_or_id)?;
    Self::parse_options(
      name_or_id,
      rest,
      &SpecFilesystem {
        id: FilesystemId(name_or_id.to_string()),
        name: name_or_id.to_string(),
      },
    )
  }

  /// Reads the options of a filesystem mount spec: `rest` is the
  /// text after the name or the id (`name_or_id`), and `filesystem`
  /// is the filesystem of the spec.
  fn parse_options(
    name_or_id: &str,
    rest: &str,
    filesystem: &SpecFilesystem,
  ) -> anyhow::Result<FilesystemMountOptions> {
    let kv_map = parse_kv_map(rest)?;
    one_name(&kv_map, FILESYSTEM_NAMES)?;
    // `keys=` selects secrets of an environment. A filesystem spec
    // with it would get each file: Periphery does not write more
    // than a spec names.
    selections(rest)?;
    if let Some((key, _)) = spec_param(&kv_map, &KEYS_PARAMS) {
      return Err(anyhow!(
        "Invalid {key}= on a filesystem spec | {key}= selects the secrets of a Kubernetes Secret of environments: select a folder or a file of the filesystem with remote="
      ));
    }

    let path =
      spec_param(&kv_map, &["remote", "path", "folder", "file"])
        .map(|(_, path)| PathBuf::from(path));

    let kind = MountKind::from_str(
      kv_map
        .get("kind")
        .or(kv_map.get("type"))
        .unwrap_or(&"tmpfs"),
    )?;
    if kind == MountKind::Kubernetes {
      return Self::parse_kubernetes(filesystem, path, &kv_map);
    }
    refuse_unknown_params(
      &kv_map,
      FILESYSTEM_PARAMS,
      &format!("filesystem {}", shown_name(name_or_id)),
      match kind {
        MountKind::Fuse => {
          "a fuse mount takes remote=, local=, kind=, rw=, interpolated=, env=, uid=, gid=, allow=, transport="
        }
        _ => {
          "a tmpfs mount takes remote=, local=, kind=, rw=, interpolated=, env=, uid=, gid=, sync=, clear=, transport="
        }
      },
    )?;
    // A parameter that has no effect for this kind of mount is an
    // error, as a parameter of a different mount: with `allow=` on a
    // tmpfs mount, the users of the list cannot read the files.
    if kind == MountKind::Tmpfs && kv_map.contains_key("allow") {
      return Err(anyhow!(
        "Invalid allow= with kind=tmpfs | only the owner reads the files of a tmpfs mount: give the mount to the user that reads it with uid=, or use kind=fuse for more than one uid"
      ));
    }
    if kind == MountKind::Fuse
      && let Some((key, _)) =
        spec_param(&kv_map, &["sync", "interval", "clear"])
    {
      return Err(anyhow!(
        "Invalid {key}= with kind=fuse | a FUSE mount reads from Cicada at each open: it has no sync interval and no shutdown clear"
      ));
    }

    // Relative mountpoints resolve under the filesystem's own
    // directory in the mount root. Without a mountpoint, a remote
    // path is placed there under its own name, so eg. `path=a/b.yaml`
    // ends up at `$root/$name/b.yaml`. An absolute mountpoint owes
    // nothing to the name, which is then not checked.
    let root = &periphery_config().default_mount_root;
    let base = || -> anyhow::Result<PathBuf> {
      Ok(root.join(validate_filesystem_name(&filesystem.name)?))
    };
    let mountpoint = match spec_param(&kv_map, &["local", "mount"]) {
      Some((key, mount)) => {
        match validate_relative_mount(key, mount)? {
          mount if mount.is_absolute() => mount.to_path_buf(),
          mount => base()?.join(mount),
        }
      }
      None => match path.as_ref().and_then(|path| path.file_name()) {
        Some(name) => base()?.join(name),
        None => base()?,
      },
    };
    validate_mountpoint(&mountpoint, root)?;

    let rw = parse_bool(&kv_map, "rw", false)?;

    // The default is the opposite of rw: an editing surface works
    // on the raw templates, a read only mount gets resolved files.
    let interpolated = parse_bool(&kv_map, "interpolated", !rw)?;

    // Pushing interpolated contents back would overwrite the secret
    // templates in Cicada with the resolved secret values, so the
    // combination is rejected for every mount kind.
    if rw && interpolated {
      return Err(anyhow!(
        "mounts cannot combine rw=true with interpolated=true | local changes are written back to Cicada, which would leak interpolated secrets into the source files"
      ));
    }

    let environments = parse_environments(&kv_map)?;

    let (uid, gid) = parse_uid_gid(&kv_map)?;

    let allow = match kv_map.get("allow") {
      None => Vec::new(),
      Some(allow) => allow
        .split([',', '+'])
        // `1001, 1002` (natural in TOML and CICADA_FILESYSTEMS)
        // is two uids, as for env=.
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
          // `:rw` / `:ro` (case insensitive), read only by default.
          // A different text is an error: a typo must not give
          // write access, and its author must not think that it
          // gives write access.
          let (uid, rw) = match entry.split_once(':') {
            None => (entry, false),
            Some((uid, mode)) => {
              let (uid, mode) = (uid.trim(), mode.trim());
              if mode.eq_ignore_ascii_case("rw") {
                (uid, true)
              } else if mode.eq_ignore_ascii_case("ro") {
                (uid, false)
              } else {
                return Err(anyhow!(
                  "Invalid allow= entry {} | expected <uid>:rw or <uid>:ro",
                  shown(entry)
                ));
              }
            }
          };
          let uid = uid.parse::<u32>().map_err(|_| {
            anyhow!(
              "Invalid allow= entry {} | expected a numeric user id, with :rw or :ro after it if necessary",
              shown(entry)
            )
          })?;
          Ok((uid, rw))
        })
        .collect::<anyhow::Result<Vec<_>>>()?,
    };

    let sync_interval = parse_sync_interval(&kv_map)?;
    let clear_on_shutdown = parse_clear_on_shutdown(&kv_map)?;
    let transport = parse_transport(&kv_map)?;

    Ok(FilesystemMountOptions {
      name: filesystem.name.clone(),
      filesystem: filesystem.id.clone(),
      remote_path: path,
      local_mountpoint: mountpoint,
      kind,
      kubernetes: None,
      interpolated,
      environments,
      rw,
      uid,
      gid,
      allow,
      sync_interval,
      clear_on_shutdown,
      transport,
    })
  }

  /// A `kind=kubernetes` spec: the files directly under `remote=`
  /// (the whole filesystem's root without it) written into the
  /// Secret `secret=` or the ConfigMap `configmap=` (default: a
  /// Secret named after the filesystem, see
  /// [crate::kubernetes::default_secret_name]) in `namespace=`
  /// (default: `kubernetes_namespace`, else the pod's own), a
  /// Secret of `secret_type=` (default `Opaque`), interpolated with
  /// `env=` unless `interpolated=false`. Nothing is written to the
  /// device and nothing is written back: `local=` and `rw=true` are
  /// refused, and so are the file parameters (owner, allowed uids,
  /// the shutdown clear).
  fn parse_kubernetes(
    filesystem: &SpecFilesystem,
    path: Option<PathBuf>,
    kv_map: &HashMap<&str, &str>,
  ) -> anyhow::Result<FilesystemMountOptions> {
    use crate::kubernetes::{
      ENVIRONMENTS_ANNOTATION, FILESYSTEM_ANNOTATION, ObjectKind,
      ObjectTarget, PATH_ANNOTATION,
    };
    refuse_unknown_params(
      kv_map,
      FILESYSTEM_KUBERNETES_PARAMS,
      &format!("filesystem {}", shown_name(&filesystem.name)),
      "kind=kubernetes filesystem mounts take remote=, secret=, configmap=, namespace=, secret_type=, env=, interpolated=, sync=, transport=",
    )?;
    if let Some((key, _)) = spec_param(kv_map, &["local", "mount"]) {
      return Err(anyhow!(
        "Invalid {key}= with kind=kubernetes | the files are not mounted on the device: name the object with secret= or configmap= (and place it with namespace=)"
      ));
    }
    if parse_bool(kv_map, "rw", false)? {
      return Err(anyhow!(
        "Invalid rw=true with kind=kubernetes | nothing is written back from a Secret or ConfigMap"
      ));
    }
    for key in ["uid", "gid", "allow", "clear"] {
      if kv_map.contains_key(key) {
        return Err(anyhow!(
          "Invalid {key}= with kind=kubernetes | a Kubernetes Secret or ConfigMap has no owner, allowed uids or shutdown clear: remove the parameter"
        ));
      }
    }
    let object_name = |kind: ObjectKind, name: &str| {
      let name = name.trim();
      if crate::kubernetes::valid_name(name) {
        Ok(name.to_string())
      } else {
        Err(anyhow!(
          "Invalid {}={} | the name is a lowercase DNS subdomain name (alphanumerics, '-' and '.', at most 253 characters)",
          match kind {
            ObjectKind::Secret => "secret",
            ObjectKind::ConfigMap => "configmap",
          },
          shown(name)
        ))
      }
    };
    let (kind, name) =
      match (kv_map.get("secret"), kv_map.get("configmap")) {
        (Some(_), Some(_)) => {
          return Err(anyhow!(
            "Both secret= and configmap= in filesystem spec | a mount writes one object: give it one of them"
          ));
        }
        (Some(name), None) => {
          (ObjectKind::Secret, object_name(ObjectKind::Secret, name)?)
        }
        (None, Some(name)) => (
          ObjectKind::ConfigMap,
          object_name(ObjectKind::ConfigMap, name)?,
        ),
        (None, None) => (
          ObjectKind::Secret,
          crate::kubernetes::default_secret_name(std::slice::from_ref(
            &filesystem.name,
          ))
          .ok_or_else(|| {
            anyhow!(
              "No object name for filesystem {} | the name derived from the filesystem's is not a valid Secret name, set secret= or configmap= on this spec",
              shown_name(&filesystem.name)
            )
          })?,
        ),
      };
    let namespace =
      match kv_map.get("namespace").or(kv_map.get("ns")) {
        Some(namespace) => {
          let namespace = namespace.trim();
          if !crate::kubernetes::valid_label(namespace) {
            return Err(anyhow!(
              "Invalid namespace={} | a namespace is a lowercase DNS label (alphanumerics and '-', at most 63 characters)",
              shown(namespace)
            ));
          }
          namespace.to_string()
        }
        None => crate::kubernetes::default_namespace()?.ok_or_else(|| {
          anyhow!(
            "No namespace for the {kind} {name} | set namespace= on this spec, or kubernetes_namespace (CICADA_KUBERNETES_NAMESPACE); a pod knows its own"
          )
        })?,
      };
    let secret_type = match kv_map.get("secret_type") {
      Some(_) if kind == ObjectKind::ConfigMap => {
        return Err(anyhow!(
          "Invalid secret_type= with configmap= | a ConfigMap has no type: remove the parameter, or write a Secret with secret="
        ));
      }
      Some(secret_type) if !secret_type.trim().is_empty() => {
        secret_type.trim().to_string()
      }
      _ => String::from("Opaque"),
    };
    let environments = parse_environments(kv_map)?;
    let mut annotations =
      vec![(FILESYSTEM_ANNOTATION, filesystem.name.clone())];
    if let Some(path) = &path {
      annotations.push((PATH_ANNOTATION, path.display().to_string()));
    }
    if !environments.is_empty() {
      annotations
        .push((ENVIRONMENTS_ANNOTATION, environments.join(",")));
    }
    Ok(FilesystemMountOptions {
      name: filesystem.name.clone(),
      filesystem: filesystem.id.clone(),
      remote_path: path,
      local_mountpoint: PathBuf::from(format!("{namespace}/{name}")),
      kind: MountKind::Kubernetes,
      kubernetes: Some(ObjectTarget {
        kind,
        namespace,
        name,
        secret_type,
        annotations,
        owners: Vec::new(),
      }),
      interpolated: parse_bool(kv_map, "interpolated", true)?,
      environments,
      rw: false,
      uid: None,
      gid: None,
      allow: Vec::new(),
      sync_interval: parse_sync_interval(kv_map)?,
      clear_on_shutdown: false,
      transport: parse_transport(kv_map)?,
    })
  }

  /// The kind the mount is declared to Core as: a Kubernetes mount
  /// by the object it writes.
  pub fn ws_kind(&self) -> cicada_client::api::ws::MountKind {
    match self.kubernetes.as_ref().map(|target| target.kind) {
      Some(crate::kubernetes::ObjectKind::ConfigMap) => {
        cicada_client::api::ws::MountKind::KubernetesConfigMap
      }
      Some(crate::kubernetes::ObjectKind::Secret) => {
        cicada_client::api::ws::MountKind::KubernetesSecret
      }
      None => self.kind.into(),
    }
  }
}

impl FilesystemMountOptions {
  /// The mount declaration sent to Core over the websocket
  /// (event subscriptions + operator visibility).
  pub fn mount_info(&self) -> cicada_client::api::ws::MountInfo {
    cicada_client::api::ws::MountInfo {
      filesystem: Some(self.filesystem.0.clone()),
      environments: self.environments.clone(),
      kind: self.ws_kind(),
      mountpoint: self.local_mountpoint.display().to_string(),
      rw: self.rw,
    }
  }
}

/// A best-effort mount declaration straight from the raw specs,
/// for the first Hello: the resolved options need a Core
/// connection (filesystem list), which needs a Hello first. The
/// filesystem reference stays the raw configured string (id or
/// name — Core resolves either) and the mountpoint is
/// approximate; [crate::ws::set_mounts] replaces this with the
/// resolved declaration once mounting starts.
pub fn preliminary_mount_infos()
-> Vec<cicada_client::api::ws::MountInfo> {
  use cicada_client::api::ws as ws_api;
  let config = periphery_config();
  let mut mounts = Vec::new();
  for spec in crate::config::filesystem_specs() {
    let (name_or_id, rest) = spec
      .split_once('|')
      .map(|(f, s)| (f.trim(), s.trim()))
      .unwrap_or((spec, ""));
    // No check here: the parser of the spec gives the errors (see
    // FilesystemMountOptions::parse).
    let kv_map = lossy_kv_map(rest);
    let kind = kv_map
      .get("kind")
      .or(kv_map.get("type"))
      .and_then(|kind| MountKind::from_str(kind).ok())
      .unwrap_or(MountKind::Tmpfs);
    let rw = kv_map
      .get("rw")
      .is_some_and(|rw| rw.eq_ignore_ascii_case("true"));
    let environments =
      parse_environments(&kv_map).unwrap_or_default();
    mounts.push(ws_api::MountInfo {
      filesystem: Some(name_or_id.to_string()),
      environments,
      kind: if kind == MountKind::Kubernetes
        && kv_map.contains_key("configmap")
      {
        ws_api::MountKind::KubernetesConfigMap
      } else {
        kind.into()
      },
      mountpoint: config
        .default_mount_root
        .join(name_or_id)
        .display()
        .to_string(),
      rw,
    });
  }
  // Parsed once (the specs need no Core), so their warnings are
  // given once too.
  mounts.extend(
    crate::config::environment_mount_options()
      .iter()
      .map(EnvironmentMountOptions::mount_info),
  );
  mounts
}

/// How an environment mount lays its secrets out: on disk, or in a
/// cluster.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EnvironmentFormat {
  /// One file in `.env` syntax holding the secrets of the mount.
  EnvFile,
  /// A directory holding one file per secret, named after the
  /// secret and containing its value verbatim: the layout of
  /// docker secrets and Kubernetes secret volumes.
  ///
  /// A spec with no `kind=` has this layout.
  #[default]
  Dir,
  /// A Kubernetes `Secret` object holding one key per secret,
  /// written through the cluster's API (see
  /// [EnvironmentMountOptions::kubernetes]).
  Kubernetes,
}

impl EnvironmentFormat {
  /// The default file mode, `0400`, for the env file (one file
  /// carrying the secrets of the mount) and for each secret file alike: read
  /// only for the owner, as a read-only tmpfs mount delivers its
  /// files (see `mask_rw` in [crate::filesystem::tmpfs]). An
  /// environment mount never syncs an edit back, so a write by the
  /// application would only be clobbered by the next sync; without
  /// the write bit it fails at once instead. `mode=` widens it.
  pub const DEFAULT_MODE: u32 = 0o400;

  /// Lowercase label for logs, eg. `environment file`.
  pub fn label(self) -> &'static str {
    match self {
      EnvironmentFormat::EnvFile => "environment file",
      EnvironmentFormat::Dir => "secret directory",
      EnvironmentFormat::Kubernetes => "kubernetes secret",
    }
  }

  /// Sentence case label for logs, eg. `Environment file`.
  pub fn title(self) -> &'static str {
    match self {
      EnvironmentFormat::EnvFile => "Environment file",
      EnvironmentFormat::Dir => "Secret directory",
      EnvironmentFormat::Kubernetes => "Kubernetes Secret",
    }
  }
}

impl From<EnvironmentFormat> for cicada_client::api::ws::MountKind {
  fn from(format: EnvironmentFormat) -> Self {
    match format {
      EnvironmentFormat::EnvFile => {
        cicada_client::api::ws::MountKind::EnvFile
      }
      EnvironmentFormat::Dir => {
        cicada_client::api::ws::MountKind::SecretDir
      }
      EnvironmentFormat::Kubernetes => {
        cicada_client::api::ws::MountKind::KubernetesSecret
      }
    }
  }
}

impl FromStr for EnvironmentFormat {
  type Err = anyhow::Error;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    match s.to_ascii_lowercase().as_str() {
      "env" | "envfile" | "env-file" | "env_file" | "file" => {
        Ok(EnvironmentFormat::EnvFile)
      }
      "dir" | "directory" | "files" | "secrets" => {
        Ok(EnvironmentFormat::Dir)
      }
      "kubernetes" | "k8s" | "kubernetes-secret"
      | "kubernetes_secret" | "k8s-secret" => {
        Ok(EnvironmentFormat::Kubernetes)
      }
      other => Err(anyhow!(
        "Unexpected environment mount kind: {} | expected file, dir or kubernetes",
        shown(other)
      )),
    }
  }
}

/// Reads the `kind=` (or `format=`) parameter of an environment
/// spec. The result is a directory ([EnvironmentFormat::Dir]) for a
/// spec with no such parameter.
fn parse_environment_format(
  kv_map: &HashMap<&str, &str>,
) -> anyhow::Result<EnvironmentFormat> {
  kv_map
    .get("kind")
    .or(kv_map.get("format"))
    .map(|kind| kind.parse())
    .unwrap_or(Ok(EnvironmentFormat::default()))
}

/// Reads the `mode=` (or `perm=`) parameter: the octal mode of the
/// written file(s), eg. `0644` or `0o444`. The result is
/// [EnvironmentFormat::DEFAULT_MODE] for a spec with no such
/// parameter. A value that is not an octal mode is an error, and so
/// is a mode with a set-id bit or the sticky bit.
fn parse_file_mode(
  kv_map: &HashMap<&str, &str>,
) -> anyhow::Result<u32> {
  let Some((key, mode)) = spec_param(kv_map, &["mode", "perm"])
  else {
    return Ok(EnvironmentFormat::DEFAULT_MODE);
  };
  match u32::from_str_radix(mode.trim_start_matches("0o"), 8) {
    Ok(parsed) if parsed <= 0o777 => Ok(parsed),
    _ => Err(anyhow!(
      "Invalid {key}={} | expected an octal mode like 0644, with no set-id bit and no sticky bit",
      shown(mode)
    )),
  }
}

/// An environment mount: the merged secrets of one or more
/// environments, kept written to a file in `.env` syntax or to a
/// directory holding one file per secret (see [EnvironmentFormat]).
/// See the `environments` field of the periphery config.
#[derive(Debug, Clone)]
pub struct EnvironmentMountOptions {
  /// Display name for logs: the environments as configured,
  /// joined with `,`.
  pub name: String,
  /// The environments merged into the mount, each by id or path
  /// (`app/prod`: a child inherits its ancestors, so one path
  /// covers `app` too), passed to Core in order: later
  /// environments win on secret name collisions, and a child over
  /// its ancestors wherever they are listed.
  ///
  /// Without `local=`, one environment is written under its path
  /// (`<root>/app/prod`, or the file `<root>/app/prod/.env` with
  /// `kind=file`); several keep the `-` joined name with `/`
  /// replaced (`app/prod,app2/prod` →
  /// `<root>/app-prod-app2-prod`), so a multi-environment mount of
  /// paths should set `local=` explicitly.
  pub environments: Vec<String>,
  /// The layout the secrets are written in.
  pub format: EnvironmentFormat,
  /// The Kubernetes Secret the secrets are written into, for
  /// [EnvironmentFormat::Kubernetes] (and only then).
  pub kubernetes: Option<crate::kubernetes::ObjectTarget>,
  /// The names of the secrets that the mount gets (`keys=` or
  /// `key=`, refer to [parse_keys]). The value is `None` for a mount
  /// that gets each secret of its environments.
  ///
  /// A mount with names changes only when one of these secrets
  /// changes: a change of a different secret runs no change hook.
  pub keys: Option<Vec<String>>,
  /// The file the merged env file is written to, or the
  /// directory the secret files are written into. For a Kubernetes
  /// Secret, `<namespace>/<name>`: never a path on the device, but
  /// what names the mount in logs, hook selectors, the declaration
  /// to Core and the duplicate check.
  pub local_mountpoint: PathBuf,
  pub uid: Option<u32>,
  pub gid: Option<u32>,
  /// The mode of the written file(s), default `0400`.
  pub file_mode: u32,
  /// How often the file is re-fetched from Core.
  pub sync_interval: Duration,
  /// Whether the file contents are cleared (truncated) on shutdown.
  pub clear_on_shutdown: bool,
  /// Which transport this mount's Core requests ride.
  pub transport: Transport,
}

impl EnvironmentMountOptions {
  /// The name of the mount in the log: its layout, its environments,
  /// and its selection (`environment file app/prod (keys=A,B)`).
  pub fn label(&self) -> String {
    format!(
      "{} {}{}",
      self.format.label(),
      self.name,
      self.selection()
    )
  }

  /// The part of the name of the mount that tells its `keys=`
  /// (` (keys=A,B)`). The result is an empty text for a mount with
  /// no `keys=`.
  ///
  /// Different mounts can have the same environments and different
  /// secrets. With this text, the lines of the log and of the
  /// refused marker tell which selection they are for.
  pub fn selection(&self) -> String {
    match &self.keys {
      // A name with `=` is not shown: it is possibly not a name
      // (shown_name).
      Some(keys) => format!(
        " (keys={})",
        keys
          .iter()
          .map(|name| shown_name(name))
          .collect::<Vec<_>>()
          .join(",")
      ),
      None => String::new(),
    }
  }

  pub fn parse(
    environment_spec: &str,
  ) -> anyhow::Result<EnvironmentMountOptions> {
    let environment_spec = environment_spec.trim();
    let (names, rest) = environment_spec
      .split_once('|')
      .map(|(names, rest)| (names.trim(), rest.trim()))
      .unwrap_or((environment_spec, ""));
    // The name of an environment has no `=`.
    no_parameter_in_the_environments(names)?;

    let environments = names
      .split([',', '+'])
      .map(str::trim)
      .filter(|environment| !environment.is_empty())
      .map(String::from)
      .collect::<Vec<_>>();
    if environments.is_empty() {
      return Err(anyhow!("No environments in spec"));
    }

    // A spec gives the selection of its secrets one time. With two
    // of them, the last one is not always the one that its author
    // has in mind, and it can give more secrets.
    if selections(rest)? > 1 {
      return Err(anyhow!(
        "Invalid spec | it gives keys= more than one time: give the names of the secrets in one keys=, with ',' between them"
      ));
    }
    let kv_map = parse_kv_map(rest)?;
    one_name(&kv_map, ENVIRONMENT_NAMES)?;
    let format = parse_environment_format(&kv_map)?;
    if format == EnvironmentFormat::Kubernetes {
      return Self::parse_kubernetes(environments, &kv_map);
    }
    refuse_unknown_params(
      &kv_map,
      ENVIRONMENT_PARAMS,
      &format!("environment {}", environments.join(",")),
      "env and dir mounts take kind=, local=, uid=, gid=, mode=, keys=, sync=, clear=, transport=",
    )?;
    let keys = parse_keys(&kv_map, format)?;

    // Relative mountpoints resolve under the mount root. Without a
    // mountpoint, the file (or directory) is named after the
    // environments.
    let root = &periphery_config().default_mount_root;
    let local_mountpoint =
      match spec_param(&kv_map, &["local", "mount"]) {
        Some((key, mount)) => {
          root.join(validate_relative_mount(key, mount)?)
        }
        None => default_mountpoint(root, &environments, format)?,
      };
    validate_mountpoint(&local_mountpoint, root)?;

    let (uid, gid) = parse_uid_gid(&kv_map)?;

    Ok(EnvironmentMountOptions {
      name: environments.join(","),
      environments,
      format,
      kubernetes: None,
      keys,
      local_mountpoint,
      uid,
      gid,
      file_mode: parse_file_mode(&kv_map)?,
      sync_interval: parse_sync_interval(&kv_map)?,
      clear_on_shutdown: parse_clear_on_shutdown(&kv_map)?,
      transport: parse_transport(&kv_map)?,
    })
  }

  /// A `kind=kubernetes` spec: the Secret `secret=` (default: a
  /// name derived from the environments, see
  /// [crate::kubernetes::default_secret_name]) in `namespace=`
  /// (default: the pod's own, see
  /// [crate::kubernetes::default_namespace]), of `secret_type=`
  /// (default `Opaque`). The names go into API paths, so they are
  /// held to the API's rules here. Nothing is written to the
  /// device: `local=` is refused, and so are the file parameters
  /// (owner, mode, the shutdown clear).
  fn parse_kubernetes(
    environments: Vec<String>,
    kv_map: &HashMap<&str, &str>,
  ) -> anyhow::Result<EnvironmentMountOptions> {
    refuse_unknown_params(
      kv_map,
      ENVIRONMENT_KUBERNETES_PARAMS,
      &format!("environment {}", environments.join(",")),
      "kind=kubernetes environment mounts take secret=, namespace=, secret_type=, keys=, sync=, transport=",
    )?;
    if let Some((key, _)) = spec_param(kv_map, &["local", "mount"]) {
      return Err(anyhow!(
        "Invalid {key}= with kind=kubernetes | a Kubernetes Secret is not mounted on the device: name it with secret= (and place it with namespace=)"
      ));
    }
    for key in ["uid", "gid", "mode", "perm", "clear"] {
      if kv_map.contains_key(key) {
        return Err(anyhow!(
          "Invalid {key}= with kind=kubernetes | a Kubernetes Secret has no owner, mode or shutdown clear: remove the parameter"
        ));
      }
    }
    let name = match kv_map.get("secret").or(kv_map.get("name")) {
      Some(name) => {
        let name = name.trim();
        if !crate::kubernetes::valid_name(name) {
          return Err(anyhow!(
            "Invalid secret={} | a Secret's name is a lowercase DNS subdomain name (alphanumerics, '-' and '.', at most 253 characters)",
            shown(name)
          ));
        }
        name.to_string()
      }
      None => crate::kubernetes::default_secret_name(&environments)
        .ok_or_else(|| {
          anyhow!(
            "No Secret name for environments {} | the name derived from them is not a valid Secret name, set secret= on this spec",
            environments.join(",")
          )
        })?,
    };
    let namespace =
      match kv_map.get("namespace").or(kv_map.get("ns")) {
        Some(namespace) => {
          let namespace = namespace.trim();
          if !crate::kubernetes::valid_label(namespace) {
            return Err(anyhow!(
              "Invalid namespace={} | a namespace is a lowercase DNS label (alphanumerics and '-', at most 63 characters)",
              shown(namespace)
            ));
          }
          namespace.to_string()
        }
        None => crate::kubernetes::default_namespace()?.ok_or_else(|| {
          anyhow!(
            "No namespace for the Secret {name} | set namespace= on this spec, or kubernetes_namespace (CICADA_KUBERNETES_NAMESPACE); a pod knows its own"
          )
        })?,
      };
    let secret_type = kv_map
      .get("secret_type")
      .map(|secret_type| secret_type.trim())
      .filter(|secret_type| !secret_type.is_empty())
      .unwrap_or("Opaque")
      .to_string();
    let keys = parse_keys(kv_map, EnvironmentFormat::Kubernetes)?;
    let mut annotations = vec![(
      crate::kubernetes::ENVIRONMENTS_ANNOTATION,
      environments.join(","),
    )];
    if let Some(keys) = &keys {
      annotations
        .push((crate::kubernetes::KEYS_ANNOTATION, keys.join(",")));
    }
    Ok(EnvironmentMountOptions {
      name: environments.join(","),
      local_mountpoint: PathBuf::from(format!("{namespace}/{name}")),
      kubernetes: Some(crate::kubernetes::ObjectTarget {
        kind: crate::kubernetes::ObjectKind::Secret,
        annotations,
        namespace,
        name,
        secret_type,
        owners: Vec::new(),
      }),
      keys,
      environments,
      format: EnvironmentFormat::Kubernetes,
      uid: None,
      gid: None,
      file_mode: EnvironmentFormat::DEFAULT_MODE,
      sync_interval: parse_sync_interval(kv_map)?,
      clear_on_shutdown: false,
      transport: parse_transport(kv_map)?,
    })
  }

  /// The mount declaration sent to Core over the websocket.
  pub fn mount_info(&self) -> cicada_client::api::ws::MountInfo {
    cicada_client::api::ws::MountInfo {
      filesystem: None,
      environments: self.environments.clone(),
      kind: self.format.into(),
      mountpoint: self.local_mountpoint.display().to_string(),
      rw: false,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn filesystems() -> [FilesystemRecord; 1] {
    filesystems_named("app")
  }

  fn filesystems_named(name: &str) -> [FilesystemRecord; 1] {
    [FilesystemRecord {
      checkpoint_retention: None,
      encryption_key_name: None,
      provider_name: None,
      id: FilesystemId("id-1".into()),
      name: name.into(),
      checkpointing: Default::default(),
      interpolation: Default::default(),
      encryption_key: None,
      unrotated_nodes: 0,
      capabilities: Vec::new(),
      provider: None,
      repo: None,
      link: None,
      git_ref: None,
      subpath: String::new(),
      source_environments: Vec::new(),
      synced_commit: None,
      last_sync: None,
      last_error: None,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    }]
  }

  /// A filesystem can be named after another's id (a single
  /// component, so a valid name), and renaming one takes only
  /// write access to it. A spec addressing a filesystem by id must
  /// still get that one, whichever is listed first (Core lists by
  /// name): an id wins over a name spelling it, as in Core.
  #[test]
  fn an_id_wins_over_a_name_spelling_it() {
    let [a] = filesystems_named("app");
    let [mut b] = filesystems_named("other");
    b.id = FilesystemId("id-2".into());
    b.name = a.id.0.clone();
    let filesystems = [b, a];
    let resolved =
      FilesystemMountOptions::parse("id-1", &filesystems).unwrap();
    assert_eq!(resolved.filesystem.0, "id-1");
    assert_eq!(resolved.name, "app");
    // A name nothing claims as an id still resolves by name.
    let resolved =
      FilesystemMountOptions::parse("app", &filesystems).unwrap();
    assert_eq!(resolved.filesystem.0, "id-1");
  }

  /// With no list from Cicada, a spec gives the options of a mount of
  /// a filesystem with the name that the spec gives. These are the
  /// options that the list gives for a filesystem with that name. A
  /// spec that is incorrect with each list is an error.
  #[test]
  fn a_spec_with_no_list_is_read_with_the_name_it_gives() {
    let root = &periphery_config().default_mount_root;
    for spec in [
      "app",
      "app|uid=1000|clear=false",
      " app | remote=conf/app.yaml ",
      "app|local=certs",
      "app|local=/etc/app|kind=fuse",
    ] {
      let unlisted = FilesystemMountOptions::parse_unlisted(spec)
        .unwrap_or_else(|e| panic!("{spec}: {e:#}"));
      let listed =
        FilesystemMountOptions::parse(spec, &filesystems()).unwrap();
      assert_eq!(
        unlisted.local_mountpoint, listed.local_mountpoint,
        "{spec}"
      );
      assert_eq!(unlisted.name, listed.name, "{spec}");
      assert_eq!(
        unlisted.clear_on_shutdown, listed.clear_on_shutdown,
        "{spec}"
      );
      assert_eq!(unlisted.kind, listed.kind, "{spec}");
    }
    assert_eq!(
      FilesystemMountOptions::parse_unlisted("app")
        .unwrap()
        .local_mountpoint,
      root.join("app")
    );
    // The id of a filesystem in the place of its name: the default
    // mountpoint has the id, and not the name of the filesystem.
    assert_eq!(
      FilesystemMountOptions::parse_unlisted("id-1")
        .unwrap()
        .local_mountpoint,
      root.join("id-1")
    );
    for spec in [
      "app|kind=nfs",
      "app|rw=true|interpolated=true",
      "app|local=../up",
      "bill/ing",
      "app,kind=fuse",
    ] {
      assert!(
        FilesystemMountOptions::parse_unlisted(spec).is_err(),
        "{spec}"
      );
    }
  }

  /// A spec with a filesystem that is not in the list from Core
  /// gives the error [NotListed]. An error in a different part of
  /// the spec comes first: such a spec is incorrect with each list.
  /// An error in the options of a filesystem that is in the list is
  /// not [NotListed].
  #[test]
  fn a_filesystem_not_in_the_list_is_its_own_error() {
    let filesystems = filesystems();
    for spec in [
      "billing",
      "billing|uid=1000",
      " billing | remote=conf/app.yaml ",
      "id-9|local=/etc/app",
    ] {
      let err = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      let name = spec.split('|').next().unwrap().trim();
      let not_listed = err
        .downcast_ref::<NotListed>()
        .unwrap_or_else(|| panic!("{spec}: {err:#}"));
      assert_eq!(not_listed.filesystem, name, "{spec}");
      assert_eq!(
        format!("{err:#}"),
        format!("No filesystem found matching {name}")
      );
    }
    // An error that does not come from the list: the spec is
    // incorrect also after Core lists the filesystem.
    for (spec, why) in [
      ("billing|kind=nfs", "Unexpected mount kind"),
      ("billing|rw=true|interpolated=true", "cannot combine"),
      ("billing|local=../up", "local="),
      ("bill/ing", "bill/ing"),
    ] {
      let err = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(
        err.downcast_ref::<NotListed>().is_none(),
        "{spec}: {err:#}"
      );
      assert!(format!("{err:#}").contains(why), "{spec}: {err:#}");
    }
    let err =
      FilesystemMountOptions::parse("app|kind=nfs", &filesystems)
        .unwrap_err();
    assert!(err.downcast_ref::<NotListed>().is_none(), "{err:#}");
  }

  #[test]
  fn resolves_mountpoints_under_root_and_name() {
    let filesystems = filesystems();
    let root = periphery_config().default_mount_root.clone();
    let mountpoint = |spec: &str| {
      FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap()
        .local_mountpoint
    };

    assert_eq!(mountpoint("app"), root.join("app"));
    assert_eq!(mountpoint("app|rw=false"), root.join("app"));
    assert_eq!(
      mountpoint("app|mount=sub/dir"),
      root.join("app/sub/dir")
    );
    assert_eq!(
      mountpoint("app|mount=/custom/app"),
      PathBuf::from("/custom/app")
    );
    assert_eq!(
      mountpoint("app|path=conf/config.yaml"),
      root.join("app/config.yaml")
    );
    assert_eq!(
      mountpoint("app|path=conf/config.yaml|mount=netbird.yaml"),
      root.join("app/netbird.yaml")
    );
    // The primary spellings place the mount the same as the aliases
    assert_eq!(
      mountpoint("app|remote=conf/config.yaml|local=netbird.yaml"),
      root.join("app/netbird.yaml")
    );
    assert_eq!(
      mountpoint("app|local=/custom/app"),
      PathBuf::from("/custom/app")
    );
  }

  #[test]
  fn rejects_relative_mountpoints_escaping_the_root() {
    let filesystems = filesystems();
    // A relative mountpoint lives under the filesystem's directory
    // in the mount root: `..` would escape it, putting the mount
    // (and with rw=true, write-back) somewhere nothing else on this
    // device expects, so it is refused at parse time.
    for (spec, param) in [
      ("app|mount=../x", "mount=../x"),
      ("app|mount=sub/../../x", "mount=sub/../../x"),
      ("app|mount=..", "mount=.."),
      ("app|local=../x", "local=../x"),
    ] {
      let err = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err()
        .to_string();
      assert!(err.contains(".."), "spec {spec:?}: {err}");
      // The refusal names the parameter as the spec spelled it
      assert!(
        err.contains(&format!("Invalid {param}")),
        "spec {spec:?}: {err}"
      );
    }
    for spec in ["env1|mount=../x.env", "env1|mount=a/../b.env"] {
      let err = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(err.to_string().contains(".."), "spec {spec:?}: {err}");
    }
    // Plain nested names and absolute paths stay fine.
    let root = periphery_config().default_mount_root.clone();
    assert_eq!(
      FilesystemMountOptions::parse(
        "app|mount=./sub/dir",
        &filesystems
      )
      .unwrap()
      .local_mountpoint,
      root.join("app/sub/dir")
    );
    assert_eq!(
      FilesystemMountOptions::parse(
        "app|mount=/custom/app",
        &filesystems
      )
      .unwrap()
      .local_mountpoint,
      PathBuf::from("/custom/app")
    );
    // Absolute, but holding `..`: refused (see
    // rejects_mountpoints_at_or_above_the_mount_root).
    let err = FilesystemMountOptions::parse(
      "app|mount=/custom/../app",
      &filesystems,
    )
    .unwrap_err();
    assert!(err.to_string().contains("'..'"), "{err}");
  }

  /// The name comes from Core and decides the mount's directory
  /// below the mount root: a filesystem renamed to `../../root` (or
  /// straight into the database) must not move the mount there.
  #[test]
  fn rejects_filesystem_names_that_are_not_one_component() {
    let long = "x".repeat(crate::filesystem::NAME_MAX + 1);
    for name in [
      "../evil", "sub/dir", ".", "..", "", "/abs", "/", "app/",
      "app/.", "a\0b", &long,
    ] {
      let filesystems = filesystems_named(name);
      // Addressed by id, so it is the name itself that fails.
      let err = FilesystemMountOptions::parse("id-1", &filesystems)
        .unwrap_err();
      assert!(
        err.to_string().contains("Invalid filesystem name"),
        "name {name:?}: {err}"
      );
      // As does a relative mount=, which resolves below it.
      let err =
        FilesystemMountOptions::parse("id-1|mount=sub", &filesystems)
          .unwrap_err();
      assert!(
        err.to_string().contains("Invalid filesystem name"),
        "name {name:?}: {err}"
      );
      // An absolute mount= does not use the name: what the error
      // advises works.
      assert_eq!(
        FilesystemMountOptions::parse(
          "id-1|mount=/srv/app",
          &filesystems
        )
        .unwrap()
        .local_mountpoint,
        PathBuf::from("/srv/app"),
        "name {name:?}"
      );
    }
    // A plain name is fine, and still mounts under the root.
    let filesystems = filesystems_named("app");
    assert_eq!(
      FilesystemMountOptions::parse("id-1", &filesystems)
        .unwrap()
        .local_mountpoint,
      periphery_config().default_mount_root.join("app")
    );
  }

  /// The mount root is shared by every mount (and, on the host, by
  /// other software): a mountpoint at it or above it would let one
  /// mount prune / rewrite everything there.
  #[test]
  fn rejects_mountpoints_at_or_above_the_mount_root() {
    let filesystems = filesystems();
    let root = periphery_config().default_mount_root.clone();
    let parent = root.parent().unwrap().display().to_string();
    let root = root.display().to_string();
    for spec in [
      format!("app|mount={root}"),
      format!("app|mount={parent}"),
      "app|mount=/".to_string(),
    ] {
      let err = FilesystemMountOptions::parse(&spec, &filesystems)
        .unwrap_err();
      assert!(
        err.to_string().contains("mount root"),
        "spec {spec:?}: {err}"
      );
    }
    // `kind=dir|mount=.` resolved to the mount root itself, which
    // the secret directory sync would then empty.
    for spec in [
      "env1|kind=dir|mount=.".to_string(),
      "env1|kind=dir|mount=./".to_string(),
      format!("env1|kind=dir|mount={root}"),
      format!("env1|mount={parent}"),
    ] {
      let err = EnvironmentMountOptions::parse(&spec).unwrap_err();
      assert!(
        err.to_string().contains("mount root"),
        "spec {spec:?}: {err}"
      );
    }
    // An empty local= is a typo, never "the directory it would
    // resolve under". The refusal names the parameter as spelled.
    for (spec, param) in [
      ("app|mount=", "empty mount="),
      ("app|local=", "empty local="),
    ] {
      let err = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(
        err.to_string().contains(param),
        "spec {spec:?}: {err}"
      );
    }
    let err =
      EnvironmentMountOptions::parse("env1|mount=").unwrap_err();
    assert!(err.to_string().contains("empty mount="), "{err}");

    // The checks compare paths component by component: a `..` in
    // an absolute mount= passes them while meaning the root's
    // parent (or the root itself), which a tmpfs mount would then
    // own and prune.
    let name =
      Path::new(&root).file_name().unwrap().to_str().unwrap();
    for spec in [
      format!("app|mount={root}/.."),
      format!("app|mount={root}/../{name}"),
      format!("app|mount={root}/x/../.."),
    ] {
      let err = FilesystemMountOptions::parse(&spec, &filesystems)
        .unwrap_err();
      assert!(
        err.to_string().contains("'..'"),
        "spec {spec:?}: {err}"
      );
    }
    for spec in [
      format!("env1|kind=dir|mount={root}/x/../.."),
      format!("env1|kind=dir|mount={root}/.."),
    ] {
      let err = EnvironmentMountOptions::parse(&spec).unwrap_err();
      assert!(
        err.to_string().contains("'..'"),
        "spec {spec:?}: {err}"
      );
    }
  }

  #[test]
  fn allow_list_modes_are_case_insensitive() {
    let filesystems = filesystems();
    let allow = |spec: &str| {
      FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap()
        .allow
    };
    assert_eq!(
      allow(
        "app|kind=fuse|allow=1001:rw,1002:RW+1003:ro,1004:Ro,1005"
      ),
      vec![
        (1001, true),
        (1002, true),
        (1003, false),
        (1004, false),
        (1005, false)
      ]
    );
    // A mode that is not `rw` or `ro`, and a uid that is not a
    // number, are errors: the list must not give less, or more, than
    // its author expects.
    for (spec, words) in [
      (
        "app|kind=fuse|allow=1001:write,1002",
        "Invalid allow= entry 1001:write |",
      ),
      (
        "app|kind=fuse|allow=abc:rw,1002",
        "Invalid allow= entry abc:rw |",
      ),
      ("app|kind=fuse|allow=1001,x", "Invalid allow= entry x |"),
      ("app|kind=fuse|allow=1001:", "Invalid allow= entry 1001: |"),
    ] {
      let e = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    // Spaces around entries and modes are not part of them: `1002`
    // was dropped (EACCES on every operation for that user), and
    // `1001 :rw` too.
    assert_eq!(
      allow("app|kind=fuse|allow=1001, 1002:rw"),
      vec![(1001, false), (1002, true)]
    );
    assert_eq!(
      allow("app|kind=fuse|allow= 1001 : RW ,, 1002 + 1003: ro"),
      vec![(1001, true), (1002, false), (1003, false)]
    );
  }

  #[test]
  fn parses_environments_in_order() {
    let filesystems = filesystems();
    let environments = |spec: &str| {
      FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap()
        .environments
    };
    assert!(environments("app").is_empty());
    assert_eq!(
      environments("app|env=base, prod"),
      vec!["base".to_string(), "prod".to_string()]
    );
    assert_eq!(
      environments("app|environments=prod,base"),
      vec!["prod".to_string(), "base".to_string()]
    );
  }

  #[test]
  fn rejects_rw_with_interpolated_for_every_kind() {
    let filesystems = filesystems();
    // Write-back would push resolved secrets into the source
    // files, so the combination is rejected regardless of kind.
    for spec in [
      "app|rw=true|interpolated=true",
      "app|kind=fuse|rw=true|interpolated=true",
    ] {
      let err = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(
        err.to_string().contains("interpolated"),
        "spec {spec:?}"
      );
    }
    for spec in [
      "app|rw=true",
      "app|kind=fuse|rw=true",
      "app|interpolated=true",
    ] {
      assert!(
        FilesystemMountOptions::parse(spec, &filesystems).is_ok(),
        "spec {spec:?}"
      );
    }
  }

  #[test]
  fn parses_transports() {
    assert_eq!("ws".parse::<Transport>().unwrap(), Transport::Ws);
    assert_eq!(
      "WebSocket".parse::<Transport>().unwrap(),
      Transport::Ws
    );
    assert_eq!("http".parse::<Transport>().unwrap(), Transport::Http);
    assert!("https".parse::<Transport>().is_err());
    assert!("".parse::<Transport>().is_err());
  }

  #[test]
  fn spec_transports_decide_whether_ws_is_required() {
    let need = |specs: &[&str], default| {
      specs_need_ws(specs.iter().map(|spec| (*spec, false)), default)
    };
    // No mounts: the default decides.
    assert!(need(&[], Transport::Ws));
    assert!(!need(&[], Transport::Http));
    // Unmarked specs inherit the default.
    assert!(need(&["app1", "app2|rw=true"], Transport::Ws));
    assert!(!need(&["app1", "app2|rw=true"], Transport::Http));
    // Any explicit ws spec requires the socket.
    assert!(need(
      &["app1|transport=http", "app2|transport=ws"],
      Transport::Http
    ));
    // All-http overrides under a ws default do not.
    assert!(!need(
      &["app1|transport=http", "env1|transport=http|mount=e.env"],
      Transport::Ws
    ));
    // A spec that the parser refuses gives no mount. It does not
    // count: if Periphery waited for the websocket for it, the error
    // of the spec was not told.
    let with_refused = |specs: &[(&str, bool)], default| {
      specs_need_ws(specs.iter().copied(), default)
    };
    assert!(!with_refused(
      &[("app1|transport=carrier-pigeon", true)],
      Transport::Ws
    ));
    assert!(!with_refused(
      &[("app1|kyes=x", true), ("env1|transport=http", false)],
      Transport::Ws
    ));
    assert!(with_refused(
      &[("app1|kyes=x", true), ("env1", false)],
      Transport::Ws
    ));
    // The specs of a configuration: the filesystem specs and the
    // environment specs, each with the answer of its parser.
    let none = std::iter::empty::<&str>;
    assert!(!ws_needed(
      ["cfg|transport=htp"].into_iter(),
      ["app/prod|transport=http"].into_iter(),
      Transport::Ws
    ));
    assert!(!ws_needed(
      none(),
      ["app/prod|kyes=x"].into_iter(),
      Transport::Ws
    ));
    assert!(ws_needed(
      ["cfg|kyes=x"].into_iter(),
      ["app/prod"].into_iter(),
      Transport::Ws
    ));
    assert!(ws_needed(
      ["not-listed"].into_iter(),
      none(),
      Transport::Ws
    ));
    assert!(!ws_needed(
      ["not-listed|transport=http"].into_iter(),
      ["app/prod|transport=http"].into_iter(),
      Transport::Ws
    ));
    assert!(ws_needed(none(), none(), Transport::Ws));
    assert!(!ws_needed(none(), none(), Transport::Http));
    // The parser refuses the options of these filesystem specs, with
    // no list of the filesystems of Core.
    for spec in [
      "app|transport=htp",
      "app|kyes=x",
      "app|rw",
      "app|sync=0",
      "not-listed|rw=true|rw=false",
    ] {
      assert!(refuses_filesystem_spec(spec), "{spec}");
    }
    // A spec with correct options is not refused here, also with a
    // filesystem that Core does not list.
    for spec in [
      "app",
      "not-listed|transport=http",
      "app|kind=fuse|allow=1001",
    ] {
      assert!(!refuses_filesystem_spec(spec), "{spec}");
    }
  }

  /// Guards the deliberate duplication between the raw-spec scan
  /// ([specs_need_ws], which runs before mounts can be resolved)
  /// and the real option parsers: both must resolve the same spec
  /// to the same transport.
  #[test]
  fn raw_spec_scan_agrees_with_parsed_options() {
    let filesystems = filesystems();
    for (spec, expected) in [
      ("app|transport=http", Transport::Http),
      ("app|transport=ws", Transport::Ws),
      // Default (test config) is ws.
      ("app|rw=true", Transport::Ws),
    ] {
      let parsed = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap()
        .transport;
      assert_eq!(parsed, expected, "spec {spec:?}");
      assert_eq!(
        specs_need_ws(
          [(spec, false)].into_iter(),
          default_transport()
        ),
        expected == Transport::Ws,
        "raw scan disagrees for {spec:?}"
      );
    }
    assert_eq!(
      EnvironmentMountOptions::parse("env1|transport=http")
        .unwrap()
        .transport,
      Transport::Http
    );
  }

  #[test]
  fn parses_environment_mount_specs() {
    let root = periphery_config().default_mount_root.clone();

    // A spec with no `kind=` is a secret directory.
    let options = EnvironmentMountOptions::parse("env1").unwrap();
    assert_eq!(options.environments, vec!["env1".to_string()]);
    assert_eq!(options.format, EnvironmentFormat::Dir);
    assert_eq!(options.local_mountpoint, root.join("env1"));
    assert_eq!(options.uid, None);
    assert!(options.clear_on_shutdown);
    // The env file of the environment is a file in that directory.
    let options =
      EnvironmentMountOptions::parse("env1|kind=file").unwrap();
    assert_eq!(options.format, EnvironmentFormat::EnvFile);
    assert_eq!(options.local_mountpoint, root.join("env1/.env"));

    let options = EnvironmentMountOptions::parse(
      "env2, env3|kind=file|mount=app2.env|uid=1000|sync=30|clear=false",
    )
    .unwrap();
    assert_eq!(options.name, "env2,env3");
    assert_eq!(
      options.environments,
      vec!["env2".to_string(), "env3".to_string()]
    );
    assert_eq!(options.local_mountpoint, root.join("app2.env"));
    assert_eq!(options.uid, Some(1000));
    // gid inherits uid
    assert_eq!(options.gid, Some(1000));
    assert_eq!(options.sync_interval, Duration::from_secs(30));
    assert!(!options.clear_on_shutdown);

    let options = EnvironmentMountOptions::parse(
      "base,prod|kind=file|mount=/custom/app.env",
    )
    .unwrap();
    assert_eq!(
      options.local_mountpoint,
      PathBuf::from("/custom/app.env")
    );
    // The default directory name joins the environments. The env
    // file is in that directory.
    let options =
      EnvironmentMountOptions::parse("base,prod").unwrap();
    assert_eq!(options.local_mountpoint, root.join("base-prod"));
    let options =
      EnvironmentMountOptions::parse("base,prod|kind=file").unwrap();
    assert_eq!(options.local_mountpoint, root.join("base-prod/.env"));

    // One environment path nests as directories.
    let options =
      EnvironmentMountOptions::parse("app1/prod").unwrap();
    assert_eq!(options.environments, vec!["app1/prod".to_string()]);
    assert_eq!(options.name, "app1/prod");
    assert_eq!(options.local_mountpoint, root.join("app1/prod"));
    // `kind=dir` is the layout of a spec with no `kind=`.
    let options =
      EnvironmentMountOptions::parse("app1/prod|kind=dir").unwrap();
    assert_eq!(options.local_mountpoint, root.join("app1/prod"));
    let options =
      EnvironmentMountOptions::parse("app1/prod|kind=file").unwrap();
    assert_eq!(options.local_mountpoint, root.join("app1/prod/.env"));
    // Several keep the joined name, `/` replaced.
    let options =
      EnvironmentMountOptions::parse("app1/prod,app2/prod").unwrap();
    assert_eq!(
      options.local_mountpoint,
      root.join("app1-prod-app2-prod")
    );
    let options =
      EnvironmentMountOptions::parse("app1/prod,app2/prod|kind=file")
        .unwrap();
    assert_eq!(
      options.local_mountpoint,
      root.join("app1-prod-app2-prod/.env")
    );
    // An id is a single segment.
    let options =
      EnvironmentMountOptions::parse("env_01abc").unwrap();
    assert_eq!(options.local_mountpoint, root.join("env_01abc"));
    // A relative mount= lands under the root.
    let options =
      EnvironmentMountOptions::parse("base,prod|mount=x").unwrap();
    assert_eq!(options.local_mountpoint, root.join("x"));
    let options = EnvironmentMountOptions::parse(
      "base,prod|kind=file|mount=x.env",
    )
    .unwrap();
    assert_eq!(options.local_mountpoint, root.join("x.env"));

    assert!(EnvironmentMountOptions::parse("").is_err());
    assert!(EnvironmentMountOptions::parse("|mount=x.env").is_err());
  }

  /// An environment item decides the default mountpoint under the
  /// mount root, so a segment that would leave its directory (or
  /// name nothing) is refused at parse time. With an explicit
  /// `local=` the item only reaches Core, which refuses it there.
  #[test]
  fn rejects_environment_items_that_escape_the_root() {
    let long =
      format!("a/{}", "x".repeat(crate::filesystem::NAME_MAX + 1));
    for item in
      ["../x", "a/../b", "a//b", "./a", "a/.", "a\0b", "a/", &long]
    {
      let err = EnvironmentMountOptions::parse(item).unwrap_err();
      assert!(
        err.to_string().contains(&format!("{item:?}")),
        "item {item:?}: {err}"
      );
      // Also when joined with a valid one.
      let spec = format!("ok,{item}");
      let err = EnvironmentMountOptions::parse(&spec).unwrap_err();
      assert!(
        err.to_string().contains(&format!("{item:?}")),
        "spec {spec:?}: {err}"
      );
      for kind in ["dir", "file"] {
        let spec = format!("{item}|kind={kind}");
        assert!(
          EnvironmentMountOptions::parse(&spec).is_err(),
          "spec {spec:?}"
        );
      }
    }
    for kind in ["dir", "file"] {
      let options = EnvironmentMountOptions::parse(&format!(
        "../x|kind={kind}|mount=/tmp/x.env"
      ))
      .unwrap();
      assert_eq!(options.environments, vec!["../x".to_string()]);
      assert_eq!(
        options.local_mountpoint,
        PathBuf::from("/tmp/x.env")
      );
    }
  }

  #[test]
  fn parses_secret_directory_specs() {
    let root = periphery_config().default_mount_root.clone();

    // An env file has a `kind=` of its own.
    for spec in
      ["env1|kind=file", "env1|format=EnvFile", "env1|kind=env"]
    {
      let options = EnvironmentMountOptions::parse(spec).unwrap();
      assert_eq!(
        options.format,
        EnvironmentFormat::EnvFile,
        "{spec}"
      );
      assert_eq!(options.file_mode, 0o400);
      assert_eq!(
        options.mount_info().kind,
        cicada_client::api::ws::MountKind::EnvFile
      );
    }

    // A spec with no `kind=` is a secret directory, as a spec with
    // `kind=dir` is. Default directory: the joined names, no
    // extension.
    for spec in ["base,prod", "base,prod|kind=dir"] {
      let options = EnvironmentMountOptions::parse(spec).unwrap();
      assert_eq!(options.format, EnvironmentFormat::Dir, "{spec}");
      assert_eq!(options.local_mountpoint, root.join("base-prod"));
      assert_eq!(options.file_mode, 0o400);
      assert_eq!(
        options.mount_info().kind,
        cicada_client::api::ws::MountKind::SecretDir
      );
    }

    let options = EnvironmentMountOptions::parse(
      "env1|format=Directory|mount=app1|mode=0644|uid=1000",
    )
    .unwrap();
    assert_eq!(options.format, EnvironmentFormat::Dir);
    assert_eq!(options.local_mountpoint, root.join("app1"));
    assert_eq!(options.file_mode, 0o644);
    assert_eq!(options.uid, Some(1000));

    // mode= applies to the env file too, and accepts the 0o form.
    let options =
      EnvironmentMountOptions::parse("env1|kind=file|mode=0o640")
        .unwrap();
    assert_eq!(options.format, EnvironmentFormat::EnvFile);
    assert_eq!(options.file_mode, 0o640);

    // A value that is not an octal mode is an error, and so is a
    // mode with a set-id bit.
    for mode in ["rwx", "4755", "0o1000", ""] {
      let spec = format!("env1|kind=dir|mode={mode}");
      let e = EnvironmentMountOptions::parse(&spec).unwrap_err();
      assert!(
        format!("{e:#}").contains(&format!("Invalid mode={mode} |")),
        "{spec}: {e:#}"
      );
    }
    let e =
      EnvironmentMountOptions::parse("env1|perm=9").unwrap_err();
    assert!(format!("{e:#}").contains("Invalid perm=9 |"), "{e:#}");

    assert!(
      EnvironmentMountOptions::parse("env1|kind=fuse").is_err()
    );
  }

  /// A `kind=kubernetes` filesystem spec names a Secret (by
  /// default after the filesystem) or a ConfigMap instead of a
  /// path, interpolated unless said otherwise, declared to Core by
  /// the object's kind; `local=` and `rw=true` are refused, the
  /// names held to the API's rules, the file parameters ignored.
  #[test]
  fn parses_kubernetes_filesystem_specs() {
    use crate::kubernetes::{
      ENVIRONMENTS_ANNOTATION, FILESYSTEM_ANNOTATION, ObjectKind,
      PATH_ANNOTATION,
    };
    let filesystems = filesystems_named("app-config");
    let parse =
      |spec: &str| FilesystemMountOptions::parse(spec, &filesystems);
    let options =
      parse("app-config|kind=kubernetes|namespace=apps").unwrap();
    assert_eq!(options.kind, MountKind::Kubernetes);
    let target = options.kubernetes.as_ref().unwrap();
    assert_eq!(target.kind, ObjectKind::Secret);
    assert_eq!(target.name, "app-config");
    assert_eq!(target.namespace, "apps");
    assert_eq!(
      target.annotations,
      vec![(FILESYSTEM_ANNOTATION, String::from("app-config"))]
    );
    assert!(options.interpolated);
    assert!(!options.rw);
    assert_eq!(
      options.local_mountpoint,
      PathBuf::from("apps/app-config")
    );
    assert_eq!(
      options.mount_info().kind,
      cicada_client::api::ws::MountKind::KubernetesSecret
    );

    let options = parse(
      "app-config|kind=k8s|configmap=cfg|ns=apps|path=conf/d|env=app/prod|interpolated=false",
    )
    .unwrap();
    let target = options.kubernetes.as_ref().unwrap();
    assert_eq!(target.kind, ObjectKind::ConfigMap);
    assert_eq!(target.name, "cfg");
    assert_eq!(target.secret_type, "Opaque");
    assert_eq!(
      target.annotations,
      vec![
        (FILESYSTEM_ANNOTATION, String::from("app-config")),
        (PATH_ANNOTATION, String::from("conf/d")),
        (ENVIRONMENTS_ANNOTATION, String::from("app/prod")),
      ]
    );
    assert_eq!(options.remote_path, Some(PathBuf::from("conf/d")));
    assert!(!options.interpolated);
    assert_eq!(options.uid, None);
    assert_eq!(
      options.mount_info().kind,
      cicada_client::api::ws::MountKind::KubernetesConfigMap
    );
    // The hooks see the object, selectable by the filesystem's name
    // or by `<namespace>/<name>`.
    let mount_ref = crate::hooks::MountRef::filesystem(&options);
    assert_eq!(
      mount_ref.kind,
      cicada_client::api::ws::MountKind::KubernetesConfigMap
    );
    assert_eq!(mount_ref.name, "app-config");
    assert_eq!(mount_ref.mountpoint, PathBuf::from("apps/cfg"));

    for spec in [
      "app-config|kind=kubernetes|namespace=apps|mount=x",
      "app-config|kind=kubernetes|namespace=apps|rw=true",
      "app-config|kind=kubernetes|namespace=apps|secret=a|configmap=b",
      "app-config|kind=kubernetes|namespace=apps|configmap=Cfg",
      "app-config|kind=kubernetes|namespace=a.b",
    ] {
      assert!(parse(spec).is_err(), "{spec}");
    }
    // The file parameters have no effect on an object, and a
    // ConfigMap has no type: each is an error.
    for (parameters, words) in [
      ("uid=1000", "Invalid uid= with kind=kubernetes"),
      ("gid=1000", "Invalid gid= with kind=kubernetes"),
      ("allow=1000", "Invalid allow= with kind=kubernetes"),
      ("clear=false", "Invalid clear= with kind=kubernetes"),
      (
        "configmap=cfg|secret_type=x",
        "Invalid secret_type= with configmap=",
      ),
    ] {
      let spec = format!(
        "app-config|kind=kubernetes|namespace=apps|{parameters}"
      );
      let e = parse(&spec).unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    // `rw=false` tells what the mount does: it is not an error.
    assert!(
      parse("app-config|kind=kubernetes|namespace=apps|rw=false")
        .is_ok()
    );
    // A filesystem name derives the object's (`App_Config` →
    // `app-config`); one no valid name derives from needs secret=
    // or configmap=.
    let odd = filesystems_named("App_Config");
    let options = FilesystemMountOptions::parse(
      "App_Config|kind=kubernetes|namespace=apps",
      &odd,
    )
    .unwrap();
    assert_eq!(
      options.kubernetes.as_ref().unwrap().name,
      "app-config"
    );
    let dotted = filesystems_named("app.");
    assert!(
      FilesystemMountOptions::parse(
        "app.|kind=kubernetes|namespace=apps",
        &dotted
      )
      .is_err()
    );
    assert!(
      FilesystemMountOptions::parse(
        "app.|kind=kubernetes|namespace=apps|configmap=app",
        &dotted
      )
      .is_ok()
    );
  }

  /// `keys=` of an environment spec gives the names of the secrets
  /// that the mount gets. This applies to an env file, a secret
  /// directory and a Kubernetes Secret. A Kubernetes Secret has an
  /// annotation with the names. A value with no name is an error.
  /// Periphery does not write more secrets than the spec names: a
  /// selection that the parser cannot read is an error, and not a
  /// warning.
  #[test]
  fn an_environment_spec_names_its_secrets() {
    let options = EnvironmentMountOptions::parse(
      "app/prod|kind=kubernetes|namespace=apps|secret=db|keys= DB_PASSWORD, app/db ,DB_PASSWORD,",
    )
    .unwrap();
    assert_eq!(
      options.keys,
      Some(vec!["DB_PASSWORD".to_string(), "app/db".to_string()])
    );
    assert_eq!(
      options.kubernetes.as_ref().unwrap().annotations,
      vec![
        (
          crate::kubernetes::ENVIRONMENTS_ANNOTATION,
          String::from("app/prod")
        ),
        (
          crate::kubernetes::KEYS_ANNOTATION,
          String::from("DB_PASSWORD,app/db")
        ),
      ]
    );

    // No keys=: each secret, and no annotation for the names.
    let all = EnvironmentMountOptions::parse(
      "app/prod|kind=kubernetes|namespace=apps",
    )
    .unwrap();
    assert_eq!(all.keys, None);
    assert_eq!(all.kubernetes.as_ref().unwrap().annotations.len(), 1);

    for spec in [
      "app/prod|kind=kubernetes|namespace=apps|keys=",
      "app/prod|kind=kubernetes|namespace=apps|keys= , ,",
    ] {
      let e = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(format!("{e:#}").contains("it gives no name"), "{e:#}");
    }
    // An env file and a secret directory get the selection as a
    // Kubernetes Secret gets it.
    for (spec, format) in [
      ("app/prod|keys=DB_PASSWORD, API_KEY", EnvironmentFormat::Dir),
      (
        "app/prod|kind=file|key=DB_PASSWORD,API_KEY",
        EnvironmentFormat::EnvFile,
      ),
      (
        "app/prod|kind=dir|keys=DB_PASSWORD,API_KEY,DB_PASSWORD",
        EnvironmentFormat::Dir,
      ),
    ] {
      let options = EnvironmentMountOptions::parse(spec).unwrap();
      assert_eq!(options.format, format, "{spec}");
      assert_eq!(
        options.keys,
        Some(vec!["DB_PASSWORD".to_string(), "API_KEY".to_string()]),
        "{spec}"
      );
      assert!(options.kubernetes.is_none());
      // The name of the mount in the log tells its selection.
      assert_eq!(options.selection(), " (keys=DB_PASSWORD,API_KEY)");
      assert_eq!(
        options.label(),
        format!(
          "{} app/prod (keys=DB_PASSWORD,API_KEY)",
          format.label()
        )
      );
    }
    let each = EnvironmentMountOptions::parse("app/prod").unwrap();
    assert_eq!(each.keys, None);
    assert_eq!(each.selection(), "");
    assert_eq!(each.label(), "secret directory app/prod");
    let each =
      EnvironmentMountOptions::parse("app/prod|kind=file").unwrap();
    assert_eq!(each.label(), "environment file app/prod");
    // The names of a value in one sequence, for the specs that
    // declare a mount.
    assert_eq!(canonical_key_names(" B ,A,,B, C"), "A,B,C");
    assert_eq!(canonical_key_names(" , "), "");
    assert!(selects_secrets("keys") && selects_secrets("key"));
    assert!(!selects_secrets("Keys") && !selects_secrets("sync"));
    // Each name gets a file of its own in a secret directory. An env
    // file has each name as it is.
    for (keys, why) in [
      ("app/db,app_db", "get the same file \"app_db\""),
      (
        ".x.cicada-sync",
        "cannot have a file for the secret \".x.cicada-sync\": its name is too long for a file name, or Periphery keeps the name for its own files",
      ),
    ] {
      // A spec with no `kind=` is a secret directory.
      for source in ["app/prod", "app/prod|kind=dir"] {
        let e = EnvironmentMountOptions::parse(&format!(
          "{source}|keys={keys}"
        ))
        .unwrap_err();
        assert!(
          format!("{e:#}").contains(why),
          "{source} {keys}: {e:#}"
        );
      }
    }
    assert!(
      EnvironmentMountOptions::parse(
        "app/prod|kind=file|keys=app/db,app_db"
      )
      .is_ok()
    );
    // A name that env syntax cannot hold is an error for an env
    // file: the file cannot have a line for it. A secret directory
    // can have a file with that name.
    for keys in ["A=B", "DB_PASSWORD,#X", "export A"] {
      let e = EnvironmentMountOptions::parse(&format!(
        "app/prod|kind=file|keys={keys}"
      ))
      .unwrap_err();
      assert!(
        format!("{e:#}")
          .contains("an env file cannot have the secret"),
        "{keys}: {e:#}"
      );
    }
    for spec in ["app/prod|keys=#X", "app/prod|kind=dir|keys=#X"] {
      assert!(EnvironmentMountOptions::parse(spec).is_ok(), "{spec}");
    }
    // The bounds of Core for the keys of a read: more names, or a
    // longer name, is an error of the spec.
    let many = |count: usize| {
      (0..count)
        .map(|index| format!("K{index}"))
        .collect::<Vec<_>>()
        .join(",")
    };
    assert_eq!(
      EnvironmentMountOptions::parse(&format!(
        "app/prod|keys={}",
        many(MAX_KEYS)
      ))
      .unwrap()
      .keys
      .map(|keys| keys.len()),
      Some(MAX_KEYS)
    );
    let e = EnvironmentMountOptions::parse(&format!(
      "app/prod|keys={}",
      many(MAX_KEYS + 1)
    ))
    .unwrap_err();
    assert!(
      format!("{e:#}")
        .contains("it gives 1025 names: the maximum is 1024"),
      "{e:#}"
    );
    let e = EnvironmentMountOptions::parse(&format!(
      "app/prod|keys=A,{}",
      "n".repeat(MAX_KEY_BYTES + 1)
    ))
    .unwrap_err();
    let message = format!("{e:#}");
    assert!(
      message.contains("a name has 1025 bytes")
        && !message.contains("nnnn"),
      "{message}"
    );
    // An env file can have a name of this length. It is too long for
    // the name of a file in a secret directory.
    assert!(
      EnvironmentMountOptions::parse(&format!(
        "app/prod|kind=file|keys={}",
        "n".repeat(MAX_KEY_BYTES)
      ))
      .is_ok()
    );
    let e = EnvironmentMountOptions::parse(&format!(
      "app/prod|keys={}",
      "n".repeat(MAX_KEY_BYTES)
    ))
    .unwrap_err();
    assert!(
      format!("{e:#}")
        .contains("its name is too long for a file name"),
      "{e:#}"
    );
    // The message for a Kubernetes Secret does not tell of files.
    let long = "k".repeat(300);
    let e = EnvironmentMountOptions::parse(&format!(
      "app/prod|kind=kubernetes|namespace=apps|keys={long}"
    ))
    .unwrap_err();
    assert!(
      format!("{e:#}").ends_with("its name is too long for a key"),
      "{e:#}"
    );
    for spec in ["app/prod|keys=", "app/prod|kind=dir|key= ,"] {
      let e = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(
        format!("{e:#}").contains("it gives no name"),
        "{spec}: {e:#}"
      );
    }

    // `key=` is a second spelling of `keys=`.
    let one = EnvironmentMountOptions::parse(
      "app/prod|kind=kubernetes|namespace=apps|key=DB_PASSWORD",
    )
    .unwrap();
    assert_eq!(one.keys, Some(vec!["DB_PASSWORD".to_string()]));

    // A spec gives the selection one time. Two of them are an error.
    // For the other parameters, Periphery uses the last one, with a
    // warning.
    for spec in [
      "app/prod|kind=kubernetes|namespace=apps|keys=API_KEY|keys=API_KEY,DB_PASSWORD",
      "app/prod|kind=kubernetes|namespace=apps|keys=API_KEY| key =DB_PASSWORD",
    ] {
      let e = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(
        format!("{e:#}").contains("keys= more than one time"),
        "{spec}: {e:#}"
      );
    }

    // Each name gets a key of its own in the Secret. Two names with
    // the same key, and a name that is too long for a key, are
    // errors: the Secret cannot have each secret of the list.
    let long = "k".repeat(254);
    for (keys, why) in [
      ("app/db,app_db", "get the same key \"app_db\""),
      ("a/b,a b", "get the same key \"a_b\""),
      (long.as_str(), "too long for a key"),
    ] {
      let e = EnvironmentMountOptions::parse(&format!(
        "app/prod|kind=kubernetes|namespace=apps|keys={keys}"
      ))
      .unwrap_err();
      assert!(format!("{e:#}").contains(why), "{keys}: {e:#}");
    }
    // One of the two names is not an error.
    assert!(
      EnvironmentMountOptions::parse(
        "app/prod|kind=kubernetes|namespace=apps|keys=app/db,DB_PASSWORD"
      )
      .is_ok()
    );

    // The selection in a spelling that the parser does not read is
    // an error: as an unknown parameter with a warning, it gives a
    // Secret with each secret.
    for spec in [
      "app/prod|kind=kubernetes|namespace=apps|Keys=DB_PASSWORD",
      "app/prod|kind=kubernetes|namespace=apps|KEY=DB_PASSWORD",
      "app/prod|kind=kubernetes|namespace=apps|keys:DB_PASSWORD",
      "app/prod|kind=kubernetes|namespace=apps|keys DB_PASSWORD",
      "app/prod|kind=kubernetes|namespace=apps|keys",
      "app/prod|kind=dir|Keys=DB_PASSWORD",
    ] {
      let e = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(
        format!("{e:#}")
          .contains("a spelling that Periphery does not read"),
        "{spec}: {e:#}"
      );
    }
    let e = FilesystemMountOptions::parse(
      "app|kind=kubernetes|namespace=apps|secret=tls|KEYS=tls.crt",
      &filesystems(),
    )
    .unwrap_err();
    assert!(
      format!("{e:#}")
        .contains("a spelling that Periphery does not read"),
      "{e:#}"
    );
    // A different parameter that starts with these letters is not a
    // selection: its error does not tell of `keys=`.
    for spec in [
      "app/prod|kind=kubernetes|namespace=apps|keystore=x",
      "app/prod|kind=kubernetes|namespace=apps|keyring",
    ] {
      let e = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(
        !format!("{e:#}")
          .contains("a spelling that Periphery does not read"),
        "{spec}: {e:#}"
      );
    }

    // `keys=` selects secrets. A filesystem spec with it would get
    // each file of the filesystem: it is an error for each kind of
    // filesystem mount.
    for spec in [
      "app|kind=kubernetes|namespace=apps|secret=tls|keys=tls.crt",
      "app|kind=kubernetes|namespace=apps|configmap=conf|key=a.conf",
      "app|keys=tls.crt",
    ] {
      let e = FilesystemMountOptions::parse(spec, &filesystems())
        .unwrap_err();
      assert!(
        format!("{e:#}").contains("on a filesystem spec"),
        "{spec}: {e:#}"
      );
    }
  }

  /// A `kind=kubernetes` spec names a Secret instead of a path:
  /// derived from the environments unless `secret=` says
  /// otherwise, in the given namespace (no pod to take one from
  /// here), declared to Core as `<namespace>/<name>` of the
  /// Kubernetes kind; `local=` is refused, the names are held to
  /// the API's rules, and the file parameters are ignored.
  #[test]
  fn parses_kubernetes_secret_specs() {
    let options = EnvironmentMountOptions::parse(
      "app/prod|kind=kubernetes|namespace=apps",
    )
    .unwrap();
    assert_eq!(options.format, EnvironmentFormat::Kubernetes);
    let target = options.kubernetes.as_ref().unwrap();
    assert_eq!(target.namespace, "apps");
    assert_eq!(target.name, "app-prod");
    assert_eq!(target.secret_type, "Opaque");
    assert_eq!(
      target.annotations,
      vec![(
        crate::kubernetes::ENVIRONMENTS_ANNOTATION,
        String::from("app/prod")
      )]
    );
    assert_eq!(
      options.local_mountpoint,
      PathBuf::from("apps/app-prod")
    );
    assert!(!options.clear_on_shutdown);
    let info = options.mount_info();
    assert_eq!(
      info.kind,
      cicada_client::api::ws::MountKind::KubernetesSecret
    );
    assert_eq!(info.mountpoint, "apps/app-prod");
    assert_eq!(info.environments, vec!["app/prod".to_string()]);

    let options = EnvironmentMountOptions::parse(
      "base,prod|kind=k8s|secret=my-app|ns=team-a|secret_type=kubernetes.io/basic-auth|sync=30",
    )
    .unwrap();
    let target = options.kubernetes.as_ref().unwrap();
    assert_eq!(target.name, "my-app");
    assert_eq!(target.namespace, "team-a");
    assert_eq!(target.secret_type, "kubernetes.io/basic-auth");
    assert_eq!(target.annotations[0].1, "base,prod");
    assert_eq!(options.uid, None);
    assert_eq!(options.sync_interval, Duration::from_secs(30));

    for spec in [
      "app/prod|kind=kubernetes|namespace=apps|mount=app",
      "app/prod|kind=kubernetes|namespace=apps|secret=App",
      "app/prod|kind=kubernetes|namespace=Apps",
      "app/prod|kind=kubernetes|namespace=a.b",
      // A name no valid Secret name derives from, and no secret=.
      "app/|kind=kubernetes|namespace=apps",
    ] {
      assert!(
        EnvironmentMountOptions::parse(spec).is_err(),
        "{spec}"
      );
    }
    // The file parameters have no effect on a Secret: each is an
    // error.
    for parameter in [
      "uid=1000",
      "gid=1000",
      "mode=0400",
      "perm=0400",
      "clear=false",
    ] {
      let spec = format!(
        "app/prod|kind=kubernetes|namespace=apps|{parameter}"
      );
      let e = EnvironmentMountOptions::parse(&spec).unwrap_err();
      let name = parameter.split('=').next().unwrap();
      assert!(
        format!("{e:#}")
          .contains(&format!("Invalid {name}= with kind=kubernetes")),
        "{spec}: {e:#}"
      );
    }
  }

  #[test]
  fn mount_kinds_are_case_insensitive() {
    let filesystems = filesystems();
    for spec in ["app|kind=FUSE", "app|type=Fuse"] {
      assert!(
        matches!(
          FilesystemMountOptions::parse(spec, &filesystems)
            .unwrap()
            .kind,
          MountKind::Fuse
        ),
        "spec {spec:?}"
      );
    }
    assert!(matches!(
      FilesystemMountOptions::parse("app|kind=TMPFS", &filesystems)
        .unwrap()
        .kind,
      MountKind::Tmpfs
    ));
    assert!(
      FilesystemMountOptions::parse("app|kind=nfs", &filesystems)
        .is_err()
    );
  }

  /// A parameter that is in a spec two times is an error, also with
  /// two of its names. Only one of the two values can have an
  /// effect.
  #[test]
  fn a_spec_gives_a_parameter_one_time() {
    let filesystems = filesystems();
    for (spec, words) in [
      ("app|rw=false|rw=true", "it gives rw= more than one time"),
      (
        "app|remote=a|path=b",
        "remote= and path= are two names of one parameter",
      ),
      ("app|folder=a|file=b", "folder= and file= are two names"),
      ("app|kind=tmpfs|type=fuse", "kind= and type= are two names"),
      ("app|local=a|mount=b", "local= and mount= are two names"),
      (
        "app|env=a|environments=b",
        "env= and environments= are two names",
      ),
      ("app|envs=a|env=b", "env= and envs= are two names"),
      (
        "app|sync=5m|interval=1m",
        "sync= and interval= are two names",
      ),
      (
        "app|kind=kubernetes|namespace=a|ns=b",
        "namespace= and ns= are two names",
      ),
    ] {
      let e = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    for (spec, words) in [
      ("app/prod|uid=1|uid=2", "it gives uid= more than one time"),
      (
        "app/prod|kind=dir|format=dir",
        "kind= and format= are two names",
      ),
      (
        "app/prod|local=a|mount=b",
        "local= and mount= are two names",
      ),
      (
        "app/prod|mode=0400|perm=0440",
        "mode= and perm= are two names",
      ),
      (
        "app/prod|sync=5m|interval=1m",
        "sync= and interval= are two names",
      ),
      (
        "app/prod|kind=kubernetes|namespace=apps|secret=a|name=b",
        "secret= and name= are two names",
      ),
      (
        "app/prod|kind=kubernetes|namespace=apps|ns=apps",
        "namespace= and ns= are two names",
      ),
    ] {
      let e = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    // A name that does not read as a parameter name is not in the
    // error: it is possibly a credential.
    let e =
      EnvironmentMountOptions::parse("app/prod|dGhpcw==x|dGhpcw==y")
        .unwrap_err();
    let message = format!("{e:#}");
    assert!(
      message.contains("it gives a parameter more than one time")
        && !message.contains("dGhpcw"),
      "{message}"
    );
    // One name of each parameter is not an error.
    assert!(
      FilesystemMountOptions::parse(
        "app|path=a|type=tmpfs|mount=b|envs=e|interval=1m",
        &filesystems
      )
      .is_ok()
    );
    assert!(
      EnvironmentMountOptions::parse(
        "app/prod|format=dir|mount=b|perm=0440|interval=1m"
      )
      .is_ok()
    );
  }

  /// Periphery refuses a spec that it cannot read in full: a
  /// parameter with no `=`, and a value that the parameter cannot
  /// have. If Periphery used a default for such a value, the mount
  /// has an effect that the spec does not give.
  #[test]
  fn a_spec_that_periphery_cannot_read_is_an_error() {
    let filesystems = filesystems();
    for (spec, words) in [
      ("app|rw", "Invalid spec parameter 'rw' | it has no value"),
      ("app|rw=ture", "Invalid rw=ture | expected true or false"),
      ("app|interpolated=flase", "Invalid interpolated=flase |"),
      ("app|clear=no", "Invalid clear=no |"),
      ("app|uid=abc", "Invalid uid=abc | expected a numeric id"),
      ("app|gid=-1", "Invalid gid=-1 |"),
      ("app|sync=5min", "Invalid sync=5min |"),
      ("app|interval=", "Invalid interval= |"),
      ("app|transport=htp", "Invalid transport=htp |"),
      (
        "app|kind=kubernetes|namespace=apps|interpolated=1",
        "Invalid interpolated=1 |",
      ),
      (
        "app|kind=kubernetes|namespace=apps|sync=x",
        "Invalid sync=x |",
      ),
      (
        "app|kind=kubernetes|namespace=apps|transport=x",
        "Invalid transport=x |",
      ),
      (
        "app|kind=kubernetes|namespace=apps|rw=maybe",
        "Invalid rw=maybe |",
      ),
    ] {
      let e = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    for (spec, words) in [
      (
        "app/prod|clear",
        "Invalid spec parameter 'clear' | it has no value",
      ),
      ("app/prod|uid=abc", "Invalid uid=abc |"),
      ("app/prod|gid=1.5", "Invalid gid=1.5 |"),
      ("app/prod|clear=flase", "Invalid clear=flase |"),
      ("app/prod|sync=soon", "Invalid sync=soon |"),
      ("app/prod|transport=tcp", "Invalid transport=tcp |"),
      (
        "app/prod|kind=kubernetes|namespace=apps|sync=soon",
        "Invalid sync=soon |",
      ),
      (
        "app/prod|kind=kubernetes|namespace=apps|transport=tcp",
        "Invalid transport=tcp |",
      ),
    ] {
      let e = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    // A parameter with no `=` that does not read as a parameter name
    // is not in the error: it is possibly a credential.
    let e = EnvironmentMountOptions::parse(
      "app/prod|Authorization: Bearer abc",
    )
    .unwrap_err();
    let message = format!("{e:#}");
    assert!(
      message.contains("it has no '='")
        && !message.contains("Bearer"),
      "{message}"
    );
    // An empty parameter is not an error.
    assert!(EnvironmentMountOptions::parse("app/prod|").is_ok());
    assert!(
      FilesystemMountOptions::parse("app||rw=false|", &filesystems)
        .is_ok()
    );
    // Each correct value is read as before.
    let options = FilesystemMountOptions::parse(
      "app|rw=TRUE|interpolated=False|uid=1000|sync=90|clear=false|transport=HTTP",
      &filesystems,
    )
    .unwrap();
    assert!(options.rw);
    assert!(!options.interpolated);
    assert!(!options.clear_on_shutdown);
    assert_eq!((options.uid, options.gid), (Some(1000), Some(1000)));
    assert_eq!(options.sync_interval, Duration::from_secs(90));
    assert_eq!(options.transport, Transport::Http);
  }

  /// The two defaults of the mount specs: a value that Periphery
  /// cannot read is an error, and it stops the start
  /// ([check_config]).
  #[test]
  fn the_defaults_of_the_specs_are_checked() {
    assert!(check_defaults("ws", "300s").is_ok());
    assert!(check_defaults("HTTP", "5m").is_ok());
    let e = check_defaults("htp", "300s").unwrap_err();
    assert!(
      format!("{e:#}").contains("Invalid default_transport \"htp\""),
      "{e:#}"
    );
    for zero in ["0", "0s"] {
      let e = check_defaults("ws", zero).unwrap_err();
      assert!(
        format!("{e:#}").contains("the minimum is one second"),
        "{zero}: {e:#}"
      );
    }
    let e = check_defaults("ws", "5min").unwrap_err();
    assert!(
      format!("{e:#}")
        .contains("Invalid default_sync_interval \"5min\""),
      "{e:#}"
    );
  }

  /// A parameter that has no effect for the type of a filesystem
  /// mount is an error. With `allow=` on a tmpfs mount, the users of
  /// the list cannot read the files. A sync interval of zero is also
  /// an error.
  #[test]
  fn a_parameter_with_no_effect_for_the_kind_is_an_error() {
    let filesystems = filesystems();
    for (spec, words) in [
      ("app|allow=1001", "Invalid allow= with kind=tmpfs"),
      (
        "app|kind=tmpfs|allow=1001:rw",
        "Invalid allow= with kind=tmpfs",
      ),
      ("app|kind=fuse|sync=30", "Invalid sync= with kind=fuse"),
      (
        "app|kind=fuse|interval=30",
        "Invalid interval= with kind=fuse",
      ),
      ("app|kind=fuse|clear=false", "Invalid clear= with kind=fuse"),
      ("app|sync=0", "Invalid sync=0 | the minimum is one second"),
      (
        "app|kind=kubernetes|namespace=apps|interval=0s",
        "Invalid interval=0s | the minimum is one second",
      ),
    ] {
      let e = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    let e =
      EnvironmentMountOptions::parse("app/prod|sync=0").unwrap_err();
    assert!(
      format!("{e:#}").contains("the minimum is one second"),
      "{e:#}"
    );
    // The parameters of the kind are read as before.
    let fuse = FilesystemMountOptions::parse(
      "app|kind=fuse|allow=1001:rw|uid=1000|rw=true|interpolated=false",
      &filesystems,
    )
    .unwrap();
    assert_eq!(fuse.allow, vec![(1001, true)]);
    let tmpfs = FilesystemMountOptions::parse(
      "app|sync=30|clear=false|uid=1000",
      &filesystems,
    )
    .unwrap();
    assert_eq!(tmpfs.sync_interval, Duration::from_secs(30));
    assert!(!tmpfs.clear_on_shutdown);
  }

  /// An error shows a value only when it reads as one value. The
  /// label of a spec shows a parameter only when it reads as a
  /// parameter name. A spec that Periphery cannot read possibly has
  /// a credential in an incorrect position. The error and the label
  /// go to the log and to the refused marker.
  #[test]
  fn errors_and_labels_show_no_text_that_is_possibly_a_credential() {
    use cicada_client::entities::config::REDACTED;
    assert_eq!(shown("5min"), "5min");
    assert_eq!(shown("1001:rw"), "1001:rw");
    assert_eq!(shown(""), "");
    assert_eq!(shown(&"x".repeat(64)), "x".repeat(64));
    for (value, characters) in [
      ("5s bearer=tok3n", 15),
      ("a=b", 3),
      ("tok\t3n", 6),
      ("tok\u{0}3n", 6),
    ] {
      assert_eq!(
        shown(value),
        format!("<not shown: {characters} characters>"),
        "{value:?}"
      );
    }
    assert_eq!(shown(&"x".repeat(65)), "<not shown: 65 characters>");

    // A value with the next parameter in it, with no `|` between
    // them: the error does not show it.
    for spec in [
      "app/prod|sync=5m tok3n",
      "app/prod|uid=1000 tok3n",
      "app/prod|clear=false; tok3n",
      "app/prod|transport=http tok3n",
      "app/prod|mode=0400 tok3n",
      "app/prod|kind=dir tok3n",
      "app/prod|local=../x tok3n",
      "app/prod|kind=file|keys=A,#tok3n x",
      "app/prod|keys=a/tok3n x,a_tok3n x",
      "app/prod|kind=dir|keys=a/tok3n x,a_tok3n x",
      "app/prod|kind=kubernetes|namespace=Apps tok3n",
      "app/prod|kind=kubernetes|namespace=apps|secret=App tok3n",
    ] {
      let message = format!(
        "{:#}",
        EnvironmentMountOptions::parse(spec).unwrap_err()
      );
      assert!(
        message.contains("<not shown: ")
          && !message.contains("tok3n"),
        "{spec}: {message}"
      );
    }
    let message = format!(
      "{:#}",
      FilesystemMountOptions::parse(
        "app|kind=fuse|allow=1001:rw tok3n",
        &filesystems()
      )
      .unwrap_err()
    );
    assert!(
      message.contains("Invalid allow= entry <not shown: ")
        && !message.contains("tok3n"),
      "{message}"
    );
    for spec in [
      "app|kind=nfs tok3n",
      "app|local=/x/../y tok3n",
      "app|kind=kubernetes|namespace=apps|configmap=Cfg tok3n",
      "app|kind=kubernetes|namespace=Apps tok3n|secret=tls",
    ] {
      let message = format!(
        "{:#}",
        FilesystemMountOptions::parse(spec, &filesystems())
          .unwrap_err()
      );
      assert!(
        message.contains("<not shown: ")
          && !message.contains("tok3n"),
        "{spec}: {message}"
      );
    }
    // A value that reads as one value is in the error, with the cause
    // that the parser gives.
    let message = format!(
      "{:#}",
      EnvironmentMountOptions::parse("app/prod|sync=5min")
        .unwrap_err()
    );
    assert!(
      message.contains("Invalid sync=5min | Invalid duration unit"),
      "{message}"
    );
    let message = format!(
      "{:#}",
      EnvironmentMountOptions::parse("app/prod|sync=5m tok3n")
        .unwrap_err()
    );
    assert!(
      message.contains(
        "Invalid sync=<not shown: 8 characters> | expected a time like 30s, 5m or 2h"
      ),
      "{message}"
    );

    // The label of a spec, for the log and for the refused marker.
    assert_eq!(spec_label("app"), "app");
    assert_eq!(
      spec_label(" app | uid=abc |clear|local=x.env"),
      "app|uid=abc|clear|local=x.env"
    );
    assert_eq!(
      spec_label("app/prod|kyes=DB_PASSWORD|local=typo.env"),
      format!("app/prod|kyes={REDACTED}|local=typo.env")
    );
    assert_eq!(
      spec_label(
        "app/prod|Authorization: Bearer abc|sync=5m token=tok3n||rw"
      ),
      format!(
        "app/prod|{REDACTED}|sync=<not shown: 14 characters>|rw"
      )
    );
    assert_eq!(
      spec_label("app/prod|dGhpcw==x"),
      format!("app/prod|{REDACTED}")
    );
    // A source with a parameter in it: the label has the text before
    // that parameter.
    assert_eq!(
      spec_label(
        "app/prod, shared,kind=dir,local=/run/tok3n|rw=true"
      ),
      format!("app/prod, shared,{REDACTED}|rw=true")
    );
    assert_eq!(
      spec_label("app token=tok3n"),
      format!("app {REDACTED}")
    );
    // The label of a correct spec has each value: a list with spaces
    // (without the spaces), and a long list.
    assert_eq!(
      spec_label(
        "app|kind=fuse|allow=1001, 1002 + 1003|env=app/prod, shared"
      ),
      "app|kind=fuse|allow=1001,1002+1003|env=app/prod,shared"
    );
    let names = (0..40)
      .map(|index| format!("SECRET_NAME_{index}"))
      .collect::<Vec<_>>()
      .join(",");
    assert_eq!(
      spec_label(&format!(
        "app/prod|keys={names}|local=/run/a/b.env"
      )),
      format!("app/prod|keys={names}|local=/run/a/b.env")
    );
    assert_eq!(
      spec_label("app/prod|keys=A, B tok3n"),
      "app/prod|keys=<not shown: 10 characters>"
    );
    assert_eq!(
      spec_label("app/prod|local=a=tok3n"),
      "app/prod|local=<not shown: 7 characters>"
    );
    assert_eq!(
      spec_label(&format!("app/prod|local=/{}", "x".repeat(4096))),
      "app/prod|local=<not shown: 4097 characters>"
    );
  }

  /// A value that has a parameter of a mount in it, with no `|`
  /// before that parameter, is an error. Periphery reads such a text
  /// as one value. The second parameter has no effect, and the first
  /// one has a value that its author did not give.
  #[test]
  fn a_value_with_a_parameter_in_it_is_an_error() {
    let filesystems = filesystems();
    for (spec, words) in [
      (
        "app|local=x.yaml uid=1000",
        "Invalid spec parameter local= | its value has 'uid=' in it: put '|' before uid=",
      ),
      (
        "app|sync=5m  clear=false",
        "sync= | its value has 'clear=' in it",
      ),
      (
        "app|remote=conf\trw=true",
        "remote= | its value has 'rw=' in it",
      ),
      (
        "app|env=app/prod, shared kind = fuse",
        "env= | its value has 'kind=' in it",
      ),
    ] {
      let e = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    for (spec, words) in [
      (
        "app/prod|keys=A,B sync=5m",
        "keys= | its value has 'sync=' in it",
      ),
      (
        "app/prod|kind=kubernetes|namespace=apps secret=app",
        "namespace= | its value has 'secret=' in it",
      ),
    ] {
      let e = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    // A word also starts after `,`: other tools have `,` between two
    // parameters.
    for (spec, words) in [
      (
        "app|local=x.yaml,uid=1000",
        "local= | its value has 'uid=' in it",
      ),
      (
        "app|env=app/prod,kind=fuse",
        "env= | its value has 'kind=' in it",
      ),
    ] {
      let e = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    let e = EnvironmentMountOptions::parse("app/prod|keys=A,sync=5m")
      .unwrap_err();
    assert!(
      format!("{e:#}")
        .contains("keys= | its value has 'sync=' in it"),
      "{e:#}"
    );
    // A list with `,` and no parameter after it is a list.
    let options = FilesystemMountOptions::parse(
      "app|kind=fuse|allow=1001:rw,1002|env=a,b",
      &filesystems,
    )
    .unwrap();
    assert_eq!(options.allow, vec![(1001, true), (1002, false)]);
    assert_eq!(options.environments, ["a", "b"]);
    // The function itself: a word starts after a space, and after a
    // character of `separators`. The result is the name of a known
    // parameter. The name can have capital letters, and `=` can come
    // after spaces.
    let known = ["uid", "sync", "t", "timeout"];
    let found =
      |value: &str| parameter_in_a_value(value, &known, &SEPARATORS);
    for (value, name) in [
      ("a uid=1", "uid"),
      ("a,uid=1", "uid"),
      ("a;uid=1", "uid"),
      ("a\\uid=1", "uid"),
      ("a, \t sync =1", "sync"),
      ("a timeout=1", "timeout"),
      ("a t=1", "t"),
      ("é uid=1", "uid"),
    ] {
      assert_eq!(found(value), Some(name), "{value}");
    }
    // A name with capital letters is not a parameter.
    for value in [
      "",
      "uid=1",
      "a=b",
      "a uid",
      "a uidx=1",
      "a xuid=1",
      "a x=1",
      "a ui",
      "a,b",
      "a b; c",
      "é ü=1",
      "a b UID=1",
      "a,Uid=1",
    ] {
      assert_eq!(found(value), None, "{value}");
    }
    // A word starts after `,`, `;` and `\` only with these characters
    // in `separators`.
    assert_eq!(parameter_in_a_value("a,uid=1", &known, &[]), None);
    assert_eq!(
      parameter_in_a_value("a\tuid=1", &known, &[]),
      Some("uid")
    );
    assert_eq!(
      parameter_in_a_value("a\\uid=1", &known, &['\\']),
      Some("uid")
    );
    assert_eq!(
      parameter_in_a_value("a;uid=1", &known, &['\\']),
      None
    );
    // The error has the names of the two parameters, and no part of
    // the value.
    let message = format!(
      "{:#}",
      EnvironmentMountOptions::parse(
        "app/prod|local=tok3n.env uid=1000"
      )
      .unwrap_err()
    );
    assert!(!message.contains("tok3n"), "{message}");
    // A parameter that does not read as a parameter name is not in
    // the error.
    let message = format!(
      "{:#}",
      EnvironmentMountOptions::parse("app/prod|dGhpcw==a uid=1")
        .unwrap_err()
    );
    assert!(
      message.contains("its value has 'uid=' in it")
        && !message.contains("dGhpcw"),
      "{message}"
    );
    // A value with a space and no parameter after it is a value.
    let options = FilesystemMountOptions::parse(
      "app|remote=my folder/app.yaml|env=app/prod, shared",
      &filesystems,
    )
    .unwrap();
    assert_eq!(
      options.remote_path,
      Some(PathBuf::from("my folder/app.yaml"))
    );
    assert_eq!(options.environments, ["app/prod", "shared"]);
    // A word with `=` that is not a parameter of a mount is a part
    // of the value: a path can have such a word.
    for spec in [
      "app|remote=a signal=b",
      "app|remote=Team Docs/release=2024",
      "app|remote=certs/CN=svc,UID=svc.pem",
    ] {
      assert!(
        FilesystemMountOptions::parse(spec, &filesystems).is_ok(),
        "{spec}"
      );
    }
  }

  /// No value of a mount spec has a second parameter of a mount in
  /// it: after a space, `,`, `;` or `\`. The source of the spec has
  /// none. The error and the label of the spec do not show the text.
  /// A word with `=` that is not a parameter is not always an error,
  /// but no label and no error shows it.
  #[test]
  fn no_value_of_a_mount_spec_has_a_second_parameter() {
    use cicada_client::entities::config::REDACTED;
    let filesystems = filesystems();
    let parse = |spec: &str| {
      if spec.starts_with("app|") {
        FilesystemMountOptions::parse(spec, &filesystems).map(|_| ())
      } else {
        EnvironmentMountOptions::parse(spec).map(|_| ())
      }
    };
    for key in mount_params() {
      for separator in [" ", ",", ";", "\t", "\\", " , "] {
        for source in ["app", "app/prod"] {
          // A parameter of a mount.
          let spec = format!("{source}|{key}=v{separator}uid=tok3n");
          let error = format!("{:#}", parse(&spec).unwrap_err());
          let label = spec_label(&spec);
          assert!(
            error.contains(&format!(
              "Invalid spec parameter {key}= | its value has 'uid=' in it: put '|' before uid="
            )) && !error.contains("tok3n")
              && !label.contains("tok3n"),
            "{spec:?}: {error} | {label}"
          );
          // A word with `=` that is not a parameter.
          let spec = format!("{source}|{key}=v{separator}x=tok3n");
          if let Err(e) = parse(&spec) {
            assert!(
              !format!("{e:#}").contains("tok3n"),
              "{spec:?}: {e:#}"
            );
          }
          assert!(!spec_label(&spec).contains("tok3n"), "{spec:?}");
        }
      }
    }
    // The source of an environment spec: no environment has `=` in
    // its name. The text after a `;` in a variable is a spec.
    for (spec, words) in [
      (
        "app/prod,kind=dir,local=/run/secrets",
        "Invalid spec | the text before its first '|' has 'kind=' in it: put '|' before kind=",
      ),
      ("app/prod,keys=DB_URL|local=db.env", "has 'keys=' in it"),
      ("uid=1000", "has 'uid=' in it: put '|' before uid="),
      (
        "app/prod x=tok3n|local=db.env",
        "has '=' in it: no environment has '=' in its name",
      ),
      (
        "token=tok3n",
        "has '=' in it: no environment has '=' in its name (in a variable, ';' is between two specs)",
      ),
      (
        "app/prod;X-Token=tok3n",
        "no environment has '=' in its name",
      ),
    ] {
      let error = format!(
        "{:#}",
        EnvironmentMountOptions::parse(spec).unwrap_err()
      );
      let label = spec_label(spec);
      assert!(
        error.contains(words)
          && !error.contains("tok3n")
          && !label.contains("tok3n")
          && label.contains(REDACTED),
        "{spec:?}: {error} | {label}"
      );
    }
    // The source of a filesystem spec: a parameter of a mount after
    // its first word. The error is the same with no list of the
    // filesystems (the check of an annotation, of a label).
    for spec in [
      "app,kind=fuse,local=/x",
      "app kind=fuse|local=/x",
      "app\\kind=fuse",
    ] {
      for listed in [&filesystems[..], &[]] {
        let e =
          FilesystemMountOptions::parse(spec, listed).unwrap_err();
        assert!(
          format!("{e:#}").contains(
            "Invalid spec | the text before its first '|' has 'kind=' in it: put '|' before kind="
          ) && e.downcast_ref::<NotListed>().is_none(),
          "{spec:?}: {e:#}"
        );
      }
    }
    // The name of a filesystem can have `=` and a space. A name that
    // Core does not list is not an error of the spec: the mount
    // waits for the filesystem. The error and the label do not show
    // a name with `=`.
    for spec in [
      "Grafana (env=prod)|kind=fuse",
      "app token=tok3n|kind=fuse",
      "token=tok3n",
    ] {
      let e = FilesystemMountOptions::parse(spec, &[]).unwrap_err();
      let error = format!("{e:#}");
      assert!(
        e.downcast_ref::<NotListed>().is_some()
          && error
            .contains("No filesystem found matching <not shown: ")
          && !error.contains("tok3n")
          && !spec_label(spec).contains("tok3n"),
        "{spec:?}: {error}"
      );
    }
    assert_eq!(
      NotListed {
        filesystem: "Team Docs".to_string()
      }
      .to_string(),
      "No filesystem found matching Team Docs"
    );
    assert_eq!(shown_name("a\u{7}b"), "<not shown: 3 characters>");
    // The text after a `;` in a variable is a spec. A parameter of a
    // mount as its source is the same error, also for a filesystem.
    for (spec, found) in
      [("uid=1000", "uid"), ("local=/etc/app", "local")]
    {
      let e = FilesystemMountOptions::parse(spec, &[]).unwrap_err();
      assert!(
        format!("{e:#}").contains(&format!(
          "Invalid spec | the text before its first '|' has '{found}=' in it: put '|' before {found}= (in a variable, ';' is between two specs)"
        )) && e.downcast_ref::<NotListed>().is_none(),
        "{spec:?}: {e:#}"
      );
    }
    assert!(
      FilesystemMountOptions::parse(
        "uid=1000|kind=fuse",
        &filesystems_named("uid=1000")
      )
      .is_ok()
    );
    // The errors that have the name of the filesystem do not show a
    // name with `=`.
    for (spec, words) in [
      (
        "token=a/b",
        "Invalid filesystem name \"<not shown: 9 characters>\"",
      ),
      (
        "token=tok3n|bogus=1",
        "The filesystem <not shown: 11 characters> mount does not take",
      ),
      (
        "token=tok3n|kind=kubernetes|namespace=apps|secret=x|bogus=1",
        "The filesystem <not shown: 11 characters> mount does not take",
      ),
      (
        "token=tok3n|kind=kubernetes|namespace=apps",
        "No object name for filesystem <not shown: 11 characters>",
      ),
    ] {
      let error = format!(
        "{:#}",
        FilesystemMountOptions::parse(spec, &[]).unwrap_err()
      );
      assert!(
        error.contains(words) && !error.contains("tok3n"),
        "{spec:?}: {error}"
      );
    }
    // The name of a filesystem that Core lists is correct as it is.
    let odd = filesystems_named("odd name, kind=fuse");
    let options = FilesystemMountOptions::parse(
      "odd name, kind=fuse|kind=fuse",
      &odd,
    )
    .unwrap();
    assert_eq!(options.filesystem.0, "id-1");
    // A source with no parameter in it is read as before.
    let options =
      EnvironmentMountOptions::parse("app/prod, shared+base")
        .unwrap();
    assert_eq!(options.environments, ["app/prod", "shared", "base"]);

    // A name of `keys=` that is a parameter of a mount, also as the
    // first name: a workload gives its names in a different
    // sequence.
    for spec in [
      "app/prod|kind=dir|keys=A,sync=5m",
      "app/prod|kind=dir|keys=sync=5m,A",
      "app/prod|keys=sync = 5m",
    ] {
      let error = format!(
        "{:#}",
        EnvironmentMountOptions::parse(spec).unwrap_err()
      );
      assert!(
        error.contains(
          "Invalid spec parameter keys= | its value has 'sync=' in it: put '|' before sync="
        ),
        "{spec:?}: {error}"
      );
    }
    // A secret that a provider gives can have `=` in its name, and a
    // secret directory has a file for it. The name of the mount does
    // not show such a name. An env file cannot have it.
    for spec in [
      "app/prod|keys=x=tok3n,A",
      "app/prod|kind=dir|keys=x=tok3n,A",
    ] {
      let odd = EnvironmentMountOptions::parse(spec).unwrap();
      assert_eq!(
        odd.keys,
        Some(vec!["x=tok3n".to_string(), "A".to_string()]),
        "{spec}"
      );
      assert_eq!(
        odd.selection(),
        " (keys=<not shown: 7 characters>,A)",
        "{spec}"
      );
      assert!(!odd.label().contains("tok3n"), "{spec}");
    }
    let error = format!(
      "{:#}",
      EnvironmentMountOptions::parse(
        "app/prod|kind=file|keys=A,x=tok3n"
      )
      .unwrap_err()
    );
    assert!(
      error.contains("an env file cannot have the secret")
        && !error.contains("tok3n"),
      "{error}"
    );
    // No environment has `=` in its name.
    for (spec, key) in [
      ("app|env=app/prod,x=tok3n", "env"),
      ("app|environments=x=tok3n", "environments"),
    ] {
      let error = format!(
        "{:#}",
        FilesystemMountOptions::parse(spec, &filesystems)
          .unwrap_err()
      );
      assert!(
        error.contains(&format!(
          "Invalid {key}= | a name has '=' in it: no environment has '=' in its name, put '|' before the next parameter"
        )) && !error.contains("tok3n"),
        "{spec:?}: {error}"
      );
    }
  }

  /// A segment that is no known parameter is shown only when it
  /// reads as a parameter name: anything else may be a credential
  /// that lost its key.
  #[test]
  fn only_parameter_names_are_shown() {
    for key in ["rw", "intepolated", "content_type", "token"] {
      assert!(reads_as_key(key), "{key}");
    }
    for secret in [
      "",
      "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9",
      "dGhpcyBpcyBhIHRva2VuIQ",
      "ghp_0123456789abcdef",
      "bearer:tok",
      "a_parameter_name_too_long",
    ] {
      assert!(!reads_as_key(secret), "{secret}");
    }
  }

  /// The parameters of `spec` its kind does not take, as its parser
  /// refuses them (see [refuse_unknown_params]).
  fn ignored<'a>(spec: &'a str, takes: &[&str]) -> Vec<&'a str> {
    unknown_params(&parse_kv_map(spec).unwrap(), takes)
  }

  /// A tmpfs or FUSE filesystem spec rejects a parameter with an
  /// error in its spelling, and a parameter of a different type of
  /// mount. It does not reject its own parameters, with each of
  /// their names.
  #[test]
  fn filesystem_specs_refuse_parameters_they_do_not_take() {
    let own = "remote=a|path=a|folder=a|file=a|kind=fuse|type=fuse|local=x|mount=x|rw=false|interpolated=true|env=e|envs=e|environments=e|uid=1|gid=1|allow=2|sync=5m|interval=5m|clear=true|transport=ws";
    assert!(ignored(own, FILESYSTEM_PARAMS).is_empty());
    assert_eq!(
      ignored(
        "uuid=1000|alow=1001|mode=0444|intepolated=false|secret=s",
        FILESYSTEM_PARAMS
      ),
      ["alow", "intepolated", "mode", "secret", "uuid"]
    );
    // The error has each name that reads as a parameter name. A
    // name that does not is not in the error: it is possibly a
    // credential.
    let e = FilesystemMountOptions::parse(
      "app|uuid=1000|mode=0444|Bearer abc=x",
      &filesystems(),
    )
    .unwrap_err();
    let message = format!("{e:#}");
    assert!(
      message.contains(
        "The filesystem app mount does not take the spec parameter(s) 'mode=', 'uuid=' and 1 more (not shown"
      ) && message.contains("a tmpfs mount takes")
        && !message.contains("Bearer"),
      "{message}"
    );
    let e = FilesystemMountOptions::parse(
      "app|kind=kubernetes|namespace=apps|namespce=x",
      &filesystems(),
    )
    .unwrap_err();
    let message = format!("{e:#}");
    assert!(
      message.contains("'namespce='")
        && message.contains("kind=kubernetes filesystem mounts take"),
      "{message}"
    );
  }

  /// A `kind=kubernetes` filesystem spec takes the object
  /// parameters; the file parameters have an error of their own.
  #[test]
  fn kubernetes_filesystem_specs_refuse_parameters_they_do_not_take()
  {
    let own = "remote=a|kind=kubernetes|secret=s|configmap=c|namespace=n|ns=n|secret_type=t|interpolated=false|env=e|sync=5m|transport=http|uid=1|gid=1|allow=2|clear=false|rw=false";
    assert!(ignored(own, FILESYSTEM_KUBERNETES_PARAMS).is_empty());
    assert_eq!(
      ignored(
        "namespce=apps|mode=0444|name=s|format=dir",
        FILESYSTEM_KUBERNETES_PARAMS
      ),
      ["format", "mode", "name", "namespce"]
    );
  }

  /// An environment file / secret directory spec: `allow=` and
  /// `rw=` are a filesystem mount's, `type=` is not its kind's
  /// alias (`format=` is), and `env=` is no parameter of it (the
  /// environments lead the spec).
  #[test]
  fn environment_specs_refuse_parameters_they_do_not_take() {
    let own = "kind=dir|format=dir|local=x|mount=x|uid=1|gid=1|mode=0440|perm=0440|sync=5m|interval=5m|clear=true|transport=ws";
    assert!(ignored(own, ENVIRONMENT_PARAMS).is_empty());
    assert_eq!(
      ignored(
        "allow=1001|rw=true|type=dir|env=x|mdoe=0444",
        ENVIRONMENT_PARAMS
      ),
      ["allow", "env", "mdoe", "rw", "type"]
    );
    let e = EnvironmentMountOptions::parse("app/prod|allow=1001")
      .unwrap_err();
    assert!(
      format!("{e:#}").contains(
        "The environment app/prod mount does not take the spec parameter(s) 'allow=' | env and dir mounts take"
      ),
      "{e:#}"
    );
    // The typo of `keys=`: with a warning, the mount gets each
    // secret of the environment.
    for spec in ["app/prod|kyes=A", "app/prod|kind=dir|kyes=A"] {
      let e = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(format!("{e:#}").contains("'kyes='"), "{spec}: {e:#}");
    }
    let e = EnvironmentMountOptions::parse(
      "app/prod|kind=kubernetes|namespace=apps|kyes=A",
    )
    .unwrap_err();
    let message = format!("{e:#}");
    assert!(
      message.contains("'kyes='")
        && message
          .contains("kind=kubernetes environment mounts take"),
      "{message}"
    );
  }

  /// A `kind=kubernetes` environment spec takes the Secret
  /// parameters; `configmap=` is a filesystem mount's.
  #[test]
  fn kubernetes_environment_specs_refuse_parameters_they_do_not_take()
  {
    let own = "kind=kubernetes|format=k8s|secret=s|name=s|namespace=n|ns=n|secret_type=t|sync=5m|interval=5m|transport=http|uid=1|gid=1|mode=0400|perm=0400|clear=false";
    assert!(ignored(own, ENVIRONMENT_KUBERNETES_PARAMS).is_empty());
    assert_eq!(
      ignored(
        "configmap=c|rw=true|remote=a|secert=s",
        ENVIRONMENT_KUBERNETES_PARAMS
      ),
      ["configmap", "remote", "rw", "secert"]
    );
  }
}
