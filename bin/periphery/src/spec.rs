//! The grammar of the specs of the configuration, and what their
//! errors and labels show.
//!
//! A mount spec, a hook spec, the label of a Swarm secret and the
//! annotation of a Kubernetes workload each give a source, then
//! `key=value` parameters with `|` between them ([parse_kv_pairs]).
//! A spec that Periphery cannot read possibly has a credential in an
//! incorrect position: a token pasted with no key, or the next
//! parameter in a value when its `|` is not there
//! ([parameter_in_a_value]). The errors and the labels of the specs
//! show only a text that reads as one name or one value
//! ([reads_as_key], [shown], [shown_in_a_label], [shown_url],
//! [shown_name]). A different text is given as its number of
//! characters.
//!
//! Each type of spec reads its own parameters with these functions:
//! [crate::options] the mount specs, [crate::hooks] the hook specs,
//! and [crate::declared] the specs that Swarm secrets and Kubernetes
//! workloads declare.

use anyhow::anyhow;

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
/// [spec_label](crate::options::spec_label), and the label of a hook
/// spec. The rule is the rule of [shown], with two differences for
/// the values of a correct spec. A list can have spaces before and
/// after each `,` and `+`: the result has the list with no spaces. A
/// value can be long, as a list of names or a path is.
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

/// The characters that start a word in the value of a parameter,
/// other than a space ([`later_words`]). Some operators put `,` or
/// `;` between two parameters. An operator can also get `\` for `|`:
/// the two are on one key.
pub(crate) const SEPARATORS: [char; 3] = [',', ';', '\\'];

/// Gives the position of each word of `value` after its first word.
/// A word starts after a space, and after a character of
/// `separators`.
pub(crate) fn later_words<'a>(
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
pub(crate) fn parameter_at<'a>(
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

/// Reads the value of the boolean parameter `key` of a spec: `true`
/// or `false`, in capital or small letters. The result is `default`
/// for a spec with no such parameter (`value` is `None`). A
/// different value is an error. If Periphery used the default for
/// it, an error in the spelling (`interpolated=flase`) gives the
/// opposite effect.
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

#[cfg(test)]
mod tests {
  use super::*;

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
}
