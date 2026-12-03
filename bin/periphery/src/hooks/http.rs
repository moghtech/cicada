//! The `http=` action: a request to a url, for applications with a
//! reload endpoint (prometheus' `/-/reload`, a Kubernetes rollout
//! restart as a PATCH of the deployment, any webhook). The
//! primitive the container action is built on.

use std::{
  path::{Path, PathBuf},
  time::Duration,
};

use anyhow::{Context as _, anyhow};
use cicada_client::reqwest::{
  self, Certificate, Client, Method, StatusCode, Url,
  header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue},
};

use mogh_logger::redact_url_credentials;

use super::{
  HookChange, RunOutput,
  spec::{HookParams, ParseContext},
};

pub(super) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How much of a response body a log line carries.
const EXCERPT_LEN: usize = 1024;
/// The most of a `file:` value (a url, a token, a header value)
/// read: far more than any of them, a bound on what a file someone
/// else writes can make periphery read.
const VALUE_FILE_LIMIT: usize = 64 * 1024;
/// The most of a `body=file:` read: a config posted to a reload
/// endpoint can outgrow a token many times, a bound all the same.
const BODY_FILE_LIMIT: usize = 4 * 1024 * 1024;
/// The most of a response body a hook reads: enough for the log
/// excerpt, or the engine's JSON error message. A url answering with
/// something large is never read into memory whole.
const BODY_READ_LIMIT: usize = 64 * 1024;

#[derive(Clone)]
pub struct HttpAction {
  /// `http=`: the url, or the file holding it.
  pub url: UrlSource,
  pub method: Method,
  /// `header=Name: value`, repeatable.
  pub headers: Vec<(HeaderName, ValueSource)>,
  /// `bearer=`: an `Authorization: Bearer` header.
  pub bearer: Option<ValueSource>,
  /// `body=`, with placeholders (see [render_body]): given inline,
  /// or read from a file when the hook fires (`file:<path>`), as
  /// written, placeholders included.
  pub body: Option<ValueSource>,
  /// `content_type=`
  pub content_type: Option<HeaderValue>,
  /// `timeout=` for the whole request.
  pub timeout: Duration,
  /// `insecure=true`: no TLS verification.
  pub insecure: bool,
  /// `unix=`: send over this unix socket instead of TCP, `http=`
  /// then being the request path (see [check_target]).
  pub unix: Option<PathBuf>,
  client: Client,
}

/// Never derived: the url can carry credentials, the headers and
/// the bearer are tokens, the body may hold one. Shows the request
/// as [HttpAction::describe] does, the header names (a value only
/// as the file it is read from) and the body's size.
impl std::fmt::Debug for HttpAction {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let value = |source: &ValueSource| match source {
      ValueSource::Literal(_) => String::from("<redacted>"),
      ValueSource::File(path) => format!("file:{}", path.display()),
    };
    f.debug_struct("HttpAction")
      .field("request", &self.describe())
      .field(
        "headers",
        &self
          .headers
          .iter()
          .map(|(name, source)| format!("{name}: {}", value(source)))
          .collect::<Vec<_>>(),
      )
      .field("bearer", &self.bearer.as_ref().map(value))
      .field(
        "body",
        &self.body.as_ref().map(|body| match body {
          ValueSource::Literal(body) => {
            format!("{} bytes", body.len())
          }
          ValueSource::File(path) => {
            format!("file:{}", path.display())
          }
        }),
      )
      .field("content_type", &self.content_type)
      .field("timeout", &self.timeout)
      .finish_non_exhaustive()
  }
}

/// A header (or bearer) value, or the body: given inline, or read
/// from a file when the hook fires (`file:<path>`), so a rotated
/// token, such as a Kubernetes projected service account token, is
/// always current, and a body is the file's current contents (a
/// config posted to a reload endpoint).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueSource {
  Literal(String),
  File(PathBuf),
}

impl ValueSource {
  pub fn parse(value: &str) -> ValueSource {
    match value.strip_prefix("file:") {
      Some(path) => ValueSource::File(PathBuf::from(path.trim())),
      None => ValueSource::Literal(value.to_string()),
    }
  }

  /// A header or bearer value: a file's contents trimmed.
  pub async fn resolve(&self) -> anyhow::Result<String> {
    match self {
      ValueSource::Literal(value) => Ok(value.clone()),
      ValueSource::File(path) => {
        read_file_value(path, VALUE_FILE_LIMIT)
          .await
          .map(|contents| contents.trim().to_string())
      }
    }
  }

  /// A body: a file's contents as written, up to
  /// [BODY_FILE_LIMIT].
  pub async fn resolve_body(&self) -> anyhow::Result<String> {
    match self {
      ValueSource::Literal(value) => Ok(value.clone()),
      ValueSource::File(path) => {
        read_file_value(path, BODY_FILE_LIMIT).await
      }
    }
  }

  fn file(&self) -> Option<&Path> {
    match self {
      ValueSource::Literal(_) => None,
      ValueSource::File(path) => Some(path),
    }
  }
}

/// A `file:` value's contents, off the blocking pool (see
/// [read_value_file]).
async fn read_file_value(
  path: &Path,
  limit: usize,
) -> anyhow::Result<String> {
  let owned = path.to_path_buf();
  tokio::task::spawn_blocking(move || read_value_file(&owned, limit))
    .await
    .context("The read of a file: value was cancelled")?
    .with_context(|| format!("Failed to read {path:?}"))
}

/// The contents of a `file:` value (the url of `http=file:`, a
/// `bearer=` or header value, a body). The path is the operator's
/// (a symlink on it is followed: a Kubernetes token is one), but
/// the file may be written by someone else, a url file inside a
/// mount by the mount's writers: only a regular file is read, at
/// most `limit` bytes, and the open never waits (on a FIFO, it used
/// to block a blocking-pool thread for good).
fn read_value_file(
  path: &Path,
  limit: usize,
) -> anyhow::Result<String> {
  let (contents, _) =
    crate::bounded::read_regular_file(path, limit, true)?;
  Ok(String::from_utf8(contents)?)
}

/// Whether `path` is inside one of the mounts (or below the mount
/// root): its contents are then a Cicada filesystem's, set by
/// whoever may write that filesystem in Cicada (and, on an rw
/// mount, by the mount's local user), not the operator's. Compared
/// as given and, when it resolves, without symlinks.
fn in_a_mount(path: &Path, ctx: &ParseContext<'_>) -> bool {
  let inside = |path: &Path| {
    std::iter::once(ctx.default_mount_root)
      .chain(ctx.mountpoints.iter().map(PathBuf::as_path))
      .any(|mount| {
        path.starts_with(mount)
          || std::fs::canonicalize(mount)
            .is_ok_and(|mount| path.starts_with(mount))
      })
  };
  let resolved = std::fs::canonicalize(path).ok().or_else(|| {
    let parent = std::fs::canonicalize(path.parent()?).ok()?;
    Some(parent.join(path.file_name()?))
  });
  inside(path) || resolved.is_some_and(|path| inside(&path))
}

/// The `http=` target: the url itself (over `unix=`, the request
/// path), or `file:<path>`, a file holding it that is read each
/// time the hook fires. A webhook
/// whose token is part of its path (Slack, Discord, a Portainer
/// stack webhook) belongs in a file: logs, errors and the
/// `HookRun` span then show the file's path, never the url, while
/// a literal url is shown with only its credentials and query
/// redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlSource {
  Literal(Url),
  File(PathBuf),
}

impl UrlSource {
  /// The url to send this attempt to: a url file is read again,
  /// so a rotated url is picked up, and checked like the spec's.
  async fn resolve(
    &self,
    authorization: bool,
    unix: bool,
  ) -> anyhow::Result<Url> {
    match self {
      UrlSource::Literal(url) => Ok(url.clone()),
      UrlSource::File(path) => {
        let contents =
          read_file_value(path, VALUE_FILE_LIMIT).await?;
        check_file_url(path, contents.trim(), authorization, unix)
      }
    }
  }
}

/// The host a `unix=` hook's url is given: the client ignores it,
/// the socket being the destination, and [HttpAction::describe]
/// leaves it out again.
const UNIX_HOST: &str = "unix";

/// [check_url], or, over a unix socket (`unix`), the request path
/// alone: a target holding no scheme (`/-/reload`, the leading `/`
/// optional) is put on [UNIX_HOST]. A full url still passes, its
/// host ignored.
fn check_target(
  target: &str,
  authorization: bool,
  unix: bool,
) -> anyhow::Result<Url> {
  if unix && !target.contains("://") {
    let path = target.strip_prefix('/').unwrap_or(target);
    return Url::parse(&format!("http://{UNIX_HOST}/{path}"))
      .map_err(|e| anyhow!("{e}"));
  }
  check_url(target, authorization)
}

/// A url, checked: it parses, its scheme is http or https, and it
/// carries no credentials when `authorization` (`bearer=` or an
/// `Authorization` header) is set, since credentials in the url
/// become a Basic `Authorization` header, which would then be sent
/// next to the other one. The error never holds the url (a url
/// parse error only names what is wrong): the caller names it, as
/// redacted as it needs to be.
fn check_url(url: &str, authorization: bool) -> anyhow::Result<Url> {
  let url = Url::parse(url).map_err(|e| anyhow!("{e}"))?;
  if !matches!(url.scheme(), "http" | "https") {
    return Err(anyhow!("the scheme must be http or https"));
  }
  if authorization
    && (!url.username().is_empty() || url.password().is_some())
  {
    return Err(anyhow!(
      "the url carries credentials (sent as Basic authentication) and bearer= or an Authorization header is set too, use one of them"
    ));
  }
  Ok(url)
}

/// Writes the path of a `file:` value for an error and a warning of
/// the parser. A path with `=` is not shown
/// ([crate::spec::shown_name]): it is possibly a path and a
/// second text (`file:/run/token x=...`).
fn shown_path(path: &Path) -> String {
  crate::spec::shown_name(&path.display().to_string())
}

/// [check_url] for the (trimmed) contents of an `http=file:` url
/// file, the error naming the file only.
fn check_file_url(
  path: &Path,
  contents: &str,
  authorization: bool,
  unix: bool,
) -> anyhow::Result<Url> {
  if contents.is_empty() {
    return Err(anyhow!(
      "The url file http=file:{} holds no url",
      shown_path(path)
    ));
  }
  check_target(contents, authorization, unix).map_err(|e| {
    anyhow!("Invalid url in http=file:{} | {e}", shown_path(path))
  })
}

impl HttpAction {
  /// Parses an `http=` action. A url file inside a mount (see
  /// [in_a_mount]) holds Cicada content, so whoever may write it
  /// chooses the url the hook calls: next to `bearer=`, `header=`
  /// or `unix=`, where the device's local credentials go (a pod's
  /// service account token, say), or which local API path a unix
  /// socket hook calls. The operator chose to source the url
  /// there, as from any file others may write, so that only warns
  /// at startup. A url such a file holds at startup that the hook
  /// cannot call only warns too: the mount has not synced it yet.
  pub(super) fn parse(
    target: &str,
    params: &mut HookParams<'_>,
    ctx: &ParseContext<'_>,
  ) -> anyhow::Result<HttpAction> {
    let url_file = target
      .strip_prefix("file:")
      .map(|path| PathBuf::from(path.trim()));
    if url_file
      .as_ref()
      .is_some_and(|path| path.as_os_str().is_empty())
    {
      return Err(anyhow!(
        "Empty path in http=file: | give it the path of a file holding the url"
      ));
    }
    let method = match params.one("method") {
      Some(method) => Method::from_bytes(
        method.trim().to_ascii_uppercase().as_bytes(),
      )
      .map_err(|_| {
        anyhow!("Invalid method={}", crate::spec::shown(method))
      })?,
      None => Method::POST,
    };
    let mut headers = Vec::new();
    for header in params.all("header") {
      let Some((name, value)) = header.split_once(':') else {
        return Err(anyhow!(
          "Invalid header= parameter | expected `header=Name: value`"
        ));
      };
      let name = HeaderName::from_bytes(name.trim().as_bytes())
        .map_err(|e| {
          anyhow!(
            "Invalid header name \"{}\" | {e}",
            crate::spec::shown(name.trim())
          )
        })?;
      let value = ValueSource::parse(value.trim());
      if let ValueSource::Literal(literal) = &value {
        HeaderValue::from_str(literal).map_err(|e| {
          anyhow!("Invalid value for header {name} | {e}")
        })?;
      }
      headers.push((name, value));
    }
    let bearer = params
      .one("bearer")
      .map(|bearer| ValueSource::parse(bearer.trim()));
    let has_authorization =
      headers.iter().any(|(name, _)| *name == AUTHORIZATION);
    if bearer.is_some() && has_authorization {
      return Err(anyhow!(
        "Both bearer= and an Authorization header are set | use one of them"
      ));
    }
    let authorization = bearer.is_some() || has_authorization;
    let unix =
      params.one("unix").map(|unix| PathBuf::from(unix.trim()));
    if let Some(path) = &url_file {
      let local = [
        ("bearer=", bearer.is_some()),
        ("header=", !headers.is_empty()),
        ("unix=", unix.is_some()),
      ]
      .into_iter()
      .filter_map(|(key, set)| set.then_some(key))
      .collect::<Vec<_>>();
      if !local.is_empty() && in_a_mount(path, ctx) {
        warn!(
          "[HOOK] The url file http=file:{} is inside a mount, so whoever may write that Cicada filesystem chooses the url the hook calls with {} | fine when they are trusted with it, as with a bearer= file in the same mount",
          shown_path(path),
          local.join(" / ")
        );
      }
    }
    let url = match url_file {
      // Errors carry the url with its credentials and query
      // redacted: the refusal is logged. A text with a space is not
      // shown (crate::spec::shown_url).
      None => UrlSource::Literal(
        check_target(target, authorization, unix.is_some()).map_err(
          |e| {
            anyhow!(
              "Invalid http= url {:?} | {e}",
              crate::spec::shown_url(target)
            )
          },
        )?,
      ),
      Some(path) => {
        // Read now too, so a bad url in the operator's own file
        // fails at startup. A file not there yet (or empty) may be
        // one of this periphery's own mounts, synced after the
        // hooks are parsed: the hook is kept, and its runs fail
        // (retried like any failure) until the file holds a url.
        match read_value_file(&path, VALUE_FILE_LIMIT) {
          Ok(contents) if !contents.trim().is_empty() => {
            match check_file_url(
              &path,
              contents.trim(),
              authorization,
              unix.is_some(),
            ) {
              Ok(_) => {}
              // Inside a mount, the file holds what an earlier run
              // synced, and its writers set it, not the operator:
              // the mount writes it again after the hooks are
              // parsed, and the hook is parsed once per process. A
              // refusal would outlive the fix of the url in Cicada,
              // so the hook is kept as for a file not there yet.
              Err(e) if in_a_mount(&path, ctx) => warn!(
                "[HOOK] {e:#} | the file is inside a mount, which writes it after the hooks are read: the hook fails until it holds a url"
              ),
              Err(e) => return Err(e),
            }
          }
          Ok(_) => warn!(
            "[HOOK] The url file http=file:{} is empty | the hook fails until it holds a url",
            shown_path(&path)
          ),
          Err(e) => warn!(
            "[HOOK] Cannot read the url file http=file:{} | the hook fails until it holds a url | {e}",
            shown_path(&path)
          ),
        }
        UrlSource::File(path)
      }
    };
    let content_type = params
      .one("content_type")
      .map(|content_type| {
        HeaderValue::from_str(content_type.trim()).map_err(|e| {
          anyhow!(
            "Invalid content_type={} | {e}",
            crate::spec::shown(content_type)
          )
        })
      })
      .transpose()?;
    if content_type.is_some()
      && headers.iter().any(|(name, _)| *name == CONTENT_TYPE)
    {
      return Err(anyhow!(
        "Both content_type= and a Content-Type header are set | use one of them"
      ));
    }
    let body = params.one("body").map(ValueSource::parse);
    if let Some(path) = body.as_ref().and_then(ValueSource::file) {
      if path.as_os_str().is_empty() {
        return Err(anyhow!(
          "Empty path in body=file: | give it the path of a file holding the body"
        ));
      }
      // Read now too, so a bad file shows at startup. A file not
      // there yet may be one of this periphery's own mounts, synced
      // after the hooks are parsed: the hook is kept, and its runs
      // fail (retried like any failure) until the file is there.
      if let Err(e) = read_value_file(path, BODY_FILE_LIMIT) {
        warn!(
          "[HOOK] Cannot read the body file body=file:{} | the hook fails until it can be read | {e}",
          shown_path(path)
        );
      }
      if in_a_mount(path, ctx) {
        warn!(
          "[HOOK] The body file body=file:{} is inside a mount, so whoever may write that Cicada filesystem chooses what the hook posts to {} | fine when they are trusted with it, as with a config they write for the application anyway",
          shown_path(path),
          match &url {
            UrlSource::Literal(url) =>
              redact_url_credentials(url.as_str()),
            UrlSource::File(path) =>
              format!("file:{}", shown_path(path)),
          }
        );
      }
    }
    let timeout = params.duration("timeout", DEFAULT_TIMEOUT)?;
    let insecure = params.bool("insecure", false)?;
    let ca = params.one("ca").map(|ca| PathBuf::from(ca.trim()));
    let mut builder = Client::builder()
      .timeout(timeout)
      .connect_timeout(timeout.min(CONNECT_TIMEOUT))
      // A 303 would turn the POST into a GET: report 3xx instead.
      .redirect(reqwest::redirect::Policy::none())
      .danger_accept_invalid_certs(insecure);
    if let Some(ca) = &ca {
      // Read now: a missing file is a startup error with a clear
      // message, not a failure the first time the hook fires.
      // The path is in an error only when it reads as one value:
      // a different text possibly has the next parameter in it.
      let path = crate::spec::shown(&ca.display().to_string());
      let pem = std::fs::read(ca)
        .with_context(|| format!("Failed to read ca=\"{path}\""))?;
      let certificates = Certificate::from_pem_bundle(&pem)
        .with_context(|| format!("Invalid PEM in ca=\"{path}\""))?;
      if certificates.is_empty() {
        return Err(anyhow!("No certificate in ca=\"{path}\""));
      }
      // Extra roots, trusted next to the platform's: what ca=
      // promises (unlike kubernetes_ca_path, the only root of the
      // Kubernetes client).
      builder = builder.tls_certs_merge(certificates);
    }
    if let Some(unix) = &unix {
      builder = builder.unix_socket(unix.clone());
    }
    let client =
      builder.build().context("Failed to build the http client")?;

    Ok(HttpAction {
      url,
      method,
      headers,
      bearer,
      body,
      content_type,
      timeout,
      insecure,
      unix,
      client,
    })
  }

  /// The request for logs and spans: the url redacted like the
  /// hook's label, or only the path of the file holding it.
  pub fn describe(&self) -> String {
    let url = match &self.url {
      // The same redaction as the hook's label (a serialized url
      // percent-encodes its credentials' delimiters).
      UrlSource::Literal(url) => {
        let url = redact_url_credentials(url.as_str());
        // A unix socket hook's path, as the spec gave it.
        match self.unix.is_some() {
          true => url
            .strip_prefix(&format!("http://{UNIX_HOST}"))
            .map(str::to_string)
            .unwrap_or(url),
          false => url,
        }
      }
      UrlSource::File(path) => format!("file:{}", path.display()),
    };
    let mut description = format!("{} {url}", self.method);
    if let Some(unix) = &self.unix {
      description.push_str(&format!(" via {}", unix.display()));
    }
    if self.insecure {
      description.push_str(" (insecure)");
    }
    description
  }

  pub async fn run(
    &self,
    change: &HookChange,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    let authorization = self.bearer.is_some()
      || self.headers.iter().any(|(name, _)| *name == AUTHORIZATION);
    let url =
      self.url.resolve(authorization, self.unix.is_some()).await?;
    let mut request = self.client.request(self.method.clone(), url);
    for (name, source) in &self.headers {
      request = request.header(name.clone(), source.resolve().await?);
    }
    if let Some(bearer) = &self.bearer {
      request = request.bearer_auth(bearer.resolve().await?);
    }
    if let Some(content_type) = &self.content_type {
      request = request.header(CONTENT_TYPE, content_type.clone());
    }
    if let Some(body) = &self.body {
      request = request
        .body(render_body(&body.resolve_body().await?, change));
    }
    let what = self.describe();
    // reqwest's error names the url, query included: dropped.
    let response = request.send().await.map_err(|e| {
      anyhow!("http: {what} failed | {}", e.without_url())
    })?;
    let status = response.status();
    let body = body_start(response).await;
    classify(status, &what, &body, output)
  }
}

/// What a response means for the hook: done, done but worth a
/// warning, or worth a retry. The answer (and, past 2xx, an excerpt
/// of its body) goes to `output`; a retried failure carries them in
/// its error instead.
fn classify(
  status: StatusCode,
  what: &str,
  body: &str,
  output: &RunOutput,
) -> anyhow::Result<()> {
  match status.as_u16() {
    200..=299 => {
      debug!("[HOOK] http: {what}: {status}");
      output.push(if body.trim().is_empty() {
        status.to_string()
      } else {
        format!("{status} | {}", excerpt(body))
      });
      Ok(())
    }
    408 | 429 => {
      Err(anyhow!("http: {what}: {status} | {}", excerpt(body)))
    }
    300..=499 => {
      warn!(
        "[HOOK] http: {what}: {status}, not retrying | {}",
        excerpt(body)
      );
      output
        .push(format!("{status}, not retrying | {}", excerpt(body)));
      Ok(())
    }
    _ => Err(anyhow!("http: {what}: {status} | {}", excerpt(body))),
  }
}

/// The body with its placeholders filled in, literally (nothing is
/// escaped): `{{now}}` (RFC 3339, UTC), `{{mounts}}`,
/// `{{mountpoints}}`, `{{environments}}` and `{{trigger}}`.
pub(super) fn render_body(
  template: &str,
  change: &HookChange,
) -> String {
  template
    .replace(
      "{{now}}",
      &chrono::Utc::now()
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    )
    .replace("{{mounts}}", &change.mount_names())
    .replace("{{mountpoints}}", &change.mountpoints())
    .replace("{{environments}}", &change.environments())
    .replace("{{trigger}}", change.trigger.as_str())
}

/// The start of `response`'s body, at most [BODY_READ_LIMIT] bytes
/// of it, see [crate::bounded::body_start].
pub(super) async fn body_start(
  response: reqwest::Response,
) -> String {
  crate::bounded::body_start(response, BODY_READ_LIMIT).await
}

/// The start of a response body, escaped, for one log line: at
/// most [EXCERPT_LEN] bytes, see [crate::bounded::excerpt].
pub(super) fn excerpt(text: &str) -> String {
  crate::bounded::excerpt(text, EXCERPT_LEN)
}

/// A minimal HTTP/1.1 server for the hook tests: one canned
/// response per accepted connection, every request captured.
#[cfg(test)]
pub(crate) mod testing {
  use std::time::Duration;

  use tokio::{
    io::{
      AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _,
    },
    sync::mpsc,
  };

  pub(crate) struct Captured {
    pub method: String,
    /// Path and query, as sent.
    pub path: String,
    /// Lowercased names.
    pub headers: Vec<(String, String)>,
    pub body: String,
  }

  impl Captured {
    pub fn header(&self, name: &str) -> Option<&str> {
      self
        .headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
    }
  }

  /// Serves `responses` in order on a fresh TCP port, returning
  /// its base url and the captured requests.
  pub(crate) async fn serve(
    responses: Vec<(u16, &'static str)>,
  ) -> (String, mpsc::UnboundedReceiver<Captured>) {
    serve_after(Duration::ZERO, responses).await
  }

  /// [serve], answering each request `delay` after reading it.
  pub(crate) async fn serve_after(
    delay: Duration,
    responses: Vec<(u16, &'static str)>,
  ) -> (String, mpsc::UnboundedReceiver<Captured>) {
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
      for (status, body) in responses {
        let (stream, _) = listener.accept().await.unwrap();
        handle(stream, status, body, delay, &tx).await;
      }
    });
    (format!("http://{addr}"), rx)
  }

  /// [serve] on a unix socket at `path`.
  pub(crate) async fn serve_unix(
    path: &std::path::Path,
    responses: Vec<(u16, &'static str)>,
  ) -> mpsc::UnboundedReceiver<Captured> {
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
      for (status, body) in responses {
        let (stream, _) = listener.accept().await.unwrap();
        handle(stream, status, body, Duration::ZERO, &tx).await;
      }
    });
    rx
  }

  /// [serve] over TLS, presenting the server certificate of
  /// [crate::tests::util::tls]: its url is `https://127.0.0.1:<port>`.
  /// A connection whose handshake fails (the client refusing the
  /// certificate) takes no response, and sends no request.
  pub(crate) async fn serve_tls(
    responses: Vec<(u16, &'static str)>,
  ) -> (String, mpsc::UnboundedReceiver<Captured>) {
    let acceptor = tokio_rustls::TlsAcceptor::from(
      crate::tests::util::tls::server_config(),
    );
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
      let mut responses = responses.into_iter();
      while let Ok((stream, _)) = listener.accept().await {
        let Ok(stream) = acceptor.accept(stream).await else {
          continue;
        };
        let Some((status, body)) = responses.next() else {
          return;
        };
        handle(stream, status, body, Duration::ZERO, &tx).await;
      }
    });
    (format!("https://{addr}"), rx)
  }

  /// The next request a server captured. A request which never
  /// comes fails the test, where waiting on the channel would hang
  /// it: the server keeps its end while it has answers left.
  pub(crate) async fn received(
    requests: &mut mpsc::UnboundedReceiver<Captured>,
  ) -> Captured {
    tokio::time::timeout(Duration::from_secs(10), requests.recv())
      .await
      .expect("the request was never made")
      .expect("the server is gone")
  }

  /// Accepts connections and never answers them.
  pub(crate) async fn serve_silent() -> String {
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
      let mut held = Vec::new();
      while let Ok((stream, _)) = listener.accept().await {
        held.push(stream);
      }
    });
    format!("http://{addr}")
  }

  async fn handle<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    status: u16,
    body: &str,
    delay: Duration,
    tx: &mpsc::UnboundedSender<Captured>,
  ) {
    let mut buf = Vec::new();
    let head_end = loop {
      let mut chunk = [0u8; 1024];
      let n = stream.read(&mut chunk).await.unwrap();
      if n == 0 {
        break None;
      }
      buf.extend_from_slice(&chunk[..n]);
      if let Some(pos) =
        buf.windows(4).position(|window| window == b"\r\n\r\n")
      {
        break Some(pos + 4);
      }
    };
    let Some(head_end) = head_end else {
      return;
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let mut request_line =
      lines.next().unwrap_or_default().split_whitespace();
    let method = request_line.next().unwrap_or_default().to_string();
    let path = request_line.next().unwrap_or_default().to_string();
    let headers = lines
      .filter_map(|line| line.split_once(':'))
      .map(|(name, value)| {
        (name.trim().to_ascii_lowercase(), value.trim().to_string())
      })
      .collect::<Vec<_>>();
    let content_length = headers
      .iter()
      .find(|(name, _)| name == "content-length")
      .and_then(|(_, value)| value.parse::<usize>().ok())
      .unwrap_or(0);
    let mut request_body = buf[head_end..].to_vec();
    while request_body.len() < content_length {
      let mut chunk = [0u8; 1024];
      let n = stream.read(&mut chunk).await.unwrap();
      if n == 0 {
        break;
      }
      request_body.extend_from_slice(&chunk[..n]);
    }
    let _ = tx.send(Captured {
      method,
      path,
      headers,
      body: String::from_utf8_lossy(&request_body).to_string(),
    });
    tokio::time::sleep(delay).await;
    let response = format!(
      "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
      body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    let _ = stream.shutdown().await;
  }
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::config::empty_or_redacted;

  use super::{
    super::{HookTrigger, MountRef, spec::HookParams},
    testing::{serve, serve_silent, serve_tls, serve_unix},
    *,
  };
  use crate::tests::util::tls::{
    PLATFORM_ROOT_B_CHILD, ROOT_A, run_trusting_root_b,
  };

  fn action(url: &str, rest: &str) -> HttpAction {
    let mut params = HookParams::new(rest).unwrap();
    let ctx = ParseContext {
      default_mount_root: Path::new("/run/cicada"),
      container_host: "unix:///var/run/docker.sock",
      mountpoints: &[],
    };
    HttpAction::parse(url, &mut params, &ctx).unwrap()
  }

  fn change() -> HookChange {
    HookChange {
      mounts: vec![MountRef {
        kind: cicada_client::api::ws::MountKind::EnvFile,
        name: "app+prod".into(),
        mountpoint: PathBuf::from("/run/cicada/app/.env"),
        filesystem: None,
        environments: vec!["app".into(), "prod".into()],
        rw: false,
        uid: None,
      }],
      trigger: HookTrigger::Sync,
    }
  }

  #[tokio::test]
  async fn sends_headers_bearer_and_rendered_body() {
    let dir = crate::tests::util::temp_root("hook-http");
    let token = dir.join("token");
    std::fs::write(&token, "tok-1\n").unwrap();

    let (base, mut requests) = serve(vec![(204, "")]).await;
    let action = action(
      &format!("{base}/hook?x=1"),
      &format!(
        "method=patch|header=X-One: 1|header=X-Two: file:{}|bearer=file:{}|content_type=application/json|body={{\"m\":\"{{{{mounts}}}}\",\"e\":\"{{{{environments}}}}\",\"t\":\"{{{{trigger}}}}\",\"at\":\"{{{{now}}}}\"}}",
        token.display(),
        token.display()
      ),
    );
    assert_eq!(
      action.describe(),
      format!("PATCH {base}/hook?{}", empty_or_redacted("x"))
    );
    action.run(&change(), &RunOutput::new()).await.unwrap();
    let request = requests.recv().await.unwrap();
    assert_eq!(request.method, "PATCH");
    assert_eq!(request.path, "/hook?x=1");
    assert_eq!(request.header("x-one"), Some("1"));
    assert_eq!(request.header("x-two"), Some("tok-1"));
    assert_eq!(request.header("authorization"), Some("Bearer tok-1"));
    assert_eq!(
      request.header("content-type"),
      Some("application/json")
    );
    let body: serde_json::Value =
      serde_json::from_str(&request.body).unwrap();
    assert_eq!(body["m"], "app+prod");
    assert_eq!(body["e"], "app,prod");
    assert_eq!(body["t"], "sync");
    assert!(body["at"].as_str().unwrap().ends_with('Z'));

    // A token file gone at fire time is a (retryable) failure.
    std::fs::remove_file(&token).unwrap();
    assert!(action.run(&change(), &RunOutput::new()).await.is_err());
    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// A `file:` value may be written by someone else (a url file
  /// inside a mount, say): a FIFO there used to block a
  /// blocking-pool thread on every run, and a huge file was read
  /// whole. Only a small regular file is read; the operator's path
  /// may still go through a symlink (a Kubernetes token does).
  #[test]
  fn value_files_are_small_regular_files() {
    let dir = crate::tests::util::temp_root("hook-value-files");
    let fifo = dir.join("fifo");
    let path =
      std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
        .unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let (tx, rx) = std::sync::mpsc::channel();
    let reading = fifo.clone();
    std::thread::spawn(move || {
      tx.send(read_value_file(&reading, VALUE_FILE_LIMIT).is_err())
        .unwrap()
    });
    assert!(
      rx.recv_timeout(Duration::from_secs(10))
        .expect("reading a FIFO value file blocked")
    );

    let huge = dir.join("huge");
    std::fs::File::create(&huge)
      .unwrap()
      .set_len(1 << 40)
      .unwrap();
    let err = read_value_file(&huge, VALUE_FILE_LIMIT).unwrap_err();
    assert!(err.to_string().contains("larger than"), "{err}");
    let err = read_value_file(&huge, BODY_FILE_LIMIT).unwrap_err();
    assert!(err.to_string().contains("larger than"), "{err}");

    let token = dir.join("token");
    std::fs::write(&token, "t0ken\n").unwrap();
    std::os::unix::fs::symlink(&token, dir.join("link")).unwrap();
    assert_eq!(
      read_value_file(&dir.join("link"), VALUE_FILE_LIMIT).unwrap(),
      "t0ken\n"
    );
    std::fs::remove_dir_all(&dir).unwrap();
  }

  #[tokio::test]
  async fn url_file_is_reread_and_never_shown() {
    let dir = crate::tests::util::temp_root("hook-url-file");
    let file = dir.join("webhook.url");
    let (base, mut requests) =
      serve(vec![(204, ""), (500, "boom")]).await;
    // The token lives in the path, as in a Slack webhook.
    std::fs::write(
      &file,
      format!("{base}/services/T0/B0/token-one\n"),
    )
    .unwrap();
    let hook = action(&format!("file:{}", file.display()), "");
    assert_eq!(hook.url, UrlSource::File(file.clone()));
    assert_eq!(
      hook.describe(),
      format!("POST file:{}", file.display())
    );
    hook.run(&change(), &RunOutput::new()).await.unwrap();
    assert_eq!(
      requests.recv().await.unwrap().path,
      "/services/T0/B0/token-one"
    );

    // Rotated: the next run reads the new url, and its failure
    // names the file, never the url.
    std::fs::write(&file, format!("{base}/services/T0/B0/token-two"))
      .unwrap();
    let err = format!(
      "{:#}",
      hook.run(&change(), &RunOutput::new()).await.unwrap_err()
    );
    assert!(
      err.contains("500")
        && err.contains(&format!("file:{}", file.display())),
      "{err}"
    );
    assert!(!err.contains("token-"), "{err}");
    assert_eq!(
      requests.recv().await.unwrap().path,
      "/services/T0/B0/token-two"
    );

    // A url file turned bad, emptied or removed fails the run (a
    // retry may find it fixed), the error naming only the file.
    std::fs::write(&file, "ftp://host/token-three").unwrap();
    let err = format!(
      "{:#}",
      hook.run(&change(), &RunOutput::new()).await.unwrap_err()
    );
    assert!(
      err.contains("scheme") && !err.contains("token-"),
      "{err}"
    );
    std::fs::write(&file, "\n").unwrap();
    let err = format!(
      "{:#}",
      hook.run(&change(), &RunOutput::new()).await.unwrap_err()
    );
    assert!(err.contains("holds no url"), "{err}");
    std::fs::remove_file(&file).unwrap();
    let err = format!(
      "{:#}",
      hook.run(&change(), &RunOutput::new()).await.unwrap_err()
    );
    assert!(err.contains("webhook.url"), "{err}");

    // Credentials next to bearer= are refused at run time too,
    // when a rotation brings them in.
    std::fs::write(&file, format!("{base}/hook")).unwrap();
    let bearer =
      action(&format!("file:{}", file.display()), "bearer=t");
    std::fs::write(
      &file,
      format!(
        "{}/hook",
        base.replace("http://", "http://u:token-four@")
      ),
    )
    .unwrap();
    let err = format!(
      "{:#}",
      bearer.run(&change(), &RunOutput::new()).await.unwrap_err()
    );
    assert!(
      err.contains("credentials") && !err.contains("token-"),
      "{err}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
  }

  #[tokio::test]
  async fn status_handling() {
    let (base, mut requests) = serve(vec![
      (200, "ok"),
      (404, "nope"),
      (302, ""),
      (429, "slow down"),
      (500, "boom"),
    ])
    .await;
    let hook = action(&format!("{base}/reload"), "");
    hook.run(&change(), &RunOutput::new()).await.unwrap();
    hook.run(&change(), &RunOutput::new()).await.unwrap();
    hook.run(&change(), &RunOutput::new()).await.unwrap();
    let err = hook
      .run(&change(), &RunOutput::new())
      .await
      .unwrap_err()
      .to_string();
    assert!(err.contains("429"), "{err}");
    let err = hook
      .run(&change(), &RunOutput::new())
      .await
      .unwrap_err()
      .to_string();
    assert!(err.contains("500") && err.contains("boom"), "{err}");
    for _ in 0..5 {
      assert_eq!(requests.recv().await.unwrap().method, "POST");
    }

    // Nothing listening: a transport failure, retried.
    let refused = {
      let listener =
        std::net::TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      drop(listener);
      format!("http://{addr}/")
    };
    assert!(
      action(&refused, "")
        .run(&change(), &RunOutput::new())
        .await
        .is_err()
    );

    // No answer within the timeout: a failure, retried.
    let silent = serve_silent().await;
    let started = std::time::Instant::now();
    let err = action(&format!("{silent}/"), "timeout=1s")
      .run(&change(), &RunOutput::new())
      .await
      .unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(5), "{err:#}");
  }

  #[tokio::test]
  async fn over_a_unix_socket() {
    let dir = crate::tests::util::temp_root("hook-unix");
    let socket = dir.join("hook.sock");
    let unix = format!("unix={}", socket.display());
    let mut requests =
      serve_unix(&socket, vec![(200, ""), (200, ""), (200, "")])
        .await;
    // The target is the request path, with or without its `/`.
    let hook = action("/-/reload", &unix);
    assert_eq!(
      hook.describe(),
      format!("POST /-/reload via {}", socket.display())
    );
    hook.run(&change(), &RunOutput::new()).await.unwrap();
    assert_eq!(requests.recv().await.unwrap().path, "/-/reload");
    action("-/reload?from=cicada", &unix)
      .run(&change(), &RunOutput::new())
      .await
      .unwrap();
    assert_eq!(
      requests.recv().await.unwrap().path,
      "/-/reload?from=cicada"
    );
    // A url file holds the path too.
    let file = dir.join("hook.path");
    std::fs::write(&file, "/-/reload\n").unwrap();
    action(&format!("file:{}", file.display()), &unix)
      .run(&change(), &RunOutput::new())
      .await
      .unwrap();
    assert_eq!(requests.recv().await.unwrap().path, "/-/reload");
    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// A hook never reads a whole large response into memory: its
  /// start is all the log (or the engine's error message) needs.
  #[tokio::test]
  async fn response_bodies_are_read_up_to_a_limit() {
    let big: &'static str =
      Box::leak("x".repeat(4 * BODY_READ_LIMIT).into_boxed_str());
    let (url, _) = serve(vec![(500, big)]).await;
    let response = reqwest::get(url).await.unwrap();
    assert_eq!(body_start(response).await.len(), BODY_READ_LIMIT);
    let (url, _) = serve(vec![(500, "short")]).await;
    let response = reqwest::get(url).await.unwrap();
    assert_eq!(body_start(response).await, "short");
  }

  /// Nothing prints a hook action's Debug today, but one `{:?}`
  /// must not leak its tokens or the credentials of its url.
  #[test]
  fn debug_never_shows_credentials() {
    let debug = format!(
      "{:?} {:?}",
      action(
        "https://user:hunter2@example.com/reload?token=t0p",
        "header=X-Api-Key: k3y|header=X-From-File: file:/run/key|body=b0dy",
      ),
      action(
        "https://example.com/reload",
        "bearer=s3cret|body=file:/etc/app/config"
      ),
    );
    for secret in ["hunter2", "t0p", "s3cret", "k3y", "b0dy"] {
      assert!(!debug.contains(secret), "{secret} in {debug}");
    }
    assert!(debug.contains("x-api-key"), "{debug}");
    assert!(debug.contains("file:/run/key"), "{debug}");
    assert!(debug.contains("file:/etc/app/config"), "{debug}");
  }

  /// `body=file:` posts the file as it is when the hook fires,
  /// placeholders rendered, whitespace kept (a config's); a file
  /// gone at fire time is a (retryable) failure, and an empty path
  /// a startup error.
  #[tokio::test]
  async fn body_file_is_posted_as_written() {
    let dir = crate::tests::util::temp_root("hook-body-file");
    let config = dir.join("Caddyfile");
    std::fs::write(
      &config,
      "import /etc/caddy/sites/*\n# {{mounts}}\n",
    )
    .unwrap();
    let (base, mut requests) =
      serve(vec![(200, ""), (200, "")]).await;
    let action = action(
      &format!("{base}/load"),
      &format!(
        "content_type=text/caddyfile|header=Cache-Control: must-revalidate|body=file:{}",
        config.display()
      ),
    );
    action.run(&change(), &RunOutput::new()).await.unwrap();
    let request = requests.recv().await.unwrap();
    assert_eq!(
      request.header("content-type"),
      Some("text/caddyfile")
    );
    assert_eq!(
      request.body,
      "import /etc/caddy/sites/*\n# app+prod\n"
    );
    // The file is read each run.
    std::fs::write(&config, "respond ok\n").unwrap();
    action.run(&change(), &RunOutput::new()).await.unwrap();
    assert_eq!(requests.recv().await.unwrap().body, "respond ok\n");
    std::fs::remove_file(&config).unwrap();
    assert!(action.run(&change(), &RunOutput::new()).await.is_err());
    let mut params = HookParams::new("body=file:").unwrap();
    let ctx = ParseContext {
      default_mount_root: Path::new("/run/cicada"),
      container_host: "unix:///var/run/docker.sock",
      mountpoints: &[],
    };
    let err =
      HttpAction::parse(&format!("{base}/load"), &mut params, &ctx)
        .unwrap_err();
    assert!(format!("{err:#}").contains("Empty path"), "{err:#}");
    std::fs::remove_dir_all(&dir).unwrap();
  }

  #[test]
  fn excerpts_and_redaction() {
    assert_eq!(excerpt("  hi\n"), "\"hi\"");
    assert_eq!(excerpt("a\u{0}b"), "\"a\\0b\"");
    let long = "é".repeat(EXCERPT_LEN);
    let cut = excerpt(&long);
    assert!(cut.ends_with('…'));
    assert!(cut.len() < long.len() + 8);
    // The description redacts like the label (mogh_logger's
    // redact_url_credentials: the credentials and the query each
    // replaced by the marker).
    let marker = empty_or_redacted("x");
    let hook = action("https://user:pw@host/p?q=1#f", "");
    assert_eq!(
      hook.describe(),
      format!("POST https://{marker}@host/p?{marker}#f")
    );
    let hook = action("http://host:8080/p", "");
    assert_eq!(hook.describe(), "POST http://host:8080/p");
    // A url file is described by its path, read or not.
    let hook = action("file: /nonexistent/webhook.url", "method=put");
    assert_eq!(hook.describe(), "PUT file:/nonexistent/webhook.url");
  }

  /// `ca=` adds roots to the platform's, as documented ("extra
  /// root certificates to trust"): a hook whose ca= holds root A
  /// still reaches a server only the platform's root B vouches
  /// for. Unlike kubernetes_ca_path, which is the only root of the
  /// Kubernetes client (see kubernetes.rs). Runs in a process whose
  /// platform trusts B, see [run_trusting_root_b].
  #[test]
  fn ca_adds_to_the_platform_roots() {
    run_trusting_root_b(&format!(
      "{}::ca_adds_to_the_platform_roots_child",
      module_path!().split_once("::").unwrap().1
    ));
  }

  /// See [ca_adds_to_the_platform_roots].
  #[tokio::test]
  #[ignore = "run by ca_adds_to_the_platform_roots"]
  async fn ca_adds_to_the_platform_roots_child() {
    let Some(dir) = std::env::var_os(PLATFORM_ROOT_B_CHILD) else {
      return;
    };
    let root_a = PathBuf::from(dir).join("root-a.pem");
    std::fs::write(&root_a, ROOT_A).unwrap();
    let (base, mut requests) =
      serve_tls(vec![(204, ""), (204, "")]).await;
    action(&format!("{base}/reload"), "")
      .run(&change(), &RunOutput::new())
      .await
      .unwrap();
    assert_eq!(requests.recv().await.unwrap().path, "/reload");
    action(
      &format!("{base}/reload"),
      &format!("ca={}", root_a.display()),
    )
    .run(&change(), &RunOutput::new())
    .await
    .unwrap();
    assert_eq!(requests.recv().await.unwrap().path, "/reload");
  }
}
