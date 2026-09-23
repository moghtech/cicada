//! The `http=` action: a request to a url, for applications with a
//! reload endpoint (prometheus' `/-/reload`, a Kubernetes rollout
//! restart as a PATCH of the deployment, any webhook). The
//! primitive the docker action is built on.

use std::{path::PathBuf, time::Duration};

use anyhow::{Context as _, anyhow};
use cicada_client::reqwest::{
  self, Certificate, Client, Method, StatusCode, Url,
  header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue},
};

use cicada_client::entities::config::periphery::sanitize_url;

use super::{HookChange, spec::HookParams};

pub(super) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How much of a response body a log line carries.
const EXCERPT_LEN: usize = 1024;

#[derive(Debug, Clone)]
pub struct HttpAction {
  pub url: Url,
  pub method: Method,
  /// `header=Name: value`, repeatable.
  pub headers: Vec<(HeaderName, ValueSource)>,
  /// `bearer=`: an `Authorization: Bearer` header.
  pub bearer: Option<ValueSource>,
  /// `body=`, with placeholders (see [render_body]).
  pub body: Option<String>,
  /// `content_type=`
  pub content_type: Option<HeaderValue>,
  /// `timeout=` for the whole request.
  pub timeout: Duration,
  /// `insecure=true`: no TLS verification.
  pub insecure: bool,
  /// `unix=`: send over this unix socket instead of TCP.
  pub unix: Option<PathBuf>,
  client: Client,
}

/// A header (or bearer) value: given inline, or read from a file
/// when the hook fires (`file:<path>`), so a rotated token, such as
/// a Kubernetes projected service account token, is always current.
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

  pub async fn resolve(&self) -> anyhow::Result<String> {
    match self {
      ValueSource::Literal(value) => Ok(value.clone()),
      ValueSource::File(path) => tokio::fs::read_to_string(path)
        .await
        .map(|contents| contents.trim().to_string())
        .with_context(|| format!("Failed to read {path:?}")),
    }
  }
}

impl HttpAction {
  pub(super) fn parse(
    target: &str,
    params: &mut HookParams<'_>,
  ) -> anyhow::Result<HttpAction> {
    // Errors carry the url with its credentials and query
    // redacted: the refusal is logged.
    let url = Url::parse(target).map_err(|e| {
      anyhow!("Invalid http= url {:?} | {e}", sanitize_url(target))
    })?;
    if !matches!(url.scheme(), "http" | "https") {
      return Err(anyhow!(
        "Invalid http= url {:?} | the scheme must be http or https",
        sanitize_url(target)
      ));
    }
    let method = match params.one("method") {
      Some(method) => Method::from_bytes(
        method.trim().to_ascii_uppercase().as_bytes(),
      )
      .map_err(|_| anyhow!("Invalid method={method}"))?,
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
          anyhow!("Invalid header name {:?} | {e}", name.trim())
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
    // Credentials in the url become a Basic Authorization header,
    // which would then be sent next to the other one.
    if (bearer.is_some() || has_authorization)
      && (!url.username().is_empty() || url.password().is_some())
    {
      return Err(anyhow!(
        "The url carries credentials (sent as Basic authentication) and bearer= or an Authorization header is set too | use one of them"
      ));
    }
    let content_type = params
      .one("content_type")
      .map(|content_type| {
        HeaderValue::from_str(content_type.trim()).map_err(|e| {
          anyhow!("Invalid content_type={content_type} | {e}")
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
    let body = params.one("body").map(str::to_string);
    let timeout = params.duration("timeout", DEFAULT_TIMEOUT);
    let insecure = params.bool("insecure", false);
    let ca = params.one("ca").map(|ca| PathBuf::from(ca.trim()));
    let unix =
      params.one("unix").map(|unix| PathBuf::from(unix.trim()));

    let mut builder = Client::builder()
      .timeout(timeout)
      .connect_timeout(timeout.min(CONNECT_TIMEOUT))
      // A 303 would turn the POST into a GET: report 3xx instead.
      .redirect(reqwest::redirect::Policy::none())
      .danger_accept_invalid_certs(insecure);
    if let Some(ca) = &ca {
      // Read now: a missing file is a startup error with a clear
      // message, not a failure the first time the hook fires.
      let pem = std::fs::read(ca)
        .with_context(|| format!("Failed to read ca={ca:?}"))?;
      let certificates = Certificate::from_pem_bundle(&pem)
        .with_context(|| format!("Invalid PEM in ca={ca:?}"))?;
      if certificates.is_empty() {
        return Err(anyhow!("No certificate in ca={ca:?}"));
      }
      for certificate in certificates {
        builder = builder.add_root_certificate(certificate);
      }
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

  pub fn describe(&self) -> String {
    let mut description =
      format!("{} {}", self.method, redacted(&self.url));
    if let Some(unix) = &self.unix {
      description.push_str(&format!(" via {}", unix.display()));
    }
    if self.insecure {
      description.push_str(" (insecure)");
    }
    description
  }

  pub async fn run(&self, change: &HookChange) -> anyhow::Result<()> {
    let mut request =
      self.client.request(self.method.clone(), self.url.clone());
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
      request = request.body(render_body(body, change));
    }
    let what = self.describe();
    // reqwest's error names the url, query included: dropped.
    let response = request.send().await.map_err(|e| {
      anyhow!("http: {what} failed | {}", e.without_url())
    })?;
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    classify(status, &what, &body)
  }
}

/// What a response means for the hook: done, done but worth a
/// warning, or worth a retry.
fn classify(
  status: StatusCode,
  what: &str,
  body: &str,
) -> anyhow::Result<()> {
  match status.as_u16() {
    200..=299 => {
      info!("[HOOK] http: {what}: {status}");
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
      Ok(())
    }
    _ => Err(anyhow!("http: {what}: {status} | {}", excerpt(body))),
  }
}

/// The url without credentials and query, for logs.
fn redacted(url: &Url) -> String {
  let mut url = url.clone();
  let _ = url.set_username("");
  let _ = url.set_password(None);
  let query = url.query().is_some();
  let fragment = url.fragment().map(str::to_string);
  url.set_query(None);
  url.set_fragment(None);
  let mut out = url.to_string();
  if query {
    out.push_str("?<redacted>");
  }
  if let Some(fragment) = fragment {
    out.push('#');
    out.push_str(&fragment);
  }
  out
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

/// The start of a response body, escaped, for one log line.
pub(super) fn excerpt(text: &str) -> String {
  let text = text.trim();
  let mut end = text.len().min(EXCERPT_LEN);
  while !text.is_char_boundary(end) {
    end -= 1;
  }
  let excerpt = format!("{:?}", &text[..end]);
  if end < text.len() {
    format!("{excerpt}…")
  } else {
    excerpt
  }
}

/// A minimal HTTP/1.1 server for the hook tests: one canned
/// response per accepted connection, every request captured.
#[cfg(test)]
pub(super) mod testing {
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
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
      for (status, body) in responses {
        let (stream, _) = listener.accept().await.unwrap();
        handle(stream, status, body, &tx).await;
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
        handle(stream, status, body, &tx).await;
      }
    });
    rx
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
  use super::{
    super::{HookTrigger, MountRef, spec::HookParams},
    testing::{serve, serve_silent, serve_unix},
    *,
  };

  fn action(url: &str, rest: &str) -> HttpAction {
    let mut params = HookParams::new(rest);
    HttpAction::parse(url, &mut params).unwrap()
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
      }],
      trigger: HookTrigger::Sync,
    }
  }

  #[tokio::test]
  async fn sends_headers_bearer_and_rendered_body() {
    let dir = std::env::temp_dir()
      .join(format!("cicada-hook-http-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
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
      format!("PATCH {base}/hook?<redacted>")
    );
    action.run(&change()).await.unwrap();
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
    assert!(action.run(&change()).await.is_err());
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
    hook.run(&change()).await.unwrap();
    hook.run(&change()).await.unwrap();
    hook.run(&change()).await.unwrap();
    let err = hook.run(&change()).await.unwrap_err().to_string();
    assert!(err.contains("429"), "{err}");
    let err = hook.run(&change()).await.unwrap_err().to_string();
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
    assert!(action(&refused, "").run(&change()).await.is_err());

    // No answer within the timeout: a failure, retried.
    let silent = serve_silent().await;
    let started = std::time::Instant::now();
    let err = action(&format!("{silent}/"), "timeout=1s")
      .run(&change())
      .await
      .unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(5), "{err:#}");
  }

  #[tokio::test]
  async fn over_a_unix_socket() {
    let dir = std::env::temp_dir()
      .join(format!("cicada-hook-unix-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("hook.sock");
    let mut requests = serve_unix(&socket, vec![(200, "")]).await;
    let hook = action(
      "http://app/-/reload",
      &format!("unix={}", socket.display()),
    );
    assert_eq!(
      hook.describe(),
      format!("POST http://app/-/reload via {}", socket.display())
    );
    hook.run(&change()).await.unwrap();
    assert_eq!(requests.recv().await.unwrap().path, "/-/reload");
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
    assert_eq!(
      redacted(&Url::parse("https://user:pw@host/p?q=1#f").unwrap()),
      "https://host/p?<redacted>#f"
    );
    assert_eq!(
      redacted(&Url::parse("http://host:8080/p").unwrap()),
      "http://host:8080/p"
    );
  }
}
