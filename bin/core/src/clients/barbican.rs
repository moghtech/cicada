use std::collections::HashSet;

use cicada_client::entities::{
  key_provider::KeyProviderRecord,
  secret_provider::SecretProviderRecord,
};
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;

use futures_util::{StreamExt as _, TryStreamExt as _, stream};

use crate::clients::{
  FAN_OUT, PAYLOAD_CAP, ProviderCredential, SMALL_ANSWER_CAP,
  ensure_success, http_client, read_text, send_json, send_request,
  url_with_segments,
};

/// The remotes named in transport errors (see [send_request]).
const KEY_MANAGER: &str = "Barbican endpoint";
const KEYSTONE: &str = "Keystone auth endpoint";

/// The page size a listing asks for (Barbican's default
/// `max_limit_paging`).
const LIST_PAGE_LIMIT: usize = 100;

/// The most secrets a listing holds, and the most pages it reads
/// (the secrets at the page size asked for), see
/// [BarbicanSession::list_meta]: the walk bound of the remote
/// Cicada listing.
const MAX_LISTED_SECRETS: usize = crate::clients::MAX_WALK_NODES;
const MAX_LIST_PAGES: usize = MAX_LISTED_SECRETS / LIST_PAGE_LIMIT;

/// Client for the OpenStack Key Manager (Barbican) v1 REST
/// API, used to store / fetch the base64url encoded master key of
/// Barbican kind encryption keys as a Key Manager secret. Called
/// once per key per Core process lifetime (plus once at key
/// creation), so clients and Keystone tokens are acquired per call.
pub struct Barbican {
  /// Key Manager endpoint, eg. `https://keymanager.example.com:9311`
  endpoint: String,
  /// Keystone identity endpoint, eg. `https://keystone.example.com:5000`
  auth_endpoint: String,
  /// The Keystone application credential id (UUID).
  credential_id: String,
  /// The application credential secret.
  credential_secret: ProviderCredential,
}

impl Barbican {
  /// For Barbican kind key providers, the application credential
  /// secret comes from the decrypted inline credential (wrapped
  /// by a bootstrap key), or the provider's `token_path`
  /// file.
  pub fn from_key_provider(
    provider: &KeyProviderRecord,
    credential: Option<crate::clients::KeyCredential>,
  ) -> mogh_error::anyhow::Result<Barbican> {
    Barbican::with_credential(
      Some(provider.endpoint.clone()),
      provider.auth_endpoint.clone(),
      provider.credential_id.clone(),
      crate::clients::key_provider_token(provider, credential)?,
    )
  }

  pub fn from_provider(
    record: &SecretProviderRecord,
    credential: ProviderCredential,
  ) -> mogh_error::anyhow::Result<Barbican> {
    Barbican::with_credential(
      Some(record.endpoint.clone()),
      record.auth_endpoint.clone(),
      record.credential_id.clone(),
      credential,
    )
  }

  pub fn with_credential(
    endpoint: Option<String>,
    auth_endpoint: Option<String>,
    credential_id: Option<String>,
    credential_secret: ProviderCredential,
  ) -> mogh_error::anyhow::Result<Barbican> {
    Ok(Barbican {
      endpoint: endpoint
        .context("Barbican provider missing 'endpoint'")?
        .trim_end_matches('/')
        .to_string(),
      auth_endpoint: auth_endpoint
        .context("Barbican provider missing 'auth_endpoint'")?
        .trim_end_matches('/')
        .trim_end_matches("/v3")
        .to_string(),
      credential_id: credential_id.context(
        "Barbican provider missing 'credential_id' (application credential id)",
      )?,
      credential_secret,
    })
  }

  /// Store the base64url encoded key as a Key Manager secret.
  /// Returns the secret ref to store on the encryption key record.
  pub async fn store_secret(
    &self,
    name: &str,
    payload: &str,
  ) -> mogh_error::anyhow::Result<String> {
    let client = http_client("Barbican")?;
    let token = self.token(&client).await?;
    let res: StoreSecretResponse = send_json(
      client
        .post(format!("{}/v1/secrets", self.endpoint))
        .header("X-Auth-Token", token.expose_secret())
        .json(&StoreSecretRequest {
          name,
          payload,
          payload_content_type: "text/plain",
        }),
      KEY_MANAGER,
      "Barbican store secret failed",
      "Failed to parse Barbican store secret response",
      SMALL_ANSWER_CAP,
    )
    .await?;
    Ok(res.secret_ref)
  }

  /// Fetch the base64url encoded key stored at the secret ref
  /// by [Barbican::store_secret].
  pub async fn fetch_secret(
    &self,
    secret_ref: &str,
  ) -> mogh_error::anyhow::Result<Zeroizing<String>> {
    let url = payload_url(&self.endpoint, secret_ref)?;
    let client = http_client("Barbican")?;
    let token = self.token(&client).await?;
    let response = send_request(
      client
        .get(url)
        .header("X-Auth-Token", token.expose_secret())
        .header("Accept", "text/plain"),
      KEY_MANAGER,
    )
    .await?;
    let response =
      ensure_success(response, "Barbican fetch secret failed")
        .await?;
    read_text(response, PAYLOAD_CAP)
      .await
      .context("Failed to read Barbican secret payload")
  }

  /// An authenticated session, acquiring the Keystone token once;
  /// secret provider resolution makes several calls per pass.
  pub async fn session(
    &self,
  ) -> mogh_error::anyhow::Result<BarbicanSession> {
    let client = http_client("Barbican")?;
    let token = self.token(&client).await?;
    Ok(BarbicanSession {
      client,
      token,
      endpoint: self.endpoint.clone(),
    })
  }

  /// Obtain a Keystone token using the application credential.
  async fn token(
    &self,
    client: &reqwest::Client,
  ) -> mogh_error::anyhow::Result<SecretString> {
    let secret = self.credential_secret.value().await.context(
      "Failed to read Barbican application credential secret",
    )?;
    let response = send_request(
      client
        .post(format!("{}/v3/auth/tokens", self.auth_endpoint))
        .json(&json!({
          "auth": {
            "identity": {
              "methods": ["application_credential"],
              "application_credential": {
                "id": self.credential_id,
                "secret": secret.expose_secret(),
              }
            }
          }
        })),
      KEYSTONE,
    )
    .await?;
    let response =
      ensure_success(response, "Keystone authentication failed")
        .await?;
    response
      .headers()
      .get("X-Subject-Token")
      .and_then(|token| token.to_str().ok())
      .map(|token| SecretString::from(token.to_string()))
      .context("Keystone response missing X-Subject-Token header")
  }
}

/// The prefix-stripped names in the listing metadata: entries not
/// starting with the prefix (the server's `name` filter matches
/// substrings) or equal to it are dropped, the rest sorted and
/// deduplicated (every stored version of a Barbican secret is its
/// own entry).
fn prefix_names(
  meta: Vec<(String, String)>,
  prefix: &str,
) -> Vec<String> {
  let mut names = meta
    .into_iter()
    .filter_map(|(name, _)| {
      name
        .strip_prefix(prefix)
        .filter(|stripped| !stripped.is_empty())
        .map(str::to_string)
    })
    .collect::<Vec<_>>();
  names.sort();
  names.dedup();
  names
}

/// The secret id from a Barbican secret ref href. The stored ref
/// may carry an internal host; only the id is used, against the
/// configured endpoint.
fn secret_id(secret_ref: &str) -> mogh_error::anyhow::Result<&str> {
  secret_ref
    .trim_end_matches('/')
    .rsplit('/')
    .next()
    .context("Invalid Barbican secret ref")
}

/// The payload url of the secret a ref names, on the configured
/// endpoint. The id comes from the remote (a listing, or the ref
/// stored at key creation), so it goes in as one encoded path
/// segment: whatever it holds, the request stays a payload read
/// of one secret.
fn payload_url(
  endpoint: &str,
  secret_ref: &str,
) -> mogh_error::anyhow::Result<reqwest::Url> {
  url_with_segments(
    &format!("{endpoint}/v1/secrets"),
    [secret_id(secret_ref)?, "payload"],
  )
  .context("Invalid Barbican secret ref")
}

/// A Key Manager session holding one Keystone token for many calls.
pub struct BarbicanSession {
  client: reqwest::Client,
  token: SecretString,
  endpoint: String,
}

impl BarbicanSession {
  /// Payload of the newest secret with the exact name, or None
  /// when the Key Manager holds no secret with the name. The
  /// listing's `name` filter matches substrings, so the exact
  /// name is picked out client side — a newer secret whose name
  /// merely contains the target must never be served in its
  /// place.
  pub async fn fetch_secret_by_name(
    &self,
    name: &str,
  ) -> mogh_error::anyhow::Result<Option<Zeroizing<String>>> {
    // list_meta returns newest first, so the first exact match is
    // the served version.
    let Some((_, secret_ref)) = self
      .list_meta(Some(name))
      .await?
      .into_iter()
      .find(|(candidate, _)| candidate == name)
    else {
      return Ok(None);
    };
    let url = payload_url(&self.endpoint, &secret_ref)?;
    let response = send_request(
      self
        .client
        .get(url)
        .header("X-Auth-Token", self.token.expose_secret())
        .header("Accept", "text/plain"),
      KEY_MANAGER,
    )
    .await?;
    let response = ensure_success(
      response,
      "Barbican fetch secret payload failed",
    )
    .await?;
    read_text(response, PAYLOAD_CAP)
      .await
      .context("Failed to read Barbican secret payload")
      .map(Some)
  }

  /// (name, secret_ref) of every secret, paged through the full
  /// listing, newest first per name ordering (`created:desc`). No
  /// payloads are read. `name_filter` narrows the listing server
  /// side (Barbican matches it as a substring), callers still
  /// filter exactly.
  ///
  /// Paging runs until the listing reports itself complete — by
  /// `total` (the matching count across pages) or the absence of a
  /// `next` href — not until a short page: the server may clamp
  /// `limit` below what was asked (Barbican's `max_limit_paging`),
  /// and a clamped full page read as the last one would truncate
  /// the listing silently.
  ///
  /// Bounded like the remote Cicada listing: a page listing nothing
  /// new (a server ignoring `offset`, eg. behind a proxy dropping
  /// the query string) fails the listing, and so does one past
  /// [MAX_LISTED_SECRETS] secrets or [MAX_LIST_PAGES] pages,
  /// instead of paging forever while the listing grows.
  pub async fn list_meta(
    &self,
    name_filter: Option<&str>,
  ) -> mogh_error::anyhow::Result<Vec<(String, String)>> {
    self
      .list_meta_bounded(
        name_filter,
        MAX_LISTED_SECRETS,
        MAX_LIST_PAGES,
      )
      .await
  }

  /// [BarbicanSession::list_meta] within the given bounds.
  async fn list_meta_bounded(
    &self,
    name_filter: Option<&str>,
    max_secrets: usize,
    max_pages: usize,
  ) -> mogh_error::anyhow::Result<Vec<(String, String)>> {
    let mut meta = Vec::new();
    // Every secret ref listed so far: a page overlapping the one
    // before (a secret created while paging shifts the listing)
    // keeps its new entries, the overlap once.
    let mut listed = HashSet::new();
    let mut offset = 0usize;
    for _ in 0..max_pages {
      let mut query = vec![
        ("limit", LIST_PAGE_LIMIT.to_string()),
        ("offset", offset.to_string()),
        ("sort", "created:desc".to_string()),
      ];
      if let Some(name) = name_filter
        && !name.is_empty()
      {
        query.push(("name", name.to_string()));
      }
      let res: ListSecretsResponse = send_json(
        self
          .client
          .get(format!("{}/v1/secrets", self.endpoint))
          .query(&query)
          .header("X-Auth-Token", self.token.expose_secret()),
        KEY_MANAGER,
        "Barbican list secrets failed",
        "Failed to parse Barbican list secrets response",
        PAYLOAD_CAP,
      )
      .await?;
      let count = res.secrets.len();
      let mut new = 0;
      for secret in res.secrets {
        if !listed.insert(secret.secret_ref.clone()) {
          continue;
        }
        new += 1;
        if let Some(name) = secret.name {
          meta.push((name, secret.secret_ref));
        }
      }
      if count > 0 && new == 0 {
        return Err(anyhow!(
          "The Barbican listing repeats secrets it already listed \
          (does the endpoint ignore the 'offset' parameter?)"
        ));
      }
      if listed.len() > max_secrets {
        return Err(anyhow!(
          "The Barbican listing holds more than {max_secrets} \
          secrets"
        ));
      }
      offset += count;
      // An empty page is always terminal, whatever the server
      // reports: it guards against looping on a stale `total`.
      let complete = count == 0
        || match (res.total, res.next.is_some()) {
          (Some(total), _) => offset >= total,
          (None, true) => false,
          // Neither reported: the short-page heuristic is all
          // that is left.
          (None, false) => count < LIST_PAGE_LIMIT,
        };
      if complete {
        return Ok(meta);
      }
    }
    Err(anyhow!(
      "The Barbican listing did not end within {max_pages} pages"
    ))
  }

  /// Names of the secrets whose name starts with `prefix`, the
  /// prefix stripped, sorted and deduplicated (every stored
  /// version of a Barbican secret is its own entry).
  pub async fn list_secret_names(
    &self,
    prefix: &str,
  ) -> mogh_error::anyhow::Result<Vec<String>> {
    Ok(prefix_names(self.list_meta(Some(prefix)).await?, prefix))
  }

  /// The Path mode values for a batch of names under `prefix`, at
  /// most [FAN_OUT] calls in flight. Missing names come back as
  /// None.
  pub async fn path_values(
    &self,
    prefix: &str,
    names: &[String],
  ) -> mogh_error::anyhow::Result<
    Vec<(String, Option<Zeroizing<String>>)>,
  > {
    // Collected before streaming, see [super::vault::Vault::path_states].
    let reads = names
      .iter()
      .map(|name| {
        let secret_name = format!("{prefix}{name}");
        async move {
          let value = self.fetch_secret_by_name(&secret_name).await?;
          Ok::<_, mogh_error::anyhow::Error>((name.clone(), value))
        }
      })
      .collect::<Vec<_>>();
    stream::iter(reads)
      .buffer_unordered(FAN_OUT)
      .try_collect()
      .await
  }

  /// Cheap authenticated probe of the Key Manager.
  pub async fn probe(&self) -> mogh_error::anyhow::Result<()> {
    let response = send_request(
      self
        .client
        .get(format!("{}/v1/secrets", self.endpoint))
        .query(&[("limit", "1")])
        .header("X-Auth-Token", self.token.expose_secret()),
      KEY_MANAGER,
    )
    .await?;
    ensure_success(response, "Barbican probe failed").await?;
    Ok(())
  }
}

#[derive(Deserialize)]
struct ListSecretsResponse {
  #[serde(default)]
  secrets: Vec<ListSecretsEntry>,
  /// The number of secrets matching the listing filter across all
  /// pages.
  #[serde(default)]
  total: Option<usize>,
  /// Href of the next page; absent on the last.
  #[serde(default)]
  next: Option<String>,
}

#[derive(Deserialize)]
struct ListSecretsEntry {
  secret_ref: String,
  /// Present in listings; absent from creation responses.
  #[serde(default)]
  name: Option<String>,
}

#[derive(Serialize)]
struct StoreSecretRequest<'a> {
  /// Label shown in the Key Manager, set to the cicada key name.
  name: &'a str,
  /// The base64url encoded key, stored as a text secret.
  payload: &'a str,
  payload_content_type: &'a str,
}

#[derive(Deserialize)]
struct StoreSecretResponse {
  /// Href of the created secret.
  secret_ref: String,
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A redirect to another origin is never followed: a 307 would
  /// re-send the Keystone login, application credential secret
  /// included, to its target.
  #[tokio::test]
  async fn cross_origin_redirects_are_refused_and_never_followed() {
    use crate::db::tests::cicada_mock::MockCore;
    let keystone = MockCore::start().await;
    let target = MockCore::start().await;
    keystone.script_with_headers(
      "/v3/auth/tokens",
      axum::http::StatusCode::TEMPORARY_REDIRECT,
      &[(
        "location",
        &format!("{}/v3/auth/tokens", target.endpoint()),
      )],
      "",
    );
    let barbican = Barbican::with_credential(
      Some(keystone.endpoint()),
      Some(keystone.endpoint()),
      Some(String::from("app-credential-id")),
      ProviderCredential::Inline("app-credential-secret".into()),
    )
    .unwrap();
    let error = format!(
      "{:#}",
      barbican.session().await.err().expect("refused")
    );
    assert!(error.contains("redirect"), "{error}");
    assert!(target.seen().is_empty(), "{:#?}", target.seen());
  }

  /// Listings and payloads are read up to a cap: an endless body
  /// fails fast instead of being buffered until the client timeout.
  #[tokio::test]
  async fn endless_answers_are_cut_off() {
    use crate::db::tests::cicada_mock::MockCore;
    const IN_TIME: std::time::Duration =
      std::time::Duration::from_secs(10);
    let mock = MockCore::start().await;
    let barbican = Barbican::with_credential(
      Some(mock.endpoint()),
      Some(mock.endpoint()),
      Some(String::from("app-credential-id")),
      ProviderCredential::Inline("app-credential-secret".into()),
    )
    .unwrap();
    let keystone = || {
      mock.script_with_headers(
        "/v3/auth/tokens",
        axum::http::StatusCode::CREATED,
        &[("x-subject-token", "keystone-token")],
        "",
      )
    };

    keystone();
    mock.script_stream("/v1/secrets", 64 << 10, usize::MAX);
    let error = tokio::time::timeout(IN_TIME, async {
      barbican.session().await?.list_secret_names("app/").await
    })
    .await
    .expect("cut off, not read to the end")
    .unwrap_err();
    assert!(format!("{error:#}").contains("exceeds"), "{error:#}");

    keystone();
    mock.script_stream(
      "/v1/secrets/some-id/payload",
      64 << 10,
      usize::MAX,
    );
    let error = tokio::time::timeout(
      IN_TIME,
      barbican.fetch_secret("https://x/v1/secrets/some-id"),
    )
    .await
    .expect("cut off, not read to the end")
    .unwrap_err();
    assert!(format!("{error:#}").contains("exceeds"), "{error:#}");
  }

  /// A transport error names no url (the endpoints are admin-only
  /// config): neither Keystone's nor the Key Manager's.
  #[tokio::test]
  async fn transport_errors_carry_no_url() {
    use crate::db::tests::cicada_mock::MockCore;
    let keystone = MockCore::start().await;
    let closed = "http://127.0.0.2:1";
    for (endpoint, auth_endpoint) in [
      (closed.to_string(), closed.to_string()),
      (closed.to_string(), keystone.endpoint()),
    ] {
      keystone.script_with_headers(
        "/v3/auth/tokens",
        axum::http::StatusCode::CREATED,
        &[("x-subject-token", "keystone-token")],
        "",
      );
      let barbican = Barbican::with_credential(
        Some(endpoint),
        Some(auth_endpoint),
        Some(String::from("app-credential-id")),
        ProviderCredential::Inline("app-credential-secret".into()),
      )
      .unwrap();
      let error = format!(
        "{:#}",
        barbican
          .fetch_secret("https://x/v1/secrets/the-secret-id")
          .await
          .unwrap_err()
      );
      assert!(error.contains("Failed to reach"), "{error}");
      for leak in ["127.0.0.", "the-secret-id", "/v1/", "/v3/"] {
        assert!(!error.contains(leak), "{leak}: {error}");
      }
    }
  }

  /// A secret ref's id is one path segment on the configured
  /// endpoint, whatever the ref (stored, or listed by the remote)
  /// holds.
  #[test]
  fn payload_urls_stay_on_one_secret() {
    let endpoint = "https://keymanager.example.com:9311";
    let path = |secret_ref: &str| {
      payload_url(endpoint, secret_ref).map(|url| url.to_string())
    };
    assert_eq!(
      path("https://internal:9311/v1/secrets/0b7c1a2e-uuid").unwrap(),
      "https://keymanager.example.com:9311/v1/secrets/0b7c1a2e-uuid/payload"
    );
    assert_eq!(
      path("https://internal:9311/v1/secrets/0b7c1a2e-uuid/")
        .unwrap(),
      "https://keymanager.example.com:9311/v1/secrets/0b7c1a2e-uuid/payload"
    );
    for secret_ref in [
      "https://x/v1/secrets/..\\..\\v1\\orders",
      "https://x/v1/secrets/id?x=",
      "https://x/v1/secrets/id#x",
      "https://x/v1/secrets/.\t.",
      "https://x/v1/secrets/%2e%2e",
    ] {
      let url = payload_url(endpoint, secret_ref).unwrap();
      let segments = url.path_segments().unwrap().collect::<Vec<_>>();
      assert_eq!(segments.len(), 4, "{secret_ref:?} -> {url}");
      assert_eq!(segments[..2], ["v1", "secrets"], "{url}");
      assert_eq!(segments[3], "payload", "{url}");
      assert_eq!(url.query(), None, "{url}");
    }
    for secret_ref in ["", "https://x/v1/secrets/..", "https://x/."] {
      assert!(path(secret_ref).is_err(), "{secret_ref:?}");
    }
  }

  /// A listing page as Barbican answers it: `refs` named after
  /// themselves, a `next` href, no `total`.
  fn page(refs: &[&str]) -> String {
    serde_json::json!({
      "secrets": refs
        .iter()
        .map(|id| serde_json::json!({
          "secret_ref": format!("https://km/v1/secrets/{id}"),
          "name": format!("app/{id}"),
        }))
        .collect::<Vec<_>>(),
      "next": "https://km/v1/secrets?limit=100&offset=100",
    })
    .to_string()
  }

  /// A server answering every page with what it listed before (a
  /// proxy dropping the query string, a buggy endpoint) fails the
  /// listing at the first repeated page, instead of looping and
  /// growing the listing forever; one that keeps paging new secrets
  /// stops at the page and entry bounds.
  #[tokio::test]
  async fn listings_are_bounded() {
    use crate::db::tests::cicada_mock::MockCore;
    // A Key Manager of its own per case: scripted answers left
    // unread must not reach the next case.
    let session = || async {
      let mock = MockCore::start().await;
      mock.script_with_headers(
        "/v3/auth/tokens",
        axum::http::StatusCode::CREATED,
        &[("x-subject-token", "keystone-token")],
        "",
      );
      let session = Barbican::with_credential(
        Some(mock.endpoint()),
        Some(mock.endpoint()),
        Some(String::from("app-credential-id")),
        ProviderCredential::Inline("app-credential-secret".into()),
      )
      .unwrap()
      .session()
      .await
      .unwrap();
      (mock, session)
    };

    // The same page, over and over.
    let (mock, session_1) = session().await;
    for _ in 0..5 {
      mock.script(
        "/v1/secrets",
        axum::http::StatusCode::OK,
        &page(&["a", "b"]),
      );
    }
    let error = tokio::time::timeout(
      std::time::Duration::from_secs(10),
      session_1.list_meta(Some("app/")),
    )
    .await
    .expect("stopped, not looping")
    .unwrap_err();
    assert!(format!("{error:#}").contains("repeats"), "{error:#}");
    assert_eq!(mock.seen_at("/v1/secrets").len(), 2);

    // A page overlapping the one before (a secret created while
    // paging shifts the listing by one) is fine: the new entries
    // are kept, the overlap once.
    let (mock, session_2) = session().await;
    mock.script(
      "/v1/secrets",
      axum::http::StatusCode::OK,
      &page(&["c", "d"]),
    );
    mock.script(
      "/v1/secrets",
      axum::http::StatusCode::OK,
      &serde_json::json!({
        "secrets": [
          { "secret_ref": "https://km/v1/secrets/d", "name": "app/d" },
          { "secret_ref": "https://km/v1/secrets/e", "name": "app/e" },
        ],
      })
      .to_string(),
    );
    let listed = session_2.list_meta(Some("app/")).await.unwrap();
    assert_eq!(
      listed.into_iter().map(|(name, _)| name).collect::<Vec<_>>(),
      ["app/c", "app/d", "app/e"]
    );

    // New secrets on every page: the page bound stops it.
    let (mock, session_3) = session().await;
    for n in 0..5 {
      mock.script(
        "/v1/secrets",
        axum::http::StatusCode::OK,
        &page(&[&format!("p{n}")]),
      );
    }
    let error = session_3
      .list_meta_bounded(Some("app/"), 100, 3)
      .await
      .unwrap_err();
    assert!(format!("{error:#}").contains("3 pages"), "{error:#}");
    assert_eq!(mock.seen_at("/v1/secrets").len(), 3);
    // And the secrets bound.
    let error = session_3
      .list_meta_bounded(Some("app/"), 1, 100)
      .await
      .unwrap_err();
    assert!(format!("{error:#}").contains("1 secrets"), "{error:#}");
  }

  #[test]
  fn prefix_names_strip_sort_dedupe_and_drop_substring_hits() {
    let meta = |name: &str| (name.to_string(), format!("ref-{name}"));
    // The server name filter matches substrings: "other-app/B"
    // contains "app/" but does not start with it.
    let listed = vec![
      meta("app/B"),
      meta("app/A"),
      // A newer stored version of the same name.
      meta("app/A"),
      meta("other-app/B"),
      // The prefix itself strips to nothing.
      meta("app/"),
    ];
    assert_eq!(prefix_names(listed.clone(), "app/"), ["A", "B"]);
    // Empty prefix (path mode with names directly at the root)
    // keeps every name.
    assert_eq!(
      prefix_names(listed, ""),
      ["app/", "app/A", "app/B", "other-app/B"]
    );
  }
}
