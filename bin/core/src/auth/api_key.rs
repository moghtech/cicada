use axum::http::StatusCode;
use cicada_client::entities::api_key::ApiKeyRecord;
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};

pub fn verify(
  key: &ApiKeyRecord,
  secret: &str,
) -> mogh_error::Result<()> {
  if !key.enabled {
    return Err(
      anyhow!("Invalid client credentials")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }

  if let Some(expires) = key.expires_at
    && expires < chrono::Utc::now()
  {
    return Err(
      anyhow!("Invalid client credentials")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }

  let Some(secret_hash) = &key.secret else {
    return Err(
      anyhow!("Invalid client credentials")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  };

  if !bcrypt::verify(secret, secret_hash).map_err(|_| {
    anyhow!("Invalid client credentials")
      .status_code(StatusCode::UNAUTHORIZED)
  })? {
    // secret mismatch
    return Err(
      anyhow!("Invalid client credentials")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }

  Ok(())
}
