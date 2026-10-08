use axum::http::StatusCode;
use cicada_client::entities::api_key::ApiKeyRecord;
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};

/// The key's own status, enabled and not expired, without the
/// secret compare: checked after it by
/// [find_verify_api_key](super::middleware::find_verify_api_key),
/// and by paths which cache a verified secret (the Vault compatible
/// API) to re-check the row each request.
pub fn verify_status(key: &ApiKeyRecord) -> mogh_error::Result<()> {
  if !key.enabled {
    return Err(
      anyhow!("Invalid client credentials")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }

  // Expired at the instant itself, like every credential.
  if let Some(expires) = key.expires_at
    && expires <= chrono::Utc::now()
  {
    return Err(
      anyhow!("Invalid client credentials")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }

  Ok(())
}
