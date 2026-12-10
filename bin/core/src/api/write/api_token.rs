use cicada_client::api::write::{
  CreateApiToken, CreateApiTokenResponse, RenewApiToken,
  RenewApiTokenResponse, RevokeApiToken,
};
use cicada_client::entities::NoData;
use mogh_auth_server::AuthImpl as _;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  auth::{
    CicadaAuthImpl,
    token::{
      TokenSession, mint_api_token_for_key, renew_api_token,
      revoke_api_token,
    },
  },
  db::query,
};

impl Resolve<WriteArgs> for CreateApiToken {
  #[instrument(
    "CreateApiToken",
    skip_all,
    fields(
      operator = %client,
      name = super::span::text(&self.name),
      ttl_seconds = self.ttl_seconds,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, key, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Minting requires the key itself, an api key or a signing
    // key: the long lived key only ever authenticates this request,
    // and a token must not mint further tokens (that would extend
    // its lifetime past `max_expires`).
    let Some(key) = key else {
      return Err(
        anyhow!(
          "Minting a token requires authenticating with an api key \
          (X-API-KEY / X-API-SECRET) or a signing key (a signed \
          request)"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    };
    // The label is optional, and otherwise follows the rule of the
    // key names (at most 200 characters, no control characters):
    // ListApiTokens shows it.
    if !self.name.is_empty() {
      CicadaAuthImpl.validate_api_key_name(&self.name)?;
    }
    let minted = mint_api_token_for_key(
      key.clone(),
      client.as_user()?.clone(),
      self.name,
      self.ttl_seconds,
    )
    .await?;
    Ok(CreateApiTokenResponse {
      token: minted.token,
      expires: minted.expires,
      max_expires: minted.max_expires,
      renewable: true,
    })
  }
}

//

/// The token session of a token-authenticated request; the other
/// credential kinds have no token to act on.
fn session(
  token: &Option<TokenSession>,
) -> mogh_error::Result<&TokenSession> {
  token.as_ref().ok_or_else(|| {
    anyhow!(
      "This method acts on the presented token: authenticate with \
      X-API-TOKEN"
    )
    .status_code(StatusCode::BAD_REQUEST)
  })
}

impl Resolve<WriteArgs> for RenewApiToken {
  #[instrument(
    "RenewApiToken",
    skip_all,
    fields(
      operator = %client,
      increment_seconds = self.increment_seconds,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, token, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let session = session(token)?;
    let expires =
      renew_api_token(session, self.increment_seconds).await?;
    Ok(RenewApiTokenResponse {
      expires,
      max_expires: session.max_expires,
    })
  }
}

//

impl Resolve<WriteArgs> for RevokeApiToken {
  #[instrument(
    "RevokeApiToken",
    skip_all,
    fields(
      operator = %client,
      id = super::span::opt_id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, token, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    match &self.id {
      // Revoke by id: the token must have been minted from one of
      // the calling user's api keys (any credential may call this
      // form; the listing to find ids is user scoped the same way).
      Some(id) => {
        let user = client.as_user()?;
        let revoked =
          query::api_token::delete_user_api_token(id, &user.id)
            .await?;
        if !revoked {
          return Err(
            anyhow!("No api token found with given ID")
              .status_code(StatusCode::NOT_FOUND),
          );
        }
      }
      // No id: revoke the token the request presented.
      None => revoke_api_token(session(token)?).await?,
    }
    Ok(NoData {})
  }
}
