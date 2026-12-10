use cicada_client::api::read::{
  GetApiTokenInfo, GetApiTokenInfoResponse, ListApiTokens,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort},
  },
};

impl Resolve<ReadArgs> for ListApiTokens {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    query::api_token::list_api_tokens(
      client.as_user()?.id.clone(),
      self.api_key.as_deref(),
      self.signing_key.as_deref(),
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetApiTokenInfo {
  async fn resolve(
    self,
    ReadArgs { token, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let token = token.as_ref().ok_or_else(|| {
      anyhow!(
        "This method acts on the presented token: authenticate \
        with X-API-TOKEN"
      )
      .status_code(StatusCode::BAD_REQUEST)
    })?;
    Ok(GetApiTokenInfoResponse {
      expires: token.expires,
      max_expires: token.max_expires,
      ttl_seconds: token.ttl_seconds(),
    })
  }
}
