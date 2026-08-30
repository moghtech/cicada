use cicada_client::api::read::{
  GetApiTokenInfo, GetApiTokenInfoResponse,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::api::read::ReadArgs;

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
