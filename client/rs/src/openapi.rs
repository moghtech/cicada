use mogh_auth_client::openapi::MoghAuthApi;
use utoipa::OpenApi;

use crate::api::{
  read::openapi::CicadaReadApi, vault::CicadaVaultApi,
  write::openapi::CicadaWriteApi,
};

#[derive(OpenApi)]
#[openapi(
  nest(
    (path = "/auth", api = MoghAuthApi),
    (path = "/read", api = CicadaReadApi),
    (path = "/write", api = CicadaWriteApi),
    (path = "/vault/v1", api = CicadaVaultApi)
  ),
)]
pub struct CicadaApi;
