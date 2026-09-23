use mogh_auth_client::openapi::MoghAuthApi;
use utoipa::OpenApi;

use crate::api::{
  read::openapi::CicadaReadApi, vault::CicadaVaultApi,
  write::openapi::CicadaWriteApi,
};

/// The api Core documents at `/docs`: the auth api nested at
/// `/auth`, the Vault compatible api at `/vault/v1` (both declare
/// paths relative to their prefix), and the read / write apis,
/// whose stubs carry their full paths (`/read/GetVersion`), merged
/// in as they are: nesting them would prefix every path twice.
pub struct CicadaApi;

#[derive(OpenApi)]
#[openapi(
  nest(
    (path = "/auth", api = MoghAuthApi),
    (path = "/vault/v1", api = CicadaVaultApi)
  ),
)]
struct NestedApis;

impl OpenApi for CicadaApi {
  fn openapi() -> utoipa::openapi::OpenApi {
    let mut api = NestedApis::openapi();
    api.merge(CicadaReadApi::openapi());
    api.merge(CicadaWriteApi::openapi());
    api
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Every family lands under its route prefix exactly once, as
  /// Core serves it.
  #[test]
  fn paths_carry_their_prefix_once() {
    let api = CicadaApi::openapi();
    let paths = api.paths.paths.keys().collect::<Vec<_>>();
    for expected in [
      "/read/GetVersion",
      "/read/ListGroups",
      "/write/CreateEnvironment",
      "/vault/v1/sys/health",
      "/vault/v1/auth/approle/login",
      "/vault/v1/auth/jwt/login",
    ] {
      assert!(
        paths.iter().any(|path| *path == expected),
        "{expected} missing"
      );
    }
    assert!(paths.iter().any(|path| path.starts_with("/auth/")));
    for path in &paths {
      assert!(
        ["/auth/", "/read/", "/write/", "/vault/v1/"]
          .iter()
          .any(|prefix| path.starts_with(prefix)),
        "{path} outside every api"
      );
      for doubled in [
        "/read/read/",
        "/write/write/",
        "/vault/v1/vault/",
        "/auth/auth/",
      ] {
        assert!(!path.starts_with(doubled), "{path}");
      }
    }
  }
}
