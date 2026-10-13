//! The Vault API's dialect, with the OpenBao CLI as the client:
//! ported from the scratchpad recipe (memory "Vault API mappings").
//!
//! TODO(e2e): a throwaway Core and an OpenBao container; `bao kv
//! get/put/list/metadata` against `/vault/v1`, the mappings resolved
//! as the env file resolves them, derived versions, `cas` on a
//! mapped name, the hop guard (508) through a Cicada provider.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use cicada_e2e::skip_unless_enabled;

#[test]
#[ignore]
fn openbao_cli_dialect() {
  skip_unless_enabled!();
  todo!("port of the OpenBao recipe")
}
