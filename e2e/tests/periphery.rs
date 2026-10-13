//! Periphery against a throwaway Core without a cluster: the mounts
//! and hooks the docs promise on a plain host. Ported from the
//! scratchpad recipes (memory "Periphery testing", "Periphery hooks",
//! "Secret dir mounts").
//!
//! TODO(e2e): onboarding with a key pair, env file and secret
//! directory mounts, tmpfs filesystem mounts, change hooks (`http=`
//! against a canned server, `exec=`), key rotation under a max age,
//! recovery keys, the loader (`cicada_loader` example) onboarding and
//! loading an environment.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use cicada_e2e::skip_unless_enabled;

#[test]
#[ignore]
fn mounts_and_hooks() {
  skip_unless_enabled!();
  todo!("port of the periphery recipes")
}
