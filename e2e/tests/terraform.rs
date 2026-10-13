//! The Terraform provider against a throwaway Core, with OpenTofu in
//! docker and `dev_overrides` on the locally built provider: ported
//! from the scratchpad recipes (memory "Terraform provider",
//! "Terraform supporter", "Filesystem folder sync").
//!
//! TODO(e2e): `go build` the provider, a Core with an admin api key,
//! `tofu apply` of the example resources, the plan-time checks, drift
//! detection, destroy.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use cicada_e2e::skip_unless_enabled;

#[test]
#[ignore]
fn apply_plan_destroy() {
  skip_unless_enabled!();
  todo!("port of the OpenTofu recipe")
}
