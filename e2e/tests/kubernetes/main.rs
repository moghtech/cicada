//! The Kubernetes module: Cicada against a k3s cluster in docker.
//! `native` covers what Periphery and Core do with the cluster
//! themselves; `vault` what the cluster's own secret tooling does
//! with Cicada's Vault API.
//!
//! The cluster is shared by the module's tests (one binary, run
//! single threaded): brought up by the first test which needs it,
//! torn down at the end of the run.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

mod cluster;
mod native;
mod vault;
