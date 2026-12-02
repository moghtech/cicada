//! The Kubernetes module: Cicada against a k3s cluster in docker.
//! `native` covers what Periphery and Core do with the cluster
//! themselves; `declared` the Secrets and ConfigMaps that workloads
//! declare in their annotations, which a Periphery in the cluster
//! makes and keeps in sync; `vault` what the cluster's own secret
//! tooling does with Cicada's Vault API.
//!
//! Each test brings up a k3s cluster of its own and tears it down
//! when it ends, one at a time: the clusters share the container's
//! name (see `cluster.rs`), so nothing carries from one test to the
//! next, and each pulls the images its consumers need again.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

mod cluster;
mod declared;
mod native;
mod vault;
