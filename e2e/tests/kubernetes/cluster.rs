//! The k3s cluster of the module, and what the tests take from it.
//!
//! TODO(e2e): port from `scratchpad/e2e/k8s_run.py` and
//! `k8s_onboard_run.py` (see the memory notes "Periphery Kubernetes"
//! and "Token onboarding"): `rancher/k3s:v1.31.6-k3s1 server
//! --disable traefik,servicelb,metrics-server --tls-san 127.0.0.1`,
//! kubeconfig copied out, ready in a few seconds; the issuer is the
//! `issuer` of `/.well-known/openid-configuration` and the key set
//! `/openid/v1/jwks`, both over `kubectl get --raw`; tokens are
//! minted with `kubectl -n {ns} create token {sa} --audience {core
//! address} --duration 15m` and are bound to the service account's
//! uid, so a recreated namespace needs fresh tokens; a locally built
//! Periphery image goes in with `docker save | ctr images import`
//! inside the container.

#![allow(dead_code)]

use cicada_e2e::docker::Container;
use mogh_error::anyhow;

/// The namespace the module's objects live in.
pub const NAMESPACE: &str = "cicada-e2e";

pub struct Cluster {
  pub container: Container,
  pub kubeconfig: std::path::PathBuf,
}

impl Cluster {
  /// Brings the cluster up (or finds it up, for a later test of the
  /// run) and applies the module's namespace, service accounts and
  /// workloads.
  pub fn up() -> anyhow::Result<Cluster> {
    todo!("k3s in docker: see the module docs")
  }

  /// `kubectl` against the cluster, in the module's namespace.
  pub fn kubectl(&self, _args: &[&str]) -> anyhow::Result<String> {
    todo!("kubectl")
  }

  /// The cluster's token issuer and public key set, for a trusted
  /// issuer of the Core config (`keys = { source = "Static", params
  /// = '<jwks>' }`).
  pub fn issuer_and_jwks(&self) -> anyhow::Result<(String, String)> {
    todo!("openid discovery + jwks over kubectl get --raw")
  }

  /// A projected-style token of the service account, for Core's
  /// audience, written to a file Periphery reads at onboarding.
  pub fn service_account_token(
    &self,
    _service_account: &str,
    _audience: &str,
  ) -> anyhow::Result<String> {
    todo!("kubectl create token")
  }

  /// Builds the Periphery image from the fresh binary and imports it
  /// into the cluster, for the in-cluster tests.
  pub fn import_periphery_image(&self) -> anyhow::Result<String> {
    todo!(
      "docker build (bin/periphery/single-arch.Dockerfile) + ctr images import"
    )
  }
}
