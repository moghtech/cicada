//! Containers the modules bring up: removed on drop, whatever the
//! test did (see [Container]).
//!
//! TODO(e2e): port from the scratchpad recipes: k3s (`rancher/k3s`
//! with traefik, servicelb and metrics-server disabled, `--tls-san
//! 127.0.0.1`, the API on 127.0.0.1:6443, kubeconfig copied out,
//! ready when `/openid/v1/jwks` answers), OpenBao (`openbao/openbao`
//! dev server for the Vault API dialect checks), OpenTofu (`tofu` in
//! docker with `dev_overrides` on the provider binary). Images are
//! pulled once and cached by docker.

use mogh_error::anyhow;

/// A running container, removed when dropped.
pub struct Container {
  pub name: String,
}

impl Container {
  /// `docker run -d --name {name} {args..}`: an existing container of
  /// the name is removed first (a previous run which never got to
  /// tear down).
  pub fn run(
    name: &str,
    _args: &[&str],
  ) -> anyhow::Result<Container> {
    todo!("docker run {name}: see the module docs")
  }

  /// `docker exec` in the container, stdout as text.
  pub fn exec(&self, _args: &[&str]) -> anyhow::Result<String> {
    todo!("docker exec")
  }

  /// `docker cp` a file out of the container.
  pub fn copy_out(
    &self,
    _from: &str,
    _to: &std::path::Path,
  ) -> anyhow::Result<()> {
    todo!("docker cp")
  }
}

impl Drop for Container {
  fn drop(&mut self) {
    // Best effort: the run is over either way.
    let _ = crate::process::run("docker", &["rm", "-f", &self.name]);
  }
}
