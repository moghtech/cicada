//! Containers the modules bring up, removed when dropped whatever the
//! test did.

use std::path::Path;

use mogh_error::anyhow;

use crate::process;

/// A running container, removed when dropped.
pub struct Container {
  pub name: String,
}

impl Container {
  /// `docker run -d --name {name} {docker_args..} {image} {args..}`:
  /// a container of the name left by a previous run is removed
  /// first.
  pub fn run(
    name: &str,
    image: &str,
    docker_args: &[&str],
    args: &[&str],
  ) -> anyhow::Result<Container> {
    let _ = process::run("docker", &["rm", "-f", "-v", name]);
    let mut command = vec!["run", "-d", "--name", name];
    command.extend_from_slice(docker_args);
    command.push(image);
    command.extend_from_slice(args);
    process::run("docker", &command)?;
    Ok(Container {
      name: name.to_string(),
    })
  }

  /// `docker exec` in the container, stdout as text.
  pub fn exec(&self, args: &[&str]) -> anyhow::Result<String> {
    let mut command = vec!["exec", self.name.as_str()];
    command.extend_from_slice(args);
    process::run_text("docker", &command)
  }

  /// `docker exec -i` in the container, with `stdin` fed to it.
  pub fn exec_with_stdin(
    &self,
    args: &[&str],
    stdin: &[u8],
  ) -> anyhow::Result<String> {
    let mut command = vec!["exec", "-i", self.name.as_str()];
    command.extend_from_slice(args);
    let output =
      process::run_with("docker", &command, &[], Some(stdin))?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
  }

  /// `docker cp` a file out of the container.
  pub fn copy_out(
    &self,
    from: &str,
    to: &Path,
  ) -> anyhow::Result<()> {
    process::run(
      "docker",
      &[
        "cp",
        &format!("{}:{from}", self.name),
        &to.display().to_string(),
      ],
    )
    .map(|_| ())
  }

  /// The address of the host as the container (and what runs inside
  /// it) sees it: the gateway of its network.
  pub fn host_address(&self) -> anyhow::Result<String> {
    process::run_text(
      "docker",
      &["inspect", "-f", "{{.NetworkSettings.Gateway}}", &self.name],
    )
  }

  /// The container's logs so far.
  pub fn logs(&self) -> String {
    process::run("docker", &["logs", &self.name])
      .map(|output| {
        format!(
          "{}{}",
          String::from_utf8_lossy(&output.stdout),
          String::from_utf8_lossy(&output.stderr)
        )
      })
      .unwrap_or_default()
  }
}

impl Drop for Container {
  fn drop(&mut self) {
    // Best effort: the run is over either way. With the anonymous
    // volumes of the container (the state of a k3s node or of a
    // docker engine), which nothing uses after it.
    let _ = process::run("docker", &["rm", "-f", "-v", &self.name]);
  }
}
