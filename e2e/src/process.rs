//! Commands the harness runs: docker, kubectl, psql, the binaries.

use std::process::{Command, Output};

use mogh_error::anyhow::{self, Context as _, anyhow};

/// Runs `program` with `args`, capturing its output: an error on a
/// nonzero status, naming the command and its stderr.
pub fn run(program: &str, args: &[&str]) -> anyhow::Result<Output> {
  let output = Command::new(program)
    .args(args)
    .output()
    .with_context(|| format!("Failed to run {program}"))?;
  if !output.status.success() {
    return Err(anyhow!(
      "{program} {} failed ({}): {}",
      args.join(" "),
      output.status,
      String::from_utf8_lossy(&output.stderr).trim()
    ));
  }
  Ok(output)
}

/// [run], answering stdout as text (trimmed).
pub fn run_text(
  program: &str,
  args: &[&str],
) -> anyhow::Result<String> {
  let output = run(program, args)?;
  Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}
