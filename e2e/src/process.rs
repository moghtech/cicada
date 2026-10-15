//! Commands the harness runs: docker, kubectl, helm, cargo, the
//! binaries.

use std::{
  io::Write as _,
  process::{Command, Output, Stdio},
};

use mogh_error::anyhow::{self, Context as _, anyhow};

/// Makes the command's process get SIGTERM when the thread spawning
/// it is gone: a harness killed outright (a CI timeout, an IDE's
/// stop) leaves no Core or Periphery behind on its port.
pub fn die_with_parent(command: &mut Command) {
  use std::os::unix::process::CommandExt as _;
  // SAFETY: prctl on the child's own process, between fork and exec,
  // touches nothing shared with the parent.
  unsafe {
    command.pre_exec(|| {
      libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
      Ok(())
    });
  }
}

/// Runs `program` with `args`, capturing its output: an error on a
/// nonzero status, naming the command and its stderr.
pub fn run(program: &str, args: &[&str]) -> anyhow::Result<Output> {
  run_with(program, args, &[], None)
}

/// [run], answering stdout as text (trimmed).
pub fn run_text(
  program: &str,
  args: &[&str],
) -> anyhow::Result<String> {
  let output = run(program, args)?;
  Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// [run] with extra environment variables, and `stdin` fed to the
/// command when given.
pub fn run_with(
  program: &str,
  args: &[&str],
  env: &[(&str, &str)],
  stdin: Option<&[u8]>,
) -> anyhow::Result<Output> {
  let mut command = Command::new(program);
  command.args(args).envs(env.iter().copied());
  command.stdin(if stdin.is_some() {
    Stdio::piped()
  } else {
    Stdio::null()
  });
  command.stdout(Stdio::piped()).stderr(Stdio::piped());
  let mut child = command
    .spawn()
    .with_context(|| format!("Failed to run {program}"))?;
  if let Some(input) = stdin {
    child
      .stdin
      .take()
      .context("no stdin")?
      .write_all(input)
      .with_context(|| format!("Failed to feed {program}"))?;
  }
  let output = child
    .wait_with_output()
    .with_context(|| format!("Failed to wait for {program}"))?;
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

/// Whether `program` exists on the path.
pub fn available(program: &str) -> bool {
  Command::new(program)
    .arg("--help")
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .status()
    .is_ok()
}

/// Sends SIGTERM to a child and waits for it, killing it after
/// `grace`: a clean stop (a Periphery's shutdown path, Core's drain)
/// when it comes, never a hang.
pub fn stop(
  child: &mut std::process::Child,
  grace: std::time::Duration,
) -> Option<std::process::ExitStatus> {
  // SAFETY: a plain signal to a pid this process spawned and still
  // owns (not reaped yet).
  unsafe {
    libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
  }
  let started = std::time::Instant::now();
  loop {
    match child.try_wait() {
      Ok(Some(status)) => return Some(status),
      Ok(None) if started.elapsed() < grace => {
        std::thread::sleep(std::time::Duration::from_millis(100));
      }
      Ok(None) => {
        let _ = child.kill();
        return child.wait().ok();
      }
      Err(_) => return None,
    }
  }
}
