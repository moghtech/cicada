//! The `exec=` action: a command, run without a shell, for whatever
//! the other actions do not cover (`systemctl reload nginx` on a
//! bare host, a `kubectl rollout restart`, a `docker compose up -d`
//! where a container has to be recreated).

use std::{
  ffi::OsString,
  process::Stdio,
  sync::{Arc, Mutex},
  time::Duration,
};

use anyhow::{Context as _, anyhow};
use tokio::io::{AsyncRead, AsyncReadExt as _};

use super::{HookChange, RunOutput, spec::HookParams};

pub(super) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// How much of the command's output a log line carries.
const OUTPUT_LIMIT: usize = 4096;
/// How much of each stream is kept: past the log line's share,
/// so a cut line still shows it was cut.
const BUFFER_LIMIT: usize = 2 * OUTPUT_LIMIT;
/// How long the output may take to arrive once the command exited.
const OUTPUT_GRACE: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecAction {
  /// The command line split shell-words style (quotes and escapes
  /// honored, no expansion).
  pub argv: Vec<String>,
  /// `timeout=`: the command (its process group) is killed when it
  /// has not exited after this long.
  pub timeout: Duration,
}

impl ExecAction {
  pub(super) fn parse(
    target: &str,
    params: &mut HookParams<'_>,
  ) -> anyhow::Result<ExecAction> {
    let argv = shell_words::split(target)
      .map_err(|e| anyhow!("Invalid exec= command line | {e}"))?;
    if argv.first().is_none_or(|program| program.is_empty()) {
      return Err(anyhow!(
        "Empty exec= command line | give it a program to run"
      ));
    }
    Ok(ExecAction {
      argv,
      timeout: params.duration("timeout", DEFAULT_TIMEOUT),
    })
  }

  pub fn describe(&self) -> String {
    format!("exec {}", shell_words::join(&self.argv))
  }

  /// Runs the command until it exits, or kills its process group
  /// at the timeout. The run ends with the command: a process it
  /// leaves running in the background (`app &`) is not waited for,
  /// and whatever it writes to the inherited stdout / stderr is
  /// drained and dropped (see [OutputReader]).
  pub async fn run(
    &self,
    change: &HookChange,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    let program = &self.argv[0];
    let mut command = tokio::process::Command::new(program);
    command
      .args(&self.argv[1..])
      .env_clear()
      .envs(command_env(std::env::vars_os(), change))
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      // Its own process group, so a timeout takes a shell's
      // children down with it (see [GroupGuard]); the drop of the
      // child takes the child itself.
      .process_group(0)
      .kill_on_drop(true);
    let mut child = command
      .spawn()
      .with_context(|| format!("exec: failed to run {program:?}"))?;
    // Declared after the child, so dropped before it: the group is
    // killed while the child is still unreaped.
    let mut group = GroupGuard(child.id());
    let stdout = OutputReader::spawn(child.stdout.take());
    let stderr = OutputReader::spawn(child.stderr.take());
    // Only the exit is bounded, not the pipes' EOF: a background
    // process holding them would keep the run open until the
    // timeout killed it.
    let status =
      match tokio::time::timeout(self.timeout, child.wait()).await {
        Ok(status) => status.with_context(|| {
          format!("exec: failed to run {program:?}")
        })?,
        // The guard kills the group on the way out.
        Err(_) => {
          return Err(anyhow!(
            "exec: {program} timed out after {:?}",
            self.timeout
          ));
        }
      };
    // Exited: what it left running is not this run's to kill.
    group.disarm();
    let (stdout, stderr) =
      tokio::join!(stdout.collect(), stderr.collect());
    let (stdout, stderr) = (trimmed(&stdout), trimmed(&stderr));
    if !stdout.is_empty() {
      info!("[HOOK] exec {program}: stdout: {stdout}");
      output.push(format!("stdout: {stdout}"));
    }
    if !stderr.is_empty() {
      warn!("[HOOK] exec {program}: stderr: {stderr}");
      output.push(format!("stderr: {stderr}"));
    }
    if status.success() {
      info!("[HOOK] exec {program}: exited 0");
      output.push("exited 0");
      Ok(())
    } else {
      Err(anyhow!("exec: {program}: {status}"))
    }
  }
}

/// Kills the command's process group when dropped armed: a run
/// that ends before the command exited (its timeout, a failed
/// wait, or the dispatcher abandoning it on shutdown) takes a
/// shell's children with it.
struct GroupGuard(Option<u32>);

impl GroupGuard {
  fn disarm(&mut self) {
    self.0 = None;
  }
}

impl Drop for GroupGuard {
  fn drop(&mut self) {
    if let Some(pid) = self.0 {
      // The child is not reaped yet, so its pid still names the
      // group. Gone already is fine.
      unsafe { libc::killpg(pid as libc::pid_t, libc::SIGKILL) };
    }
  }
}

/// A child's stdout or stderr, read to EOF on a task of its own
/// into a bounded buffer (the rest is dropped). A process the
/// command left running in the background keeps the pipe open:
/// its reader keeps draining it, detached, so the process is never
/// blocked on a full pipe nor killed by a closed one.
struct OutputReader {
  buffer: Arc<Mutex<Vec<u8>>>,
  task: Option<tokio::task::JoinHandle<()>>,
}

impl OutputReader {
  fn spawn(
    pipe: Option<impl AsyncRead + Unpin + Send + 'static>,
  ) -> OutputReader {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let task = pipe.map(|mut pipe| {
      let buffer = buffer.clone();
      tokio::spawn(async move {
        let mut chunk = [0u8; 4096];
        while let Ok(n) = pipe.read(&mut chunk).await
          && n > 0
        {
          let mut buffer =
            buffer.lock().unwrap_or_else(|e| e.into_inner());
          let room = BUFFER_LIMIT.saturating_sub(buffer.len());
          buffer.extend_from_slice(&chunk[..n.min(room)]);
        }
      })
    });
    OutputReader { buffer, task }
  }

  /// What was read by the pipe's EOF, or by [OUTPUT_GRACE] after
  /// the command exited when something else still holds the pipe.
  async fn collect(mut self) -> Vec<u8> {
    if let Some(task) = self.task.as_mut() {
      let _ = tokio::time::timeout(OUTPUT_GRACE, task).await;
    }
    std::mem::take(
      &mut *self.buffer.lock().unwrap_or_else(|e| e.into_inner()),
    )
  }
}

/// The child's environment: the inherited one minus every
/// `CICADA_*` variable (periphery's own can hold its private key
/// or onboarding key, and its config loading reads them case
/// insensitively), plus what changed.
pub(super) fn command_env(
  inherited: impl IntoIterator<Item = (OsString, OsString)>,
  change: &HookChange,
) -> Vec<(OsString, OsString)> {
  let mut env = inherited
    .into_iter()
    .filter(|(name, _)| {
      !name
        .to_string_lossy()
        .to_ascii_lowercase()
        .starts_with("cicada_")
    })
    .collect::<Vec<_>>();
  env
    .push(("CICADA_HOOK_MOUNTS".into(), change.mount_names().into()));
  env.push((
    "CICADA_HOOK_MOUNTPOINTS".into(),
    change.mountpoints().into(),
  ));
  env.push((
    "CICADA_HOOK_ENVIRONMENTS".into(),
    change.environments().into(),
  ));
  env.push((
    "CICADA_HOOK_TRIGGER".into(),
    change.trigger.as_str().into(),
  ));
  env
}

fn trimmed(bytes: &[u8]) -> String {
  let text = String::from_utf8_lossy(bytes);
  let text = text.trim();
  let mut end = text.len().min(OUTPUT_LIMIT);
  while !text.is_char_boundary(end) {
    end -= 1;
  }
  if end < text.len() {
    format!("{}…", &text[..end])
  } else {
    text.to_string()
  }
}

#[cfg(test)]
mod tests {
  use std::path::PathBuf;

  use super::{
    super::{HookTrigger, MountRef},
    *,
  };

  fn change() -> HookChange {
    HookChange {
      mounts: vec![
        MountRef {
          kind: cicada_client::api::ws::MountKind::EnvFile,
          name: "app+prod".into(),
          mountpoint: PathBuf::from("/run/cicada/app/.env"),
          filesystem: None,
          environments: vec!["app".into(), "prod".into()],
          rw: false,
          uid: None,
        },
        MountRef {
          kind: cicada_client::api::ws::MountKind::Tmpfs,
          name: "fs1".into(),
          mountpoint: PathBuf::from("/run/cicada/fs1"),
          filesystem: None,
          environments: vec!["prod".into()],
          rw: false,
          uid: None,
        },
      ],
      trigger: HookTrigger::Event,
    }
  }

  fn action(target: &str, rest: &str) -> ExecAction {
    let mut params = HookParams::new(rest);
    ExecAction::parse(target, &mut params).unwrap()
  }

  #[test]
  fn child_env_drops_periphery_vars_and_adds_the_change() {
    let inherited = [
      ("PATH", "/usr/bin"),
      ("CICADA_PRIVATE_KEY", "secret"),
      ("cicada_onboarding_key", "secret"),
      ("Cicada_Address", "https://core"),
      ("HOME", "/root"),
    ]
    .map(|(k, v)| (OsString::from(k), OsString::from(v)));
    let env = command_env(inherited, &change())
      .into_iter()
      .map(|(k, v)| {
        (k.into_string().unwrap(), v.into_string().unwrap())
      })
      .collect::<Vec<_>>();
    assert_eq!(
      env,
      vec![
        ("PATH".to_string(), "/usr/bin".to_string()),
        ("HOME".to_string(), "/root".to_string()),
        (
          "CICADA_HOOK_MOUNTS".to_string(),
          "app+prod,fs1".to_string()
        ),
        (
          "CICADA_HOOK_MOUNTPOINTS".to_string(),
          "/run/cicada/app/.env,/run/cicada/fs1".to_string()
        ),
        (
          "CICADA_HOOK_ENVIRONMENTS".to_string(),
          "app,prod".to_string()
        ),
        ("CICADA_HOOK_TRIGGER".to_string(), "event".to_string()),
      ]
    );
  }

  #[tokio::test]
  async fn runs_without_a_shell_with_the_change_in_the_env() {
    let dir = crate::tests::util::temp_root("hook-exec");
    let out = dir.join("out");
    let hook = action(
      &format!(
        "sh -c 'printf \"%s|%s|%s\" \"$CICADA_HOOK_MOUNTS\" \"$CICADA_HOOK_TRIGGER\" \"$CICADA_PRIVATE_KEY\" > \"$0\"' {}",
        out.display()
      ),
      "",
    );
    assert_eq!(hook.argv.len(), 4);
    hook.run(&change(), &RunOutput::new()).await.unwrap();
    assert_eq!(
      std::fs::read_to_string(&out).unwrap(),
      "app+prod,fs1|event|"
    );

    // A failure is reported with the exit status.
    let err = action("sh -c 'echo oops >&2; exit 3'", "")
      .run(&change(), &RunOutput::new())
      .await
      .unwrap_err()
      .to_string();
    assert!(err.contains("exit status: 3"), "{err}");

    // A command that does not exist.
    assert!(
      action("/nonexistent/binary", "")
        .run(&change(), &RunOutput::new())
        .await
        .is_err()
    );

    // A hang is cut at the timeout, and a shell's children go
    // with it.
    let started = std::time::Instant::now();
    let pidfile = dir.join("sleep.pid");
    let err = action(
      &format!(
        "sh -c 'sleep 30 & echo $! > \"$0\"; wait' {}",
        pidfile.display()
      ),
      "timeout=1s",
    )
    .run(&change(), &RunOutput::new())
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("timed out"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));
    let sleep_pid: i32 = std::fs::read_to_string(&pidfile)
      .unwrap()
      .trim()
      .parse()
      .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The grandchild is gone (or a zombie of nobody's, which
    // kill(2) still reports as gone once reaped by init).
    assert!(
      !alive(sleep_pid),
      "the shell's child survived the timeout"
    );

    std::fs::remove_dir_all(&dir).unwrap();
  }

  fn alive(pid: i32) -> bool {
    (unsafe { libc::kill(pid, 0) }) == 0
      && std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|stat| !stat.contains(") Z "))
  }

  /// The run ends when the command exits, not when its output
  /// pipes close: a process it starts in the background (holding
  /// them) is left running, not killed at the timeout.
  #[tokio::test]
  async fn a_background_process_outlives_the_run() {
    let dir = crate::tests::util::temp_root("hook-exec-bg");
    let pidfile = dir.join("sleep.pid");
    let started = std::time::Instant::now();
    action(
      &format!(
        "sh -c 'sleep 30 & echo $! > \"$0\"; echo started; exit 0' {}",
        pidfile.display()
      ),
      "timeout=3s",
    )
    .run(&change(), &RunOutput::new())
    .await
    .unwrap();
    assert!(
      started.elapsed() < Duration::from_secs(3),
      "waited for the background process: {:?}",
      started.elapsed()
    );
    let sleep_pid: i32 = std::fs::read_to_string(&pidfile)
      .unwrap()
      .trim()
      .parse()
      .unwrap();
    // Past the timeout, the background process still runs.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let survived = alive(sleep_pid);
    unsafe { libc::kill(sleep_pid, libc::SIGKILL) };
    assert!(survived, "the background process was killed");
    std::fs::remove_dir_all(&dir).unwrap();
  }

  #[tokio::test]
  async fn output_is_collected_and_bounded() {
    let reader = OutputReader::spawn(Some(&b"hello"[..]));
    assert_eq!(reader.collect().await, b"hello");
    let long: &'static [u8] = vec![b'x'; BUFFER_LIMIT * 3].leak();
    let reader = OutputReader::spawn(Some(long));
    assert_eq!(reader.collect().await.len(), BUFFER_LIMIT);
    let none = OutputReader::spawn(None::<&[u8]>);
    assert!(none.collect().await.is_empty());
  }

  #[test]
  fn output_is_trimmed() {
    assert_eq!(trimmed(b"  hi \n"), "hi");
    let long = "x".repeat(OUTPUT_LIMIT + 10);
    let cut = trimmed(long.as_bytes());
    assert_eq!(cut.chars().count(), OUTPUT_LIMIT + 1);
    assert!(cut.ends_with('…'));
  }
}
