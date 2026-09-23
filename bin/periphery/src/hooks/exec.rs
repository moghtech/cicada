//! The `exec=` action: a command, run without a shell, for whatever
//! the other actions do not cover (`systemctl reload nginx` on a
//! bare host, a `kubectl rollout restart`, a `docker compose up -d`
//! where a container has to be recreated).

use std::{ffi::OsString, process::Stdio, time::Duration};

use anyhow::{Context as _, anyhow};

use super::{HookChange, spec::HookParams};

pub(super) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// How much of the command's output a log line carries.
const OUTPUT_LIMIT: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecAction {
  /// The command line split shell-words style (quotes and escapes
  /// honored, no expansion).
  pub argv: Vec<String>,
  /// `timeout=`: the command is killed after this long.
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

  pub async fn run(&self, change: &HookChange) -> anyhow::Result<()> {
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
      // children down with it; the drop of the future takes the
      // child itself.
      .process_group(0)
      .kill_on_drop(true);
    let child = command
      .spawn()
      .with_context(|| format!("exec: failed to run {program:?}"))?;
    let pid = child.id();
    let output = match tokio::time::timeout(
      self.timeout,
      child.wait_with_output(),
    )
    .await
    {
      Ok(output) => output.with_context(|| {
        format!("exec: failed to run {program:?}")
      })?,
      Err(_) => {
        // The child was killed by the drop; the rest of its group
        // (a shell's commands) here. Gone already is fine.
        if let Some(pid) = pid {
          unsafe { libc::killpg(pid as libc::pid_t, libc::SIGKILL) };
        }
        return Err(anyhow!(
          "exec: {program} timed out after {}s",
          self.timeout.as_secs()
        ));
      }
    };
    let stdout = trimmed(&output.stdout);
    let stderr = trimmed(&output.stderr);
    if !stdout.is_empty() {
      info!("[HOOK] exec {program}: stdout: {stdout}");
    }
    if !stderr.is_empty() {
      warn!("[HOOK] exec {program}: stderr: {stderr}");
    }
    if output.status.success() {
      info!("[HOOK] exec {program}: exited 0");
      Ok(())
    } else {
      Err(anyhow!("exec: {program}: {}", output.status))
    }
  }
}

/// The child's environment: the inherited one minus every
/// `CICADA_*` variable (periphery's own can hold its private key
/// or onboarding key, and envy reads them case insensitively), plus
/// what changed.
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
        },
        MountRef {
          kind: cicada_client::api::ws::MountKind::Tmpfs,
          name: "fs1".into(),
          mountpoint: PathBuf::from("/run/cicada/fs1"),
          filesystem: None,
          environments: vec!["prod".into()],
          rw: false,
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
    let dir = std::env::temp_dir()
      .join(format!("cicada-hook-exec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("out");
    let hook = action(
      &format!(
        "sh -c 'printf \"%s|%s|%s\" \"$CICADA_HOOK_MOUNTS\" \"$CICADA_HOOK_TRIGGER\" \"$CICADA_PRIVATE_KEY\" > \"$0\"' {}",
        out.display()
      ),
      "",
    );
    assert_eq!(hook.argv.len(), 4);
    hook.run(&change()).await.unwrap();
    assert_eq!(
      std::fs::read_to_string(&out).unwrap(),
      "app+prod,fs1|event|"
    );

    // A failure is reported with the exit status.
    let err = action("sh -c 'echo oops >&2; exit 3'", "")
      .run(&change())
      .await
      .unwrap_err()
      .to_string();
    assert!(err.contains("exit status: 3"), "{err}");

    // A command that does not exist.
    assert!(
      action("/nonexistent/binary", "")
        .run(&change())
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
    .run(&change())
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
    let alive = unsafe { libc::kill(sleep_pid, 0) } == 0
      && std::fs::read_to_string(format!("/proc/{sleep_pid}/stat"))
        .is_ok_and(|stat| !stat.contains(") Z "));
    assert!(!alive, "the shell's child survived the timeout");

    std::fs::remove_dir_all(&dir).unwrap();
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
