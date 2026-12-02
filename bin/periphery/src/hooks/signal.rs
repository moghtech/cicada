//! The `process=` action: a signal (`signal=`) to a process
//! periphery shares a PID namespace with (a Kubernetes pod with
//! `shareProcessNamespace`, or the host), found by command name,
//! pid (`pid:`) or pid file (`pidfile:`). Also the signal names the
//! container action accepts.
//!
//! Signals go through a pidfd (`pidfd_open` + `pidfd_send_signal`),
//! so a pid recycled between the process scan and the send is never
//! signaled; kernels without them fall back to `kill(2)`.
//!
//! A pidfile is the application's, written as its user: periphery
//! (root, usually) signals the process it names only when that
//! user could signal it too, or it runs as a user the changed
//! mounts are configured for (see [may_signal]).

use std::{
  collections::HashSet,
  fmt, io,
  path::{Path, PathBuf},
  time::Duration,
};

use anyhow::{Context as _, anyhow};

use super::{HookChange, RunOutput, spec::HookParams};

/// The dispatcher's bound on one attempt: a /proc scan and a few
/// syscalls.
pub(super) const TIMEOUT_BOUND: Duration = Duration::from_secs(10);
/// `TASK_COMM_LEN - 1`: what `/proc/<pid>/comm` holds.
const COMM_LEN: usize = 15;
/// The most of a pidfile read: a pid, whitespace around it.
const PIDFILE_MAX: usize = 32;

/// A signal by name and number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
  /// `SIGHUP`, or the number as given.
  pub name: String,
  pub number: i32,
}

impl fmt::Display for Signal {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.name)
  }
}

/// `HUP`, `SIGHUP`, `hup` or `1`.
pub fn parse_signal(signal: &str) -> anyhow::Result<Signal> {
  let raw = signal.trim();
  if let Ok(number) = raw.parse::<i32>() {
    if (1..=64).contains(&number) {
      return Ok(Signal {
        name: number.to_string(),
        number,
      });
    }
    return Err(anyhow!(
      "Invalid signal number {number} | expected 1 to 64"
    ));
  }
  let upper = raw.to_ascii_uppercase();
  let short = upper.strip_prefix("SIG").unwrap_or(&upper);
  let number = match short {
    "HUP" => libc::SIGHUP,
    "INT" => libc::SIGINT,
    "QUIT" => libc::SIGQUIT,
    "KILL" => libc::SIGKILL,
    "USR1" => libc::SIGUSR1,
    "USR2" => libc::SIGUSR2,
    "TERM" => libc::SIGTERM,
    "CONT" => libc::SIGCONT,
    "STOP" => libc::SIGSTOP,
    "WINCH" => libc::SIGWINCH,
    "ALRM" => libc::SIGALRM,
    "PIPE" => libc::SIGPIPE,
    _ => {
      return Err(anyhow!(
        "Unknown signal \"{}\" | use a name like HUP, USR1 or TERM, or a number",
        crate::options::shown(raw)
      ));
    }
  };
  Ok(Signal {
    name: format!("SIG{short}"),
    number,
  })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillAction {
  pub signal: Signal,
  pub target: KillTarget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KillTarget {
  Pid(i32),
  /// Read when the hook fires (a regular file, no symlink at the
  /// name), naming a process of the file's owner or of a mount's
  /// `uid=` (see [may_signal]).
  PidFile(PathBuf),
  /// Every process with this command name whose parent does not
  /// have it (a master, not its workers), periphery and its own
  /// children excluded.
  Comm(String),
}

impl fmt::Display for KillTarget {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      KillTarget::Pid(pid) => write!(f, "pid {pid}"),
      KillTarget::PidFile(path) => {
        write!(f, "pidfile {}", path.display())
      }
      KillTarget::Comm(comm) => write!(f, "comm {comm}"),
    }
  }
}

impl KillAction {
  /// `process=<target>|signal=<signal>`: the target a command name
  /// (`nginx`), `pid:<pid>` or `pidfile:<path>`, the signal
  /// required, there being no restart to fall back on.
  pub(super) fn parse(
    target: &str,
    params: &mut HookParams<'_>,
  ) -> anyhow::Result<KillAction> {
    let signal = match params.one("signal") {
      Some(signal) => parse_signal(signal.trim())?,
      None => {
        return Err(anyhow!(
          "No signal for process= | add signal=, eg. signal=HUP"
        ));
      }
    };
    let target = target.trim();
    let target = if let Some(pid) = target.strip_prefix("pid:") {
      let pid = pid.trim();
      let pid = pid.parse::<i32>().map_err(|e| {
        anyhow!(
          "Invalid process=pid:{} | {e}",
          crate::options::shown(pid)
        )
      })?;
      if pid <= 1 {
        return Err(anyhow!(
          "Invalid process=pid:{pid} | expected a pid above 1, PID 1 being the namespace's init"
        ));
      }
      if pid == std::process::id() as i32 {
        return Err(anyhow!(
          "Invalid process=pid:{pid} | that is periphery itself"
        ));
      }
      KillTarget::Pid(pid)
    } else if let Some(path) = target.strip_prefix("pidfile:") {
      let path = path.trim();
      if path.is_empty() {
        return Err(anyhow!(
          "Empty process=pidfile: | give it the path of the pid file"
        ));
      }
      KillTarget::PidFile(PathBuf::from(path))
    } else {
      if target.is_empty() {
        return Err(anyhow!(
          "Empty process= | give it a command name, pid:<pid> or pidfile:<path>"
        ));
      }
      let comm = if target.len() > COMM_LEN {
        let mut end = COMM_LEN;
        while !target.is_char_boundary(end) {
          end -= 1;
        }
        // A name with `=` is not shown: it is possibly a name and a
        // second text.
        warn!(
          "Hook spec target process={} is longer than the {COMM_LEN} bytes the kernel keeps | matching {:?}",
          crate::options::shown_name(target),
          crate::options::shown_name(&target[..end])
        );
        &target[..end]
      } else {
        target
      };
      KillTarget::Comm(comm.to_string())
    };
    Ok(KillAction { signal, target })
  }

  pub fn describe(&self) -> String {
    format!("kill -{} {}", self.signal, self.target)
  }

  pub async fn run(
    &self,
    change: &HookChange,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    let action = self.clone();
    // The users the changed mounts are configured for (`uid=`).
    let mount_users = change
      .mounts
      .iter()
      .filter_map(|mount| mount.uid)
      .collect::<Vec<_>>();
    let output = output.clone();
    tokio::task::spawn_blocking(move || {
      action.send_all(&mount_users, &output)
    })
    .await
    .context("kill: the signal task was cancelled")?
  }

  fn send_all(
    &self,
    mount_users: &[u32],
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    let own = std::process::id() as i32;
    let targets: Vec<(i32, Check)> = match &self.target {
      KillTarget::Pid(pid) => vec![(*pid, Check::None)],
      KillTarget::PidFile(path) => match pid_from_file(path, own) {
        Some((pid, owner)) => {
          let mut owners = vec![owner];
          owners.extend_from_slice(mount_users);
          vec![(pid, Check::Owners(owners))]
        }
        None => return Ok(()),
      },
      KillTarget::Comm(comm) => {
        let table = read_process_table()?;
        select_outermost(&table, comm, own)
          .into_iter()
          .map(|process| (process.pid, Check::Same(process)))
          .collect()
      }
    };
    if targets.is_empty() {
      warn!(
        "[HOOK] kill: no process matches {} | is the application running in this PID namespace?",
        self.target
      );
      output.push(format!("no process matches {}", self.target));
      return Ok(());
    }
    let mut failed = None;
    for (pid, check) in targets {
      match send(pid, self.signal.number, &check) {
        Ok(Outcome::Sent) => {
          debug!("[HOOK] kill: sent {} to pid {pid}", self.signal);
          output.push(format!("sent {} to pid {pid}", self.signal));
        }
        Ok(Outcome::Gone) => {
          info!("[HOOK] kill: pid {pid} is gone, nothing to signal");
          output
            .push(format!("pid {pid} is gone, nothing to signal"));
        }
        Ok(Outcome::Reused) => {
          warn!(
            "[HOOK] kill: pid {pid} was recycled since the scan, not signaled"
          );
          output.push(format!(
            "pid {pid} was recycled since the scan, not signaled"
          ));
        }
        Ok(Outcome::Foreign { uid }) => {
          warn!(
            "[HOOK] kill: not signaling pid {pid} from {}: it runs as uid {uid}, neither the pidfile's owner nor a user its mounts are configured for (uid=) | whoever writes the pidfile only gets to signal their own processes",
            self.target
          );
          output.push(format!(
            "not signaling pid {pid}: it runs as uid {uid}, \
            neither the pidfile's owner nor a mount's uid="
          ));
        }
        Ok(Outcome::Denied) => {
          warn!(
            "[HOOK] kill: not permitted to signal pid {pid} | periphery needs the same uid as the process, or CAP_KILL"
          );
          output.push(format!(
            "not permitted to signal pid {pid}: periphery needs \
            the same uid as the process, or CAP_KILL"
          ));
        }
        Err(e) => {
          error!("[HOOK] kill: failed to signal pid {pid} | {e}");
          failed.get_or_insert(anyhow!(
            "kill: failed to signal pid {pid} | {e}"
          ));
        }
      }
    }
    failed.map_or(Ok(()), Err)
  }
}

/// A process from `/proc/<pid>/stat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Proc {
  pub pid: i32,
  pub ppid: i32,
  pub comm: String,
  /// Ticks since boot when it started: with the pid, identifies
  /// the process across a recycle.
  pub starttime: u64,
}

pub(super) fn read_process_table() -> anyhow::Result<Vec<Proc>> {
  let entries = std::fs::read_dir("/proc")
    .context("kill: failed to read /proc")?;
  let mut table = Vec::new();
  for entry in entries.flatten() {
    let Some(pid) = entry
      .file_name()
      .to_str()
      .and_then(|name| name.parse::<i32>().ok())
    else {
      continue;
    };
    // A process exiting mid-scan is simply not there.
    let Ok(stat) = std::fs::read_to_string(entry.path().join("stat"))
    else {
      continue;
    };
    if let Some(process) = parse_stat(pid, &stat) {
      table.push(process);
    }
  }
  Ok(table)
}

/// `pid (comm) state ppid ... starttime ...`: the comm may hold
/// spaces and parentheses, so it ends at the last `)`.
pub(super) fn parse_stat(pid: i32, stat: &str) -> Option<Proc> {
  let start = stat.find('(')?;
  let end = stat.rfind(')')?;
  let comm = stat.get(start + 1..end)?.to_string();
  let fields =
    stat.get(end + 1..)?.split_whitespace().collect::<Vec<_>>();
  // After pid and comm: state is field 3, ppid 4, starttime 22.
  let ppid = fields.get(1)?.parse().ok()?;
  let starttime = fields.get(19)?.parse().ok()?;
  Some(Proc {
    pid,
    ppid,
    comm,
    starttime,
  })
}

/// The processes named `comm` to signal: those whose parent is not
/// named the same (so `nginx` finds the master, not each worker),
/// leaving out `own` and everything descending from it (an `exec=`
/// hook's shell, say).
pub(super) fn select_outermost(
  table: &[Proc],
  comm: &str,
  own: i32,
) -> Vec<Proc> {
  let mut excluded = HashSet::from([own]);
  loop {
    let before = excluded.len();
    for process in table {
      if excluded.contains(&process.ppid) {
        excluded.insert(process.pid);
      }
    }
    if excluded.len() == before {
      break;
    }
  }
  let matching = table
    .iter()
    .filter(|process| {
      process.comm == comm && !excluded.contains(&process.pid)
    })
    .collect::<Vec<_>>();
  let matching_pids =
    matching.iter().map(|p| p.pid).collect::<HashSet<_>>();
  matching
    .into_iter()
    .filter(|process| !matching_pids.contains(&process.ppid))
    .cloned()
    .collect()
}

/// What [send] checks of the process it pinned before signaling it.
enum Check {
  /// Nothing: a `pid:` the operator configured.
  None,
  /// It is still the process a scan found (a command-name match): same
  /// command name and start time.
  Same(Proc),
  /// It runs as one of these users (see [may_signal]): a pidfile
  /// target.
  Owners(Vec<u32>),
}

enum Outcome {
  Sent,
  Gone,
  Reused,
  Denied,
  /// A pidfile named a process of another user, see [Check::Owners].
  Foreign {
    uid: u32,
  },
}

/// Whether a pidfile target running with real uid `ruid` and saved
/// uid `suid` may be signaled when `owners` are the pidfile's owner
/// and the users its mounts are configured for. The pidfile is
/// written by the application, often as a user less privileged
/// than periphery: it only gets to name processes that user could
/// signal itself (the kernel's own rule, by real or saved uid), or
/// those of a user a changed mount is for (an application that
/// writes its pidfile as root, then drops to the mount's user).
fn may_signal(owners: &[u32], ruid: u32, suid: u32) -> bool {
  owners.contains(&ruid) || owners.contains(&suid)
}

/// The real and saved uid of `pid`, from `/proc/<pid>/status`.
fn process_uids(pid: i32) -> io::Result<(u32, u32)> {
  let status =
    std::fs::read_to_string(format!("/proc/{pid}/status"))?;
  status
    .lines()
    .find_map(|line| line.strip_prefix("Uid:"))
    .and_then(|uids| {
      let uids = uids
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
      Some((*uids.first()?, *uids.get(2)?))
    })
    .ok_or_else(|| {
      io::Error::new(
        io::ErrorKind::InvalidData,
        format!("no Uid line in /proc/{pid}/status"),
      )
    })
}

/// The pid in the pidfile at `path` and the file's owner, read when
/// the hook fires, if it names a process to signal: warned about
/// otherwise. The file lives where the application writes it, a
/// path its user (often less privileged than periphery) controls,
/// so neither the namespace's init (PID 1) nor periphery itself is
/// ever taken from it, and the process it names must be one its
/// owner may signal ([may_signal], checked by [send]). Read with
/// [read_pidfile].
fn pid_from_file(path: &Path, own: i32) -> Option<(i32, u32)> {
  let pid = read_pidfile(path).map_err(|e| format!("{e:#}"));
  match pid {
    Ok((pid, owner)) if pid > 1 && pid != own => Some((pid, owner)),
    Ok((pid, _)) => {
      warn!(
        "[HOOK] kill: pidfile {} holds pid {pid}, not a process to signal (PID 1 and periphery itself never are)",
        path.display()
      );
      None
    }
    Err(e) => {
      warn!(
        "[HOOK] kill: cannot read a pid from {} ({e}) | is the application running?",
        path.display()
      );
      None
    }
  }
}

/// The pid in the pidfile at `path`, and the file's owner. A
/// symlink at the name is not followed, and only a regular file is
/// read, at most [PIDFILE_MAX] bytes: the application's user can
/// put anything there, and a FIFO used to block the read (and a
/// blocking-pool thread with it) for good. The open does not wait
/// on one either.
fn read_pidfile(path: &Path) -> anyhow::Result<(i32, u32)> {
  use std::os::unix::fs::MetadataExt as _;
  let (contents, metadata) =
    crate::bounded::read_regular_file(path, PIDFILE_MAX, false)?;
  let pid = std::str::from_utf8(&contents)?.trim().parse::<i32>()?;
  Ok((pid, metadata.uid()))
}

fn send(pid: i32, signal: i32, check: &Check) -> io::Result<Outcome> {
  let fd = unsafe {
    libc::syscall(
      libc::SYS_pidfd_open,
      pid as libc::c_long,
      0 as libc::c_long,
    )
  };
  if fd < 0 {
    let e = io::Error::last_os_error();
    return match e.raw_os_error() {
      Some(libc::ESRCH) => Ok(Outcome::Gone),
      // ENOSYS: a kernel without pidfds. EPERM: a seccomp profile
      // refusing the syscall (opening a pidfd needs no permission
      // on the target itself).
      Some(libc::ENOSYS | libc::EPERM) => {
        debug!(
          "[HOOK] kill: pidfd_open is unavailable ({e}), using kill(2)"
        );
        // Without a pidfd the check races a recycled pid: best
        // effort.
        if let Some(refused) = refuse(pid, check)? {
          return Ok(refused);
        }
        send_with_kill(pid, signal)
      }
      _ => Err(e),
    };
  }
  let fd = fd as libc::c_int;
  let result = (|| {
    // The pidfd pins the process: what /proc says now is what the
    // signal reaches (were the pid recycled meanwhile, the pidfd's
    // process is gone and the send fails).
    if let Some(refused) = refuse(pid, check)? {
      return Ok(refused);
    }
    let sent = unsafe {
      libc::syscall(
        libc::SYS_pidfd_send_signal,
        fd as libc::c_long,
        signal as libc::c_long,
        std::ptr::null::<libc::siginfo_t>(),
        0 as libc::c_long,
      )
    };
    if sent < 0 {
      return errno_outcome(io::Error::last_os_error());
    }
    Ok(Outcome::Sent)
  })();
  unsafe { libc::close(fd) };
  result
}

/// What `check` says against signaling `pid`, if anything.
fn refuse(pid: i32, check: &Check) -> io::Result<Option<Outcome>> {
  match check {
    Check::None => Ok(None),
    // A different start time means the pid was recycled since the
    // scan.
    Check::Same(expected) => {
      let current =
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
          .ok()
          .and_then(|stat| parse_stat(pid, &stat));
      let same = current.is_some_and(|current| {
        current.comm == expected.comm
          && current.starttime == expected.starttime
      });
      Ok((!same).then_some(Outcome::Reused))
    }
    Check::Owners(owners) => match process_uids(pid) {
      Ok((ruid, suid)) => Ok(
        (!may_signal(owners, ruid, suid))
          .then_some(Outcome::Foreign { uid: ruid }),
      ),
      Err(e) if e.kind() == io::ErrorKind::NotFound => {
        Ok(Some(Outcome::Gone))
      }
      Err(e) => Err(e),
    },
  }
}

fn send_with_kill(pid: i32, signal: i32) -> io::Result<Outcome> {
  if unsafe { libc::kill(pid, signal) } < 0 {
    return errno_outcome(io::Error::last_os_error());
  }
  Ok(Outcome::Sent)
}

fn errno_outcome(e: io::Error) -> io::Result<Outcome> {
  match e.raw_os_error() {
    Some(libc::EPERM) => Ok(Outcome::Denied),
    Some(libc::ESRCH) => Ok(Outcome::Gone),
    _ => Err(e),
  }
}

#[cfg(test)]
mod tests {
  use std::os::unix::process::ExitStatusExt as _;

  use super::{super::HookTrigger, *};

  fn change() -> HookChange {
    HookChange {
      mounts: Vec::new(),
      trigger: HookTrigger::Sync,
    }
  }

  #[test]
  fn signal_names() {
    assert_eq!(
      parse_signal("HUP").unwrap(),
      Signal {
        name: "SIGHUP".into(),
        number: libc::SIGHUP
      }
    );
    assert_eq!(parse_signal("sighup").unwrap().number, libc::SIGHUP);
    assert_eq!(parse_signal(" usr2 ").unwrap().name, "SIGUSR2");
    assert_eq!(parse_signal("TERM").unwrap().number, libc::SIGTERM);
    assert_eq!(
      parse_signal("9").unwrap(),
      Signal {
        name: "9".into(),
        number: 9
      }
    );
    assert!(parse_signal("0").is_err());
    assert!(parse_signal("65").is_err());
    assert!(parse_signal("FOO").is_err());
    assert!(parse_signal("").is_err());
  }

  #[test]
  fn stat_lines_parse_with_odd_comms() {
    let process = parse_stat(
      42,
      "42 (my (odd) name) S 7 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 12345 1000 10 18446744073709551615",
    )
    .unwrap();
    assert_eq!(process.comm, "my (odd) name");
    assert_eq!(process.ppid, 7);
    assert_eq!(process.starttime, 12345);
    assert!(parse_stat(1, "garbage").is_none());
  }

  #[test]
  fn outermost_matches_exclude_workers_and_own_children() {
    let own = 900;
    let p = |pid, ppid, comm: &str| Proc {
      pid,
      ppid,
      comm: comm.to_string(),
      starttime: 0,
    };
    let table = vec![
      p(1, 0, "init"),
      p(100, 1, "nginx"),
      p(101, 100, "nginx"),
      p(102, 100, "nginx"),
      p(200, 1, "sh"),
      p(201, 200, "nginx"),
      p(own, 1, "cperiphery"),
      p(300, own, "sh"),
      p(301, 300, "nginx"),
      p(400, 1, "other"),
    ];
    let selected = select_outermost(&table, "nginx", own)
      .into_iter()
      .map(|process| process.pid)
      .collect::<Vec<_>>();
    assert_eq!(selected, vec![100, 201]);
    assert!(select_outermost(&table, "nothing", own).is_empty());
    // Periphery itself is never a target.
    assert!(select_outermost(&table, "cperiphery", own).is_empty());
  }

  #[test]
  fn the_process_table_has_this_process() {
    let table = read_process_table().unwrap();
    let own = std::process::id() as i32;
    assert!(table.iter().any(|process| process.pid == own));
  }

  /// The pidfile lives where the application writes it, a path its
  /// (usually less privileged) user controls: it must not point
  /// periphery's signal at the namespace's init, or at periphery.
  #[test]
  fn pidfiles_never_name_init_or_periphery() {
    let dir = crate::tests::util::temp_root("hook-pidfile");
    let pidfile = dir.join("app.pid");
    let own = std::process::id() as i32;
    let me = unsafe { libc::geteuid() };
    let read = |contents: String| {
      std::fs::write(&pidfile, contents).unwrap();
      pid_from_file(&pidfile, own)
    };
    assert_eq!(read("1\n".into()), None);
    assert_eq!(read("0".into()), None);
    assert_eq!(read("-5".into()), None);
    assert_eq!(read(format!("{own}")), None);
    assert_eq!(read("not a pid".into()), None);
    assert_eq!(read(" 4242\n".into()), Some((4242, me)));
    assert_eq!(read(format!("{}4242", " ".repeat(40))), None);
    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// The application's user can put anything at the pidfile path: a
  /// FIFO used to block the read (and a blocking-pool thread) for
  /// good, every run; a symlink pointed periphery at another
  /// process's pidfile. Neither is read now.
  #[test]
  fn pidfiles_are_regular_files_only() {
    let dir = crate::tests::util::temp_root("hook-pidfile-kinds");
    let fifo = dir.join("fifo.pid");
    let path =
      std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
        .unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o644) }, 0);
    let real = dir.join("real.pid");
    std::fs::write(&real, "4242").unwrap();
    let link = dir.join("link.pid");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let (fifo_, link_) = (fifo.clone(), link.clone());
    std::thread::spawn(move || {
      tx.send((
        read_pidfile(&fifo_).is_err(),
        read_pidfile(&link_).is_err(),
      ))
      .unwrap()
    });
    let (fifo_refused, link_refused) = rx
      .recv_timeout(Duration::from_secs(10))
      .expect("reading the pidfile waited on the FIFO");
    assert!(fifo_refused);
    assert!(link_refused);
    assert_eq!(read_pidfile(&real).unwrap().0, 4242);
    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// A pidfile names a process its owner may signal (or one of a
  /// user its mounts are for), never anyone else's: it used to send
  /// periphery's (root's) signal to any process in the namespace.
  #[test]
  fn pidfile_targets_must_belong_to_their_owner() {
    assert!(may_signal(&[1000], 1000, 1000));
    // Started by the owner, running setuid: the kernel lets the
    // owner signal it too.
    assert!(may_signal(&[1000], 1000, 0));
    // Written as root, then dropped to the mount's user.
    assert!(may_signal(&[0, 1000], 1000, 1000));
    assert!(!may_signal(&[1000], 0, 0));
    assert!(!may_signal(&[1000], 1001, 1001));
    assert!(!may_signal(&[], 1000, 1000));

    let me = unsafe { libc::getuid() };
    assert_eq!(
      process_uids(std::process::id() as i32).unwrap().0,
      me
    );

    // Refused: the process stays, untouched.
    let mut child = std::process::Command::new("sleep")
      .arg("30")
      .spawn()
      .unwrap();
    let pid = child.id() as i32;
    let other = Check::Owners(vec![me.wrapping_add(1)]);
    assert!(matches!(
      send(pid, libc::SIGTERM, &other).unwrap(),
      Outcome::Foreign { uid } if uid == me
    ));
    std::thread::sleep(Duration::from_millis(100));
    assert!(child.try_wait().unwrap().is_none());
    // Its owner's: signaled.
    let mine = Check::Owners(vec![me]);
    assert!(matches!(
      send(pid, libc::SIGTERM, &mine).unwrap(),
      Outcome::Sent
    ));
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));
  }

  /// A signal that went out is the run's to log, with its "done"
  /// line: here it is a debug line, and a line of the run's report.
  #[test]
  fn a_sent_signal_is_left_to_the_run_to_log() {
    let mut child = std::process::Command::new("sleep")
      .arg("30")
      .spawn()
      .unwrap();
    let action = KillAction {
      signal: parse_signal("TERM").unwrap(),
      target: KillTarget::Pid(child.id() as i32),
    };
    let output = RunOutput::new();
    let logged = crate::tests::util::Logged::start();
    action.send_all(&[], &output).unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));

    let sent = format!("sent SIGTERM to pid {}", child.id());
    assert_eq!(output.text().as_deref(), Some(sent.as_str()));
    assert!(logged.lines(tracing::Level::INFO).is_empty());
    assert!(
      logged
        .lines(tracing::Level::DEBUG)
        .contains(&format!("DEBUG [HOOK] kill: {sent}"))
    );
  }

  #[tokio::test]
  async fn signals_the_process_in_a_pidfile() {
    let dir = crate::tests::util::temp_root("hook-kill");
    let mut child = std::process::Command::new("sleep")
      .arg("30")
      .spawn()
      .unwrap();
    let pidfile = dir.join("app.pid");
    std::fs::write(&pidfile, format!("{}\n", child.id())).unwrap();

    let action = KillAction {
      signal: parse_signal("TERM").unwrap(),
      target: KillTarget::PidFile(pidfile.clone()),
    };
    action.run(&change(), &RunOutput::new()).await.unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGTERM));

    // Gone now: nothing to do, no error.
    action.run(&change(), &RunOutput::new()).await.unwrap();
    // A pid target works the same.
    let mut child = std::process::Command::new("sleep")
      .arg("30")
      .spawn()
      .unwrap();
    let action = KillAction {
      signal: parse_signal("TERM").unwrap(),
      target: KillTarget::Pid(child.id() as i32),
    };
    action.run(&change(), &RunOutput::new()).await.unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));

    // An unreadable pidfile is not a failure either.
    std::fs::write(&pidfile, "not a pid").unwrap();
    KillAction {
      signal: parse_signal("TERM").unwrap(),
      target: KillTarget::PidFile(pidfile),
    }
    .run(&change(), &RunOutput::new())
    .await
    .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
  }
}
