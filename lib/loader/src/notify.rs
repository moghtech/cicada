//! Change notifications: what the background refresh found changed,
//! delivered to callbacks ([on_change]) and to subscribers
//! ([subscribe]).

use std::{
  collections::VecDeque,
  path::PathBuf,
  sync::{Arc, Condvar, LazyLock, Mutex, RwLock},
  time::{Duration, Instant},
};

use cicada_client::api::ws::MAX_MOUNT_FIELD_BYTES;
use tokio::sync::watch;
use tracing::error;

/// Loaded configuration whose contents changed on Core.
///
/// `#[non_exhaustive]`: a later release can add a field without a
/// break. Read the fields, or match with `..`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Change {
  /// The entries whose contents differ from what was loaded (or
  /// notified) before, sorted as displayed. An entry Core refused
  /// on the refresh (its grant revoked, the file or environment
  /// gone) is listed too: it left the cache, and loading it again
  /// returns Core's refusal. The list also has an environment stack
  /// if its environments do not have a secret that its `keys=`
  /// names. A load of it gives an error until the secret is back.
  pub loaded: Vec<Loaded>,
  /// What caused the refresh that found the change.
  pub trigger: Trigger,
}

impl std::fmt::Display for Change {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{:?}:", self.trigger)?;
    for loaded in &self.loaded {
      write!(f, " {loaded}")?;
    }
    Ok(())
  }
}

/// Something the application loaded through this crate.
///
/// The enum and each variant are `#[non_exhaustive]`: a later
/// release can add a kind of entry, or a field to a variant (as
/// `keys` came to [Loaded::Environments]), without a break. Match a
/// variant with `..`, and the enum with a `_` arm.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Loaded {
  /// A file, interpolated with the environments (see [crate::load]).
  #[non_exhaustive]
  File {
    /// The filesystem reference as given (name or id).
    filesystem: String,
    /// The path inside the filesystem.
    path: PathBuf,
    /// The environments it was interpolated with, in order.
    environments: Vec<String>,
  },
  /// A stack of environments (see [crate::load_env]).
  #[non_exhaustive]
  Environments {
    /// The environments, in order.
    environments: Vec<String>,
    /// The names of the secrets that `keys=` selects, in alphabetical
    /// sequence. Empty if the entry has all secrets of the
    /// environments.
    keys: Vec<String>,
  },
}

impl std::fmt::Display for Loaded {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Loaded::File {
        filesystem,
        path,
        environments,
      } => {
        write!(f, "{filesystem}/{}", path.display())?;
        if !environments.is_empty() {
          write!(f, "?env={}", environments.join("+"))?;
        }
        Ok(())
      }
      Loaded::Environments { environments, keys } => {
        write!(f, ".env?env={}", environments.join("+"))?;
        // The canonical spelling of a `cicada://` path: `+` between
        // the names, which a comma separated path list keeps whole.
        if !keys.is_empty() {
          write!(f, "&keys={}", keys.join("+"))?;
        }
        Ok(())
      }
    }
  }
}

impl Loaded {
  /// The mountpoint of the entry in the declaration to Cicada:
  /// `<filesystem>/<path>` for a file, or `.env` for a stack of
  /// environments. A stack with `keys=` has the names after it, the
  /// same as in the label of a Periphery mount: `.env (keys=A,B)`,
  /// cut to the length that Cicada takes ([keyed_mountpoint]). The
  /// device page shows the entry with this mountpoint.
  pub(crate) fn mountpoint(&self) -> String {
    match self {
      Loaded::File {
        filesystem, path, ..
      } => format!("{filesystem}/{}", path.display()),
      Loaded::Environments { keys, .. } if !keys.is_empty() => {
        keyed_mountpoint(keys)
      }
      Loaded::Environments { .. } => String::from(".env"),
    }
  }

  /// The environments of the entry, in sequence.
  pub(crate) fn environments(&self) -> &[String] {
    match self {
      Loaded::File { environments, .. }
      | Loaded::Environments { environments, .. } => environments,
    }
  }
}

/// The mountpoint of a stack with `keys=`: `.env (keys=A,B)`.
///
/// Cicada drops a declared mount whose mountpoint is longer than
/// [MAX_MOUNT_FIELD_BYTES]. Such a mount gets no change events, the
/// device page does not show it, and a declaration without it is not
/// complete, so the cache stops serving every entry. `keys=` takes
/// much more than that (1024 names of up to 1024 bytes). The names
/// are then written while the next one fits, each one whole, and the
/// end tells how many are not written: `.env (keys=A,B,… (+N))`.
/// Cicada subscribes the mount by its environments, which the cut
/// does not touch, and the `cicada://` path of the entry (the
/// [Display](std::fmt::Display) of [Loaded]) keeps every name.
fn keyed_mountpoint(keys: &[String]) -> String {
  const START: &str = ".env (keys=";
  // Each name with the byte after it: a `,`, or the `)` that ends
  // the last one. Counted without the names joined, which can be a
  // megabyte.
  let whole = START.len()
    + keys.iter().map(|name| name.len() + 1).sum::<usize>();
  if whole <= MAX_MOUNT_FIELD_BYTES {
    return format!("{START}{})", keys.join(","));
  }
  // The room for the names: the end takes the most bytes when the
  // count it tells has the most digits, which `keys.len()` has.
  let room = MAX_MOUNT_FIELD_BYTES
    .saturating_sub(format!(",… (+{}))", keys.len()).len());
  let mut mountpoint = String::from(START);
  let mut written = 0;
  for name in keys {
    let separator = usize::from(written > 0);
    if mountpoint.len() + separator + name.len() > room {
      break;
    }
    if written > 0 {
      mountpoint.push(',');
    }
    mountpoint.push_str(name);
    written += 1;
  }
  if written > 0 {
    mountpoint.push(',');
  }
  mountpoint.push_str(&format!("… (+{}))", keys.len() - written));
  mountpoint
}

/// What made the loader re-fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Trigger {
  /// Core pushed a change event for a filesystem or environment in
  /// use.
  Event,
  /// An operator sent the device a ForceSync command.
  ForceSync,
  /// The websocket link (re)connected: anything may have changed
  /// while it was down.
  Reconnect,
  /// The `CICADA_SYNC_INTERVAL` reconcile pass.
  Interval,
}

type Callback = Arc<dyn Fn(&Change) + Send + Sync>;

struct HubState {
  /// Bumped on every publish; subscribers track what they have seen.
  generation: u64,
  /// The recent changes, by generation, so a subscriber catches up
  /// on everything since it last looked.
  log: VecDeque<(u64, Arc<Change>)>,
  /// Everything loaded as of the last publish: what a subscriber
  /// that fell behind the log is told changed, rather than missing
  /// entries.
  all: Vec<Loaded>,
}

/// One per process: notifications are process wide, like the loader.
struct Hub {
  state: Mutex<HubState>,
  condvar: Condvar,
  /// The generation, for async subscribers.
  watch: watch::Sender<u64>,
  callbacks: RwLock<Vec<Callback>>,
}

/// How many changes a slow subscriber can catch up on exactly.
const LOG_CAPACITY: usize = 64;

static HUB: LazyLock<Hub> = LazyLock::new(|| Hub {
  state: Mutex::new(HubState {
    generation: 0,
    log: VecDeque::with_capacity(LOG_CAPACITY),
    all: Vec::new(),
  }),
  condvar: Condvar::new(),
  watch: watch::channel(0).0,
  callbacks: RwLock::new(Vec::new()),
});

/// Registers a callback for every [Change]. Callbacks run on a
/// background thread of the loader (never the caller's), one after
/// the other, before subscribers are notified and before an exit on
/// change (so an application can flush what it must). A callback
/// may call [crate::load] (a changed entry comes from the cache) and
/// [on_change]. A callback that panics is contained and logged; the
/// rest still run. Keep them quick: a slow callback delays the next
/// refresh. Registering one starts the background if nothing has,
/// since only it delivers changes (see the crate docs).
pub fn on_change(callback: impl Fn(&Change) + Send + Sync + 'static) {
  HUB
    .callbacks
    .write()
    .unwrap_or_else(|e| e.into_inner())
    .push(Arc::new(callback));
  crate::background::wanted();
}

/// A subscription to [Change]s from now on. Each subscriber sees
/// every change once: changes published while it was busy are
/// coalesced into the next one it takes (a subscriber that fell far
/// behind is told every loaded entry changed). Subscribing starts
/// the background if nothing has, since only it delivers changes
/// (see the crate docs).
pub fn subscribe() -> Changes {
  let generation = HUB
    .state
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .generation;
  crate::background::wanted();
  Changes {
    seen: generation,
    watch: HUB.watch.subscribe(),
  }
}

/// A subscription, see [subscribe].
pub struct Changes {
  seen: u64,
  watch: watch::Receiver<u64>,
}

impl Changes {
  /// Blocks until a change arrives, or `timeout` passes (`None`).
  /// Needs no async runtime. A timeout too large to represent waits
  /// without one.
  pub fn wait(&mut self, timeout: Duration) -> Option<Change> {
    let deadline = Instant::now().checked_add(timeout);
    let mut state =
      HUB.state.lock().unwrap_or_else(|e| e.into_inner());
    loop {
      if let Some(change) = self.take_from(&state) {
        return Some(change);
      }
      state = match deadline {
        None => {
          HUB.condvar.wait(state).unwrap_or_else(|e| e.into_inner())
        }
        Some(deadline) => {
          let now = Instant::now();
          if now >= deadline {
            return None;
          }
          HUB
            .condvar
            .wait_timeout(state, deadline - now)
            .unwrap_or_else(|e| e.into_inner())
            .0
        }
      };
    }
  }

  /// Resolves with the next change, for tasks on a tokio runtime.
  pub async fn changed(&mut self) -> Change {
    loop {
      if let Some(change) = self.try_take() {
        return change;
      }
      // The watch tracks what this receiver has seen, so a publish
      // between the check above and this wait resolves it at once
      // (the loop then takes it); one already taken resolves it
      // once more and the loop waits again.
      if self.watch.changed().await.is_err() {
        // The hub is static; its sender never drops.
        std::future::pending::<()>().await;
      }
    }
  }

  /// The changes since the last take, without waiting.
  pub fn try_take(&mut self) -> Option<Change> {
    let state = HUB.state.lock().unwrap_or_else(|e| e.into_inner());
    self.take_from(&state)
  }

  /// Everything published since `seen`, coalesced (entries deduped,
  /// in publish order; the trigger of the latest). Past what the
  /// log holds, every loaded entry.
  fn take_from(&mut self, state: &HubState) -> Option<Change> {
    if state.generation <= self.seen {
      return None;
    }
    let oldest = state.log.front().map(|(generation, _)| *generation);
    let fell_behind =
      oldest.is_none_or(|oldest| oldest > self.seen + 1);
    let trigger = state
      .log
      .back()
      .map(|(_, change)| change.trigger)
      .unwrap_or(Trigger::Event);
    let loaded = if fell_behind {
      state.all.clone()
    } else {
      let mut loaded = Vec::new();
      for (generation, change) in &state.log {
        if *generation <= self.seen {
          continue;
        }
        for entry in &change.loaded {
          if !loaded.contains(entry) {
            loaded.push(entry.clone());
          }
        }
      }
      loaded
    };
    self.seen = state.generation;
    Some(Change { loaded, trigger })
  }
}

/// Delivers a change: callbacks first (outside any lock, so a
/// callback may register another), then subscribers. `all` is every
/// entry loaded right now, for subscribers that fell behind.
pub(crate) fn publish(change: Change, all: Vec<Loaded>) {
  let callbacks = HUB
    .callbacks
    .read()
    .unwrap_or_else(|e| e.into_inner())
    .clone();
  for callback in callbacks {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      callback(&change)
    }))
    .is_err()
    {
      error!("A cicada_loader on_change callback panicked");
    }
  }
  let generation = {
    let mut state =
      HUB.state.lock().unwrap_or_else(|e| e.into_inner());
    let generation = state.generation + 1;
    state.generation = generation;
    if state.log.len() == LOG_CAPACITY {
      state.log.pop_front();
    }
    state.log.push_back((generation, Arc::new(change)));
    state.all = all;
    generation
  };
  HUB.condvar.notify_all();
  let _ = HUB.watch.send(generation);
}

#[cfg(test)]
mod tests {
  use std::sync::atomic::{AtomicUsize, Ordering};

  use super::*;

  fn file(name: &str) -> Loaded {
    Loaded::File {
      filesystem: "app".into(),
      path: PathBuf::from(name),
      environments: vec!["prod".into()],
    }
  }

  fn change(names: &[&str], trigger: Trigger) -> Change {
    Change {
      loaded: names.iter().map(|name| file(name)).collect(),
      trigger,
    }
  }

  /// Environment paths are shown as given, `+` joined like the
  /// `?env=` query they came from.
  #[test]
  fn display_keeps_environment_paths() {
    let loaded = Loaded::Environments {
      environments: vec!["app/prod".into(), "app2/prod".into()],
      keys: Vec::new(),
    };
    assert_eq!(loaded.to_string(), ".env?env=app/prod+app2/prod");
    assert_eq!(loaded.mountpoint(), ".env");
    // The names of keys=, as the canonical path spells them: `+`
    // between them. The text after the scheme is the path again,
    // as the watch example loads a changed entry.
    let loaded = Loaded::Environments {
      environments: vec!["app/prod".into()],
      keys: vec!["DB_PASSWORD".into(), "DB_USER".into()],
    };
    assert_eq!(
      loaded.to_string(),
      ".env?env=app/prod&keys=DB_PASSWORD+DB_USER"
    );
    let path = crate::CicadaPath::parse(&format!(
      "{}//{loaded}",
      crate::SCHEME
    ))
    .unwrap();
    assert_eq!(path.keys(), ["DB_PASSWORD", "DB_USER"]);
    // The mountpoint keeps the label of a Periphery mount.
    assert_eq!(
      loaded.mountpoint(),
      ".env (keys=DB_PASSWORD,DB_USER)"
    );
    let loaded = Loaded::File {
      filesystem: "app".into(),
      path: PathBuf::from("config.yaml"),
      environments: vec!["app/prod".into()],
    };
    assert_eq!(loaded.to_string(), "app/config.yaml?env=app/prod");
  }

  /// The mountpoint of a stack with a long `keys=` stays within the
  /// length that Cicada takes, so the mount is declared: the names
  /// are written while the next one fits, each one whole, and the
  /// end tells how many are not written. A mountpoint that fits is
  /// written whole, up to the last byte. The length is in bytes, as
  /// Cicada counts it. The `cicada://` path keeps every name.
  #[test]
  fn a_keyed_mountpoint_fits_what_cicada_takes() {
    let stack = |keys: &[String]| Loaded::Environments {
      environments: vec!["app/prod".into()],
      keys: keys.to_vec(),
    };
    // The most that keys= takes: 1024 names of 1024 bytes.
    let most = (0..1024)
      .map(|i| format!("{i:04}{}", "K".repeat(1020)))
      .collect::<Vec<_>>();
    let mountpoint = stack(&most).mountpoint();
    assert!(mountpoint.len() <= MAX_MOUNT_FIELD_BYTES);
    assert_eq!(
      mountpoint,
      format!(".env (keys={},… (+1021))", most[..3].join(","))
    );
    assert_eq!(
      stack(&most).to_string(),
      format!(".env?env=app/prod&keys={}", most.join("+"))
    );

    // Names that make a mountpoint of exactly MAX_MOUNT_FIELD_BYTES
    // bytes: written whole.
    let names = |last: usize| {
      ["A".repeat(1021), "B".repeat(1021), "C".repeat(1021)]
        .into_iter()
        .chain(["D".repeat(last)])
        .collect::<Vec<_>>()
    };
    let fits = names(1018);
    let mountpoint = stack(&fits).mountpoint();
    assert_eq!(mountpoint.len(), MAX_MOUNT_FIELD_BYTES);
    assert_eq!(mountpoint, format!(".env (keys={})", fits.join(",")));
    // One byte more: the last name is not written.
    let over = names(1019);
    assert_eq!(
      stack(&over).mountpoint(),
      format!(".env (keys={},… (+1))", over[..3].join(","))
    );

    // Two-byte characters: 701 characters, 1401 bytes per name. In
    // characters the three names fit, in bytes the third does not.
    let wide = ['a', 'b', 'c']
      .map(|first| format!("{first}{}", "é".repeat(700)))
      .to_vec();
    let mountpoint = stack(&wide).mountpoint();
    assert!(mountpoint.len() <= MAX_MOUNT_FIELD_BYTES);
    assert_eq!(
      mountpoint,
      format!(".env (keys={},… (+1))", wide[..2].join(","))
    );
  }

  /// One test drives the process wide hub, so publishes cannot
  /// interleave between tests.
  #[test]
  fn subscribers_coalesce_and_callbacks_are_contained() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counting = calls.clone();
    on_change(move |_| {
      counting.fetch_add(1, Ordering::SeqCst);
    });
    on_change(|_| panic!("a misbehaving callback"));
    let after = Arc::new(AtomicUsize::new(0));
    let counting = after.clone();
    on_change(move |_| {
      counting.fetch_add(1, Ordering::SeqCst);
    });
    // A callback registering a callback must not deadlock.
    let nested = Arc::new(AtomicUsize::new(0));
    let registering = nested.clone();
    on_change(move |_| {
      let counting = registering.clone();
      on_change(move |_| {
        counting.fetch_add(1, Ordering::SeqCst);
      });
    });

    let mut changes = subscribe();
    assert_eq!(changes.wait(Duration::from_millis(10)), None);

    publish(change(&["a.yaml"], Trigger::Event), Vec::new());
    publish(
      change(&["a.yaml", "b.yaml"], Trigger::ForceSync),
      Vec::new(),
    );
    // Both publishes ran every callback, the panicking one included
    // without stopping the ones after it, and the nested
    // registration took effect for the second publish.
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(after.load(Ordering::SeqCst), 2);
    assert_eq!(nested.load(Ordering::SeqCst), 1);

    // Two publishes before one take coalesce: deduped entries, the
    // latest trigger.
    let taken = changes.wait(Duration::from_millis(10)).unwrap();
    assert_eq!(taken.loaded, vec![file("a.yaml"), file("b.yaml")]);
    assert_eq!(taken.trigger, Trigger::ForceSync);
    assert_eq!(
      taken.to_string(),
      "ForceSync: app/a.yaml?env=prod app/b.yaml?env=prod"
    );
    // Taken once.
    assert_eq!(changes.try_take(), None);

    // A wait from another thread wakes on publish; the longest
    // timeout waits without a deadline.
    let waiter =
      std::thread::spawn(move || changes.wait(Duration::MAX));
    std::thread::sleep(Duration::from_millis(30));
    publish(
      Change {
        loaded: vec![Loaded::Environments {
          environments: vec!["base".into(), "prod".into()],
          keys: Vec::new(),
        }],
        trigger: Trigger::Reconnect,
      },
      Vec::new(),
    );
    let taken = waiter.join().unwrap().unwrap();
    assert_eq!(taken.to_string(), "Reconnect: .env?env=base+prod");

    // A subscriber that fell behind the log is told every loaded
    // entry changed, not a truncated list.
    let mut slow = subscribe();
    for i in 0..(LOG_CAPACITY + 5) {
      publish(
        change(&[&format!("{i}.yaml")], Trigger::Event),
        vec![file("all-1.yaml"), file("all-2.yaml")],
      );
    }
    let taken = slow.try_take().unwrap();
    assert_eq!(
      taken.loaded,
      vec![file("all-1.yaml"), file("all-2.yaml")]
    );

    // Async subscribers see the next publish.
    let rt = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap();
    rt.block_on(async {
      let mut changes = subscribe();
      let waiting =
        tokio::spawn(async move { changes.changed().await });
      tokio::time::sleep(Duration::from_millis(30)).await;
      publish(change(&["c.yaml"], Trigger::Interval), Vec::new());
      let taken =
        tokio::time::timeout(Duration::from_secs(5), waiting)
          .await
          .unwrap()
          .unwrap();
      assert_eq!(taken.loaded, vec![file("c.yaml")]);
      assert_eq!(taken.trigger, Trigger::Interval);
    });
  }

  #[test]
  fn changes_are_debuggable() {
    let taken = change(&["a.yaml"], Trigger::Event);
    assert!(format!("{taken:?}").contains("a.yaml"));
  }
}
