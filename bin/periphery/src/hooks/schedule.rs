//! When a hook runs: one slot per hook, each coalescing the changes
//! reported for it into a wave with a trailing debounce, running
//! the wave once the debounce settles (or a cap elapses under
//! constant churn), never concurrently with itself, and retrying a
//! failed run with backoff unless a newer wave supersedes it. Pure
//! state, driven by the dispatcher loop with the current time.

use std::time::Duration;

use tokio::time::Instant;

use super::{HookChange, HookTrigger, MountRef};

/// A wave runs at the latest this many debounces after its first
/// change, however many changes keep arriving.
pub(crate) const MAX_WAIT_FACTOR: u32 = 5;
/// The first retry's delay; each further one doubles it.
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A debounce beyond this is a typo; keeps the instant arithmetic
/// below from ever overflowing.
pub(crate) const MAX_DEBOUNCE: Duration = Duration::from_secs(3600);

pub(super) struct SlotConfig {
  pub debounce: Duration,
  pub retries: u32,
}

pub(super) struct Scheduler {
  slots: Vec<Slot>,
}

struct Slot {
  config: SlotConfig,
  /// The wave being collected, if any.
  pending: Option<Pending>,
  state: RunState,
  /// Bumped per launch, so a completion is matched to its launch.
  generation: u64,
}

struct Pending {
  mounts: Vec<MountRef>,
  trigger: HookTrigger,
  /// When the wave runs, absent further changes.
  settle_at: Instant,
  /// When the wave runs regardless.
  deadline: Instant,
}

impl Pending {
  fn add(&mut self, mount: MountRef, trigger: HookTrigger) {
    // Mountpoint AND kind: a Kubernetes Secret and ConfigMap of
    // the same `<namespace>/<name>` share a mountpoint but are
    // distinct mounts (see `collide`).
    if !self.mounts.iter().any(|m| {
      m.mountpoint == mount.mountpoint && m.kind == mount.kind
    }) {
      self.mounts.push(mount);
    }
    self.trigger = self.trigger.merge(trigger);
  }
}

enum RunState {
  Idle,
  Running {
    generation: u64,
    attempt: u32,
    change: HookChange,
  },
  Backoff {
    retry_at: Instant,
    attempt: u32,
    change: HookChange,
  },
}

/// A run to start.
pub(super) struct Launch {
  pub hook: usize,
  pub generation: u64,
  /// 1 for the first run of a wave, then one more per retry.
  pub attempt: u32,
  pub change: HookChange,
}

/// What a completed run leads to.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Completion {
  Done,
  Retry {
    delay: Duration,
    next_attempt: u32,
    max_attempts: u32,
  },
  GaveUp {
    attempts: u32,
  },
  /// Failed, but a newer wave is pending: it covers the failed one.
  Superseded,
  /// Not the launch the slot is running (never expected).
  Stale,
}

impl Scheduler {
  pub fn new(slots: Vec<SlotConfig>) -> Scheduler {
    Scheduler {
      slots: slots
        .into_iter()
        .map(|config| Slot {
          config: SlotConfig {
            debounce: config.debounce.min(MAX_DEBOUNCE),
            retries: config.retries,
          },
          pending: None,
          state: RunState::Idle,
          generation: 0,
        })
        .collect(),
    }
  }

  /// A mount changed, for the given hooks.
  pub fn changed(
    &mut self,
    hooks: impl IntoIterator<Item = usize>,
    mount: &MountRef,
    trigger: HookTrigger,
    now: Instant,
  ) {
    for hook in hooks {
      let slot = &mut self.slots[hook];
      // A change during a backoff supersedes the retry: the failed
      // wave's mounts join the new one (keeping what triggered
      // them), which runs afresh.
      let carried =
        match std::mem::replace(&mut slot.state, RunState::Idle) {
          RunState::Backoff { change, .. } => Some(change),
          other => {
            slot.state = other;
            None
          }
        };
      let debounce = slot.config.debounce;
      let pending = slot.pending.get_or_insert_with(|| Pending {
        mounts: Vec::new(),
        trigger,
        settle_at: now + debounce,
        deadline: now + debounce.saturating_mul(MAX_WAIT_FACTOR),
      });
      if let Some(change) = carried {
        for mount in change.mounts {
          pending.add(mount, change.trigger);
        }
      }
      pending.add(mount.clone(), trigger);
      pending.settle_at = (now + debounce).min(pending.deadline);
    }
  }

  /// The next instant something becomes due, if anything is
  /// waiting.
  pub fn next_deadline(&self) -> Option<Instant> {
    self
      .slots
      .iter()
      .filter_map(|slot| match &slot.state {
        RunState::Idle => slot.pending.as_ref().map(|p| p.settle_at),
        RunState::Running { .. } => None,
        RunState::Backoff { retry_at, .. } => Some(*retry_at),
      })
      .min()
  }

  /// The runs to start now.
  pub fn due(&mut self, now: Instant) -> Vec<Launch> {
    let mut launches = Vec::new();
    for (hook, slot) in self.slots.iter_mut().enumerate() {
      match &slot.state {
        RunState::Idle => {
          let due = slot
            .pending
            .as_ref()
            .is_some_and(|pending| now >= pending.settle_at);
          if !due {
            continue;
          }
          let pending = slot.pending.take().expect("checked above");
          let change = HookChange {
            mounts: pending.mounts,
            trigger: pending.trigger,
          };
          slot.generation += 1;
          slot.state = RunState::Running {
            generation: slot.generation,
            attempt: 1,
            change: change.clone(),
          };
          launches.push(Launch {
            hook,
            generation: slot.generation,
            attempt: 1,
            change,
          });
        }
        RunState::Backoff { retry_at, .. } if now >= *retry_at => {
          let RunState::Backoff {
            attempt, change, ..
          } = std::mem::replace(&mut slot.state, RunState::Idle)
          else {
            unreachable!("matched above");
          };
          slot.generation += 1;
          slot.state = RunState::Running {
            generation: slot.generation,
            attempt: attempt + 1,
            change: change.clone(),
          };
          launches.push(Launch {
            hook,
            generation: slot.generation,
            attempt: attempt + 1,
            change,
          });
        }
        RunState::Backoff { .. } | RunState::Running { .. } => {}
      }
    }
    launches
  }

  /// A run finished.
  pub fn completed(
    &mut self,
    hook: usize,
    generation: u64,
    failed: bool,
    now: Instant,
  ) -> Completion {
    let slot = &mut self.slots[hook];
    let running = matches!(
      &slot.state,
      RunState::Running { generation: running, .. }
        if *running == generation
    );
    if !running {
      return Completion::Stale;
    }
    let RunState::Running {
      attempt, change, ..
    } = std::mem::replace(&mut slot.state, RunState::Idle)
    else {
      unreachable!("checked above");
    };
    if !failed {
      return Completion::Done;
    }
    if let Some(pending) = &mut slot.pending {
      for mount in change.mounts {
        pending.add(mount, change.trigger);
      }
      return Completion::Superseded;
    }
    let max_attempts = slot.config.retries.saturating_add(1);
    if attempt >= max_attempts {
      return Completion::GaveUp { attempts: attempt };
    }
    let delay = backoff(attempt);
    slot.state = RunState::Backoff {
      retry_at: now + delay,
      attempt,
      change,
    };
    Completion::Retry {
      delay,
      next_attempt: attempt + 1,
      max_attempts,
    }
  }

  /// Forgets every wave not yet running (shutdown). Returns how
  /// many hooks had one.
  pub fn drop_pending(&mut self) -> usize {
    let mut dropped = 0;
    for slot in &mut self.slots {
      let mut had = slot.pending.take().is_some();
      if matches!(slot.state, RunState::Backoff { .. }) {
        slot.state = RunState::Idle;
        had = true;
      }
      dropped += usize::from(had);
    }
    dropped
  }
}

/// The delay before retrying after the `attempt`th failed run. The
/// restarts that declared mounts ask for wait the same (see
/// [crate::declared::restart]): their `retries=` is documented as
/// the one of the change hooks.
pub(crate) fn backoff(attempt: u32) -> Duration {
  FIRST_BACKOFF
    .saturating_mul(1u32 << attempt.saturating_sub(1).min(16))
    .min(MAX_BACKOFF)
}

#[cfg(test)]
mod tests {
  use std::path::PathBuf;

  use cicada_client::api::ws::MountKind;

  use super::*;

  fn mount(name: &str) -> MountRef {
    MountRef {
      kind: MountKind::Tmpfs,
      name: name.to_string(),
      mountpoint: PathBuf::from(format!("/run/cicada/{name}")),
      filesystem: None,
      environments: Vec::new(),
      rw: false,
      uid: None,
    }
  }

  fn scheduler(slots: usize) -> Scheduler {
    Scheduler::new(
      (0..slots)
        .map(|_| SlotConfig {
          debounce: Duration::from_secs(1),
          retries: 3,
        })
        .collect(),
    )
  }

  fn names(launch: &Launch) -> String {
    launch.change.mount_names()
  }

  /// A wave of refills is a refill, with the time of all of them: from
  /// the first clear to the last sync. A refill with no start
  /// gives a time with no start. A sync or an event in the wave makes
  /// it a run for each target, with no time to compare.
  #[tokio::test(start_paused = true)]
  async fn refills_join_into_one_refill_of_their_full_time() {
    use std::time::SystemTime;

    use super::super::Refill;
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let at = |secs| SystemTime::UNIX_EPOCH + s(1_800_000_000 + secs);
    let refill = |since: Option<u64>, until| {
      HookTrigger::Refill(Refill {
        since: since.map(at),
        until: at(until),
      })
    };
    let wave = |triggers: Vec<HookTrigger>| {
      let mut sched = scheduler(1);
      for (i, trigger) in triggers.into_iter().enumerate() {
        sched.changed([0], &mount(&i.to_string()), trigger, t0);
      }
      sched.due(t0 + s(1)).remove(0).change.trigger
    };
    assert_eq!(
      wave(vec![refill(Some(10), 20), refill(Some(5), 15)]),
      refill(Some(5), 20)
    );
    assert_eq!(
      wave(vec![refill(Some(10), 20), refill(None, 15)]),
      refill(None, 20)
    );
    assert_eq!(
      wave(vec![refill(Some(10), 20), HookTrigger::Event]),
      HookTrigger::Event
    );
    assert_eq!(
      wave(vec![
        HookTrigger::Event,
        refill(None, 15),
        HookTrigger::Sync
      ]),
      HookTrigger::Sync
    );
    // The time contains a start after the clear, and before the end
    // of the sync. With no record, it contains each start before the
    // end.
    let window = Refill {
      since: Some(at(10)),
      until: at(20),
    };
    assert!(!window.contains(at(10)));
    assert!(window.contains(at(11)));
    assert!(!window.contains(at(20)));
    let no_start = Refill {
      since: None,
      until: at(20),
    };
    assert!(no_start.contains(SystemTime::UNIX_EPOCH));
    assert!(!no_start.contains(at(21)));
  }

  #[tokio::test(start_paused = true)]
  async fn coalesces_with_a_trailing_debounce_and_a_cap() {
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let ms = Duration::from_millis;
    let mut sched = scheduler(1);
    assert_eq!(sched.next_deadline(), None);

    sched.changed([0], &mount("a"), HookTrigger::Event, t0);
    assert_eq!(sched.next_deadline(), Some(t0 + s(1)));
    // A second change restarts the debounce; the same mount again
    // is not listed twice; a sync report outranks an event.
    sched.changed([0], &mount("b"), HookTrigger::Sync, t0 + ms(500));
    sched.changed([0], &mount("a"), HookTrigger::Event, t0 + ms(600));
    assert_eq!(sched.next_deadline(), Some(t0 + ms(1600)));
    assert!(sched.due(t0 + ms(1500)).is_empty());
    let launches = sched.due(t0 + ms(1600));
    assert_eq!(launches.len(), 1);
    assert_eq!(names(&launches[0]), "a,b");
    assert_eq!(launches[0].change.trigger, HookTrigger::Sync);
    assert_eq!(launches[0].attempt, 1);
    // Running: nothing is due, no deadline.
    assert_eq!(sched.next_deadline(), None);
    assert!(sched.due(t0 + s(10)).is_empty());
    assert_eq!(
      sched.completed(0, launches[0].generation, false, t0 + s(2)),
      Completion::Done
    );

    // Constant churn: every 500ms for ever. The cap fires the
    // wave 5 debounces after its first change.
    let start = t0 + s(10);
    let mut launched_at = None;
    for i in 0..20u32 {
      let now = start + ms(500 * u64::from(i));
      sched.changed(
        [0],
        &mount(&format!("m{i}")),
        HookTrigger::Sync,
        now,
      );
      if let Some(launch) = sched.due(now).pop() {
        launched_at = Some((now, launch));
        break;
      }
    }
    let (at, launch) =
      launched_at.expect("the cap launches the wave");
    assert_eq!(at, start + s(5));
    assert_eq!(launch.change.mounts.len(), 11);
  }

  #[tokio::test(start_paused = true)]
  async fn retries_with_backoff_then_gives_up() {
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let mut sched = scheduler(1);
    sched.changed([0], &mount("a"), HookTrigger::Sync, t0);
    let launch = sched.due(t0 + s(1)).pop().unwrap();
    assert_eq!(
      sched.completed(0, launch.generation, true, t0 + s(2)),
      Completion::Retry {
        delay: s(1),
        next_attempt: 2,
        max_attempts: 4
      }
    );
    assert_eq!(sched.next_deadline(), Some(t0 + s(3)));
    assert!(sched.due(t0 + s(2)).is_empty());
    let retry = sched.due(t0 + s(3)).pop().unwrap();
    assert_eq!(retry.attempt, 2);
    assert_eq!(names(&retry), "a");
    assert_eq!(
      sched.completed(0, retry.generation, true, t0 + s(4)),
      Completion::Retry {
        delay: s(2),
        next_attempt: 3,
        max_attempts: 4
      }
    );
    let retry = sched.due(t0 + s(6)).pop().unwrap();
    assert_eq!(retry.attempt, 3);
    assert_eq!(
      sched.completed(0, retry.generation, true, t0 + s(7)),
      Completion::Retry {
        delay: s(4),
        next_attempt: 4,
        max_attempts: 4
      }
    );
    let retry = sched.due(t0 + s(11)).pop().unwrap();
    assert_eq!(retry.attempt, 4);
    assert_eq!(
      sched.completed(0, retry.generation, true, t0 + s(12)),
      Completion::GaveUp { attempts: 4 }
    );
    assert_eq!(sched.next_deadline(), None);

    // A stale completion (an unknown generation) changes nothing.
    assert_eq!(
      sched.completed(0, 99, true, t0 + s(12)),
      Completion::Stale
    );
  }

  #[tokio::test(start_paused = true)]
  async fn a_newer_change_supersedes_a_retry_and_waits_for_a_run() {
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let mut sched = scheduler(1);
    sched.changed([0], &mount("a"), HookTrigger::Sync, t0);
    let launch = sched.due(t0 + s(1)).pop().unwrap();

    // A change while running: pending, launched after the run.
    sched.changed([0], &mount("b"), HookTrigger::Sync, t0 + s(1));
    assert!(sched.due(t0 + s(5)).is_empty());
    // The run fails: the pending wave covers it, no retry.
    assert_eq!(
      sched.completed(0, launch.generation, true, t0 + s(5)),
      Completion::Superseded
    );
    let next = sched.due(t0 + s(5)).pop().unwrap();
    assert_eq!(next.attempt, 1);
    assert_eq!(names(&next), "b,a");
    assert_eq!(
      sched.completed(0, next.generation, true, t0 + s(6)),
      Completion::Retry {
        delay: s(1),
        next_attempt: 2,
        max_attempts: 4
      }
    );

    // A change during the backoff: the retry is dropped, its
    // mounts join the new wave (which keeps their sync trigger,
    // even reported by an event), and it runs as a first attempt.
    sched.changed([0], &mount("c"), HookTrigger::Event, t0 + s(6));
    assert_eq!(sched.next_deadline(), Some(t0 + s(7)));
    let fresh = sched.due(t0 + s(7)).pop().unwrap();
    assert_eq!(fresh.attempt, 1);
    assert_eq!(names(&fresh), "b,a,c");
    assert_eq!(fresh.change.trigger, HookTrigger::Sync);
  }

  #[tokio::test(start_paused = true)]
  async fn slots_are_independent_and_shutdown_drops_pending() {
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let mut sched = scheduler(2);
    sched.changed([0, 1], &mount("a"), HookTrigger::Sync, t0);
    let launches = sched.due(t0 + s(1));
    assert_eq!(launches.len(), 2);
    // Slot 0 keeps running; slot 1 is done and takes a new wave.
    assert_eq!(
      sched.completed(1, launches[1].generation, false, t0 + s(2)),
      Completion::Done
    );
    sched.changed([0, 1], &mount("b"), HookTrigger::Sync, t0 + s(2));
    let launches = sched.due(t0 + s(3));
    assert_eq!(launches.len(), 1);
    assert_eq!(launches[0].hook, 1);
    // Slot 0's wave is pending; a failed slot 1 run backs off.
    assert_eq!(
      sched.completed(1, launches[0].generation, true, t0 + s(4)),
      Completion::Retry {
        delay: s(1),
        next_attempt: 2,
        max_attempts: 4
      }
    );
    assert_eq!(sched.drop_pending(), 2);
    assert_eq!(sched.next_deadline(), None);
    assert!(sched.due(t0 + s(60)).is_empty());
  }

  #[test]
  fn backoff_doubles_and_caps() {
    assert_eq!(backoff(1), Duration::from_secs(1));
    assert_eq!(backoff(2), Duration::from_secs(2));
    assert_eq!(backoff(3), Duration::from_secs(4));
    assert_eq!(backoff(7), Duration::from_secs(60));
    assert_eq!(backoff(100), Duration::from_secs(60));
  }
}
