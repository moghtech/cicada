mod shipped_files;
pub mod util;

use super::*;

#[test]
fn the_process_is_marked_non_dumpable() {
  set_non_dumpable().unwrap();
  assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
}

#[test]
fn auto_shutdown_config_parses() {
  assert_eq!(auto_shutdown_duration("").unwrap(), None);
  assert_eq!(auto_shutdown_duration("  ").unwrap(), None);
  assert_eq!(
    auto_shutdown_duration("30s").unwrap(),
    Some(Duration::from_secs(30))
  );
  assert_eq!(
    auto_shutdown_duration("1m").unwrap(),
    Some(Duration::from_secs(60))
  );
  assert_eq!(
    auto_shutdown_duration("90").unwrap(),
    Some(Duration::from_secs(90))
  );
  assert!(auto_shutdown_duration("1x").is_err());
  assert!(auto_shutdown_duration("soon").is_err());
}

#[test]
fn shutdown_budget_follows_the_request_timeout() {
  let budget = |secs| {
    shutdown_budget(&PeripheryConfig {
      request_timeout_secs: secs,
      ..Default::default()
    })
  };
  // Floor: enough for a couple of quick requests either way.
  assert_eq!(budget(5), Duration::from_secs(15));
  assert_eq!(budget(10), Duration::from_secs(20));
  // A long request timeout must not blow the budget.
  assert_eq!(budget(60), Duration::from_secs(120));
  // One a signal meets before device::init refused it saturates.
  assert_eq!(budget(u64::MAX), Duration::MAX);
}

/// The auto shutdown timer only starts once a mount reported ready,
/// so a slow start never eats the window the consuming app gets.
/// READY is process global (one marker per
/// periphery), so this is one test.
#[tokio::test]
async fn auto_shutdown_waits_for_readiness() {
  let pending = |duration| async move {
    tokio::time::timeout(
      Duration::from_millis(100),
      auto_shutdown_after(duration),
    )
    .await
    .is_err()
  };
  // Disabled: never fires, whatever readiness does.
  assert!(pending(None).await);
  // Enabled, but no mount has reported ready yet.
  assert!(pending(Some(Duration::ZERO)).await);

  // One mount, reporting ready: both waits resolve (whether or not
  // the marker file itself could be written).
  ready::init(1);
  let token = ready::Token::new("test mount".to_string());
  assert!(pending(Some(Duration::ZERO)).await);
  token.ready();
  tokio::time::timeout(Duration::from_millis(100), async {
    ready::wait_first_ready().await;
    ready::wait_all_ready().await;
  })
  .await
  .expect("the waits should resolve once every mount is ready");

  // And the delay is counted from there.
  let start = std::time::Instant::now();
  tokio::time::timeout(
    Duration::from_secs(5),
    auto_shutdown_after(Some(Duration::from_millis(50))),
  )
  .await
  .expect("auto shutdown should fire after the delay");
  assert!(start.elapsed() >= Duration::from_millis(50));
}

/// The auto shutdown delay counts from the first mount that is ready:
/// its secrets do not stay on the host for a mount that does not get
/// ready. It starts again when every mount is ready, so the app gets
/// all of it. The line of the shutdown tells from when it counted.
#[tokio::test(start_paused = true)]
async fn auto_shutdown_counts_from_the_first_ready_mount() {
  use std::future::pending;
  const DELAY: Duration = Duration::from_secs(30);
  let at = |secs| tokio::time::sleep(Duration::from_secs(secs));
  // When it fires, and since when the delay counted.
  let fired = async |timer: &mut (
                            dyn Future<Output = &'static str> + Unpin
                          )| {
    let start = tokio::time::Instant::now();
    let since =
      tokio::time::timeout(DELAY * 100, timer).await.ok()?;
    Some((start.elapsed().as_secs(), since))
  };
  let first = "since the first mount became ready or left files after an error, and Periphery did not become healthy";
  let all = "since all mounts became ready";

  // No mount is ready, and no pass with an error left files.
  let mut timer =
    Box::pin(auto_shutdown_timer(Some(DELAY), pending(), pending()));
  assert_eq!(fired(&mut timer).await, None);
  // Disabled.
  let mut timer = Box::pin(auto_shutdown_timer(None, at(1), at(2)));
  assert_eq!(fired(&mut timer).await, None);
  // One of the mounts never gets ready.
  let mut timer =
    Box::pin(auto_shutdown_timer(Some(DELAY), at(5), pending()));
  assert_eq!(fired(&mut timer).await, Some((35, first)));
  // The last mount gets ready within the delay: all of it again.
  let mut timer =
    Box::pin(auto_shutdown_timer(Some(DELAY), at(5), at(25)));
  assert_eq!(fired(&mut timer).await, Some((55, all)));
  // Also at its end.
  let mut timer =
    Box::pin(auto_shutdown_timer(Some(DELAY), at(5), at(35)));
  assert_eq!(fired(&mut timer).await, Some((65, all)));
}
