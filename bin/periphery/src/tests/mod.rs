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

/// The auto shutdown timer only starts once every mount reported
/// ready, so a slow first sync never eats the window the
/// consuming app gets. READY is process global (one marker per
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

  // One mount, reporting ready: wait_ready resolves (whether or
  // not the marker file itself could be written).
  ready::init(1);
  let token = ready::Token::new("test mount".to_string());
  assert!(pending(Some(Duration::ZERO)).await);
  token.ready();
  tokio::time::timeout(
    Duration::from_millis(100),
    ready::wait_ready(),
  )
  .await
  .expect("wait_ready should resolve once every mount is ready");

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
