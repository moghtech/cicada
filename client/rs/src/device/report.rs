//! The reports of change hook runs ([ReportHookRun]). Periphery
//! sends a report after each run of a change hook. The application
//! loader sends a report before each signal or exit of
//! `CICADA_EXIT_ON_CHANGE`. The device page shows the reports in the
//! Hook Runs section.

use mogh_error::anyhow;
use tracing::{debug, debug_span, field::Empty, warn};

use super::{Device, core_unreachable};
use crate::api::write::ReportHookRun;

impl Device {
  /// Sends the report of a change hook run to Cicada. The request
  /// goes through the websocket if it is connected, and through HTTP
  /// if it is not. The function does not send the report again
  /// after an error, because Cicada can get the first request before
  /// the error. A second request then records a second run.
  ///
  /// If the request gives an error, the function writes the error
  /// to the log and does nothing more. The log level is `debug` if
  /// the device cannot connect to Cicada, and `warn` for all other
  /// errors.
  ///
  /// The thread waits until the function gets a response or an
  /// error. Do not use the function on a thread of the tokio
  /// runtime, because a request through the websocket panics there.
  pub fn report_hook_run(&self, report: ReportHookRun) {
    let span = debug_span!(
      "CoreRequest",
      request = "ReportHookRun",
      transport = Empty
    );
    let _entered = span.enter();
    let result: anyhow::Result<()> =
      match self.link().write_connected(report) {
        Ok(sent) => {
          span.record("transport", "ws");
          sent.map(drop)
        }
        Err(report) => {
          span.record("transport", "http");
          self.request(|client| client.write(report)).map(drop)
        }
      };
    match result {
      Ok(()) => {}
      Err(e) if core_unreachable(&e) => debug!(
        "Failed to report the hook run to Cicada: Cicada is unreachable | {e:#}"
      ),
      Err(e) => {
        warn!("Failed to report the hook run to Cicada | {e:#}")
      }
    }
  }
}
