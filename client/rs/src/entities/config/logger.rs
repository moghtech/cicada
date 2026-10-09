//! The `logging` section of Core's and Periphery's config:
//! mogh_logger's [LoggingConfig](mogh_logger::LoggingConfig) (the
//! operator's side, its fields, lowercase values and defaults), named
//! [LogConfig] here, plus [LOG_APP] (Cicada's side: the name traces
//! export under, the targets logged). Its environment variables are
//! `CICADA_LOGGING_` and the field (`CICADA_LOGGING_LEVEL`), the same
//! for Core and Periphery, read with each binary's other variables.

pub use mogh_logger::{
  LogApp, LogLevel, LoggingConfig as LogConfig, StdioLogMode,
};

use super::sanitize_address;

/// Cicada's side of the logger config, which a binary completes
/// with its own version (`LogApp { version: Some(..), ..LOG_APP }`)
/// and hands to `mogh_logger::init` with the `logging` section
/// ([LogConfig::with_app]). A blank `opentelemetry_service_name` /
/// `opentelemetry_scope_name` exports under [LogApp::name].
pub const LOG_APP: LogApp<'static> = LogApp {
  name: "Cicada",
  version: None,
  targets: LOG_TARGETS,
};

/// The module targets logged: mogh_logger drops everything else, so
/// a library whose logs an operator needs is listed here.
pub const LOG_TARGETS: &[&str] = &[
  "ccore",
  "cperiphery",
  // The device runtime (onboarding, rotation, the Core link)
  // Periphery and the loader share logs under the client.
  "cicada_client",
  "cicada_loader",
  "mogh_pki",
  "mogh_server",
  "mogh_auth_server",
  "mogh_supporter",
  // The details of a server error hidden from a client (the auth
  // and supporter routers), which are only in the log.
  "mogh_error",
  // The warning that a request's forwarding headers came from a
  // peer outside `trusted_proxies` and were ignored.
  "mogh_request_ip",
];

/// The config for the startup log: the OTLP collector's address
/// without credentials (`https://user:token@otel.example.com`), as
/// [sanitize_address] shows an address. (The type's own `Debug`
/// redacts them too.)
pub fn sanitized(config: &LogConfig) -> LogConfig {
  LogConfig {
    otlp_endpoint: sanitize_address(&config.otlp_endpoint),
    ..config.clone()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The logs of the libraries Core relies on reach the operator,
  /// the two which log since their audit releases included.
  #[test]
  fn the_libraries_which_log_are_targets() {
    for target in [
      "ccore",
      "cperiphery",
      "mogh_server",
      "mogh_auth_server",
      "mogh_error",
      "mogh_request_ip",
    ] {
      assert!(LOG_TARGETS.contains(&target), "{target}");
    }
  }

  /// Unset names export under Cicada's, a configured one as it is.
  #[test]
  fn traces_export_under_cicada_by_default() {
    use mogh_logger::LogConfig as _;
    let config = LogConfig::default();
    let app = config.with_app(LOG_APP);
    assert_eq!(app.opentelemetry_service_name(), "Cicada");
    assert_eq!(app.opentelemetry_scope_name(), "Cicada");
    let named = LogConfig {
      opentelemetry_service_name: String::from("cicada-eu"),
      ..LogConfig::default()
    };
    assert_eq!(
      named.with_app(LOG_APP).opentelemetry_service_name(),
      "cicada-eu"
    );
  }

  /// The config file spells the values lowercase, and a missing
  /// field gets its default.
  #[test]
  fn the_logging_section_parses_as_documented() {
    let config: LogConfig =
      serde_json::from_value(serde_json::json!({
        "level": "debug",
        "stdio": "json",
      }))
      .unwrap();
    assert_eq!(config.level, LogLevel::Debug);
    assert_eq!(config.stdio, StdioLogMode::Json);
    assert!(config.ansi && config.timestamps);
  }
}
