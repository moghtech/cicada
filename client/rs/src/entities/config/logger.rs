use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use super::sanitize_address;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogConfig {
  /// The logging level. default: info
  #[serde(default)]
  pub level: LogLevel,

  /// Controls logging to stdout / stderr
  #[serde(default)]
  pub stdio: StdioLogMode,

  /// Use tracing-subscriber's pretty logging output option.
  #[serde(default)]
  pub pretty: bool,

  /// Including information about the log location (ie the function which produced the log).
  /// Tracing refers to this as the 'target'.
  #[serde(default = "default_location")]
  pub location: bool,

  /// Logs use ansi colors for readability.
  #[serde(default = "default_ansi")]
  pub ansi: bool,

  /// Logs include timestamps. (default: true)
  #[serde(default = "default_timestamps")]
  pub timestamps: bool,

  /// Enable opentelemetry exporting
  #[serde(default)]
  pub otlp_endpoint: String,

  #[serde(default = "default_opentelemetry_service_name")]
  pub opentelemetry_service_name: String,

  #[serde(default = "default_opentelemetry_scope_name")]
  pub opentelemetry_scope_name: String,
}

fn default_opentelemetry_service_name() -> String {
  String::from("Cicada")
}

fn default_opentelemetry_scope_name() -> String {
  String::from("Cicada")
}

fn default_location() -> bool {
  false
}

fn default_ansi() -> bool {
  true
}

fn default_timestamps() -> bool {
  true
}

impl Default for LogConfig {
  fn default() -> Self {
    Self {
      level: Default::default(),
      stdio: Default::default(),
      pretty: Default::default(),
      location: default_location(),
      ansi: default_ansi(),
      timestamps: default_timestamps(),
      otlp_endpoint: Default::default(),
      opentelemetry_service_name: default_opentelemetry_service_name(
      ),
      opentelemetry_scope_name: default_opentelemetry_scope_name(),
    }
  }
}

/// The environment variables overriding the logging config, the
/// same for Core and Periphery: one per [LogConfig] field, and the
/// two switches of the startup config log. Each binary reads it
/// with a pass of its own over the environment, beside its `Env`
/// (as a `#[serde(flatten)]` field of that, envy could no longer
/// parse the booleans and the levels).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct LogEnv {
  /// Override `logging.level`
  pub cicada_logging_level: Option<LogLevel>,
  /// Override `logging.stdio`
  pub cicada_logging_stdio: Option<StdioLogMode>,
  /// Override `logging.pretty`
  pub cicada_logging_pretty: Option<bool>,
  /// Override `logging.location`
  pub cicada_logging_location: Option<bool>,
  /// Override `logging.ansi`
  pub cicada_logging_ansi: Option<bool>,
  /// Override `logging.timestamps`
  pub cicada_logging_timestamps: Option<bool>,
  /// Override `logging.otlp_endpoint`
  pub cicada_logging_otlp_endpoint: Option<String>,
  /// Override `logging.opentelemetry_service_name`
  pub cicada_logging_opentelemetry_service_name: Option<String>,
  /// Override `logging.opentelemetry_scope_name`
  pub cicada_logging_opentelemetry_scope_name: Option<String>,
  /// Override `pretty_startup_config`
  pub cicada_pretty_startup_config: Option<bool>,
  /// Override `unsafe_unsanitized_startup_config`
  pub cicada_unsafe_unsanitized_startup_config: Option<bool>,
}

impl LogEnv {
  /// The config file's `logging`, with the variables set here
  /// applied.
  pub fn logging(&self, config: LogConfig) -> LogConfig {
    LogConfig {
      level: self.cicada_logging_level.unwrap_or(config.level),
      stdio: self.cicada_logging_stdio.unwrap_or(config.stdio),
      pretty: self.cicada_logging_pretty.unwrap_or(config.pretty),
      location: self
        .cicada_logging_location
        .unwrap_or(config.location),
      ansi: self.cicada_logging_ansi.unwrap_or(config.ansi),
      timestamps: self
        .cicada_logging_timestamps
        .unwrap_or(config.timestamps),
      otlp_endpoint: self
        .cicada_logging_otlp_endpoint
        .clone()
        .unwrap_or(config.otlp_endpoint),
      opentelemetry_service_name: self
        .cicada_logging_opentelemetry_service_name
        .clone()
        .unwrap_or(config.opentelemetry_service_name),
      opentelemetry_scope_name: self
        .cicada_logging_opentelemetry_scope_name
        .clone()
        .unwrap_or(config.opentelemetry_scope_name),
    }
  }

  /// The config file's `pretty_startup_config`, with its variable
  /// applied.
  pub fn pretty_startup_config(&self, config: bool) -> bool {
    self.cicada_pretty_startup_config.unwrap_or(config)
  }

  /// The config file's `unsafe_unsanitized_startup_config`, with
  /// its variable applied.
  pub fn unsafe_unsanitized_startup_config(
    &self,
    config: bool,
  ) -> bool {
    self
      .cicada_unsafe_unsanitized_startup_config
      .unwrap_or(config)
  }
}

fn default_log_config() -> &'static LogConfig {
  static DEFAULT_LOG_CONFIG: OnceLock<LogConfig> = OnceLock::new();
  DEFAULT_LOG_CONFIG.get_or_init(Default::default)
}

impl LogConfig {
  pub fn is_default(&self) -> bool {
    self == default_log_config()
  }

  /// The config for the startup log: the OTLP collector's address
  /// without credentials (`https://user:token@otel.example.com`),
  /// as [sanitize_address] shows an address.
  pub fn sanitized(&self) -> LogConfig {
    LogConfig {
      otlp_endpoint: sanitize_address(&self.otlp_endpoint),
      ..self.clone()
    }
  }
}

#[derive(
  Debug,
  Clone,
  Copy,
  Default,
  PartialEq,
  Eq,
  Hash,
  Serialize,
  Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
  Trace,
  Debug,
  #[default]
  Info,
  Warn,
  Error,
}

impl From<LogLevel> for tracing::Level {
  fn from(value: LogLevel) -> Self {
    match value {
      LogLevel::Trace => tracing::Level::TRACE,
      LogLevel::Debug => tracing::Level::DEBUG,
      LogLevel::Info => tracing::Level::INFO,
      LogLevel::Warn => tracing::Level::WARN,
      LogLevel::Error => tracing::Level::ERROR,
    }
  }
}

impl From<tracing::Level> for LogLevel {
  fn from(value: tracing::Level) -> Self {
    match value.as_str() {
      "trace" => LogLevel::Trace,
      "debug" => LogLevel::Debug,
      "info" => LogLevel::Info,
      "warn" => LogLevel::Warn,
      "error" => LogLevel::Error,
      _ => LogLevel::Info,
    }
  }
}

#[derive(
  Debug,
  Clone,
  Copy,
  Default,
  PartialEq,
  Eq,
  Hash,
  Serialize,
  Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum StdioLogMode {
  #[default]
  Standard,
  Json,
  None,
}

#[cfg(feature = "logger")]
impl mogh_logger::LogConfig for &LogConfig {
  fn targets(&self) -> &[String] {
    use std::sync::LazyLock;
    static TARGETS: LazyLock<Vec<String>> = LazyLock::new(|| {
      [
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
      ]
      .into_iter()
      .map(str::to_string)
      .collect()
    });
    &TARGETS
  }
  fn ansi(&self) -> bool {
    self.ansi
  }
  fn level(&self) -> tracing::Level {
    self.level.into()
  }
  fn location(&self) -> bool {
    self.location
  }
  fn timestamps(&self) -> bool {
    self.timestamps
  }
  fn opentelemetry_scope_name(&self) -> String {
    self.opentelemetry_scope_name.clone()
  }
  fn opentelemetry_service_name(&self) -> String {
    self.opentelemetry_service_name.clone()
  }
  fn otlp_endpoint(&self) -> &str {
    &self.otlp_endpoint
  }
  fn pretty(&self) -> bool {
    self.pretty
  }
  fn stdio(&self) -> mogh_logger::StdioLogMode {
    match self.stdio {
      StdioLogMode::Standard => mogh_logger::StdioLogMode::Standard,
      StdioLogMode::Json => mogh_logger::StdioLogMode::Json,
      StdioLogMode::None => mogh_logger::StdioLogMode::None,
    }
  }
}
