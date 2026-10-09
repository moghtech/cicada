//! The container healthcheck.
//!
//! The Core images are distroless (no shell, no curl), so the binary
//! probes itself: `ccore --health` sends a GET to `/version` on the
//! configured port and exits 0 when Core answers. Migrations run
//! before the listener opens, so a healthy Core is one that finished
//! starting up; the database and the providers behind it are
//! deliberately not part of the check (an outage there must not
//! make the orchestrator cycle the container).

use std::{net::IpAddr, time::Duration};

use cicada_client::entities::config::core::CoreConfig;

/// Probe the running Core at the address of `config` (see
/// [crate::config::probe_config]). Prints the reason to stderr on
/// failure so it shows up in `docker inspect`'s health log.
pub async fn probe(config: &CoreConfig) -> bool {
  let host =
    match config.bind_ip.trim_matches(['[', ']']).parse::<IpAddr>() {
      // Bound to every interface: loopback reaches it (a `[::]` bind
      // is dual stack on Linux, so 127.0.0.1 serves both families).
      Ok(ip) if ip.is_unspecified() => String::from("127.0.0.1"),
      Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
      Ok(IpAddr::V4(ip)) => ip.to_string(),
      // A hostname: reach it as configured.
      Err(_) => config.bind_ip.clone(),
    };
  let scheme = if config.ssl_enabled { "https" } else { "http" };
  let url = format!("{scheme}://{host}:{}/version", config.port);

  if config.ssl_enabled {
    // Already installed when this process also runs the server;
    // the probe is a separate process, so install it here too.
    let _ =
      rustls::crypto::aws_lc_rs::default_provider().install_default();
  }
  let client = match reqwest::Client::builder()
    .timeout(Duration::from_secs(4))
    // The probe talks to the local listener, whose certificate is
    // typically self signed or issued for the public host name.
    .danger_accept_invalid_certs(config.ssl_enabled)
    .build()
  {
    Ok(client) => client,
    Err(e) => {
      eprintln!("Failed to build the health probe client: {e}");
      return false;
    }
  };

  match client.get(&url).send().await {
    Ok(res) if res.status().is_success() => true,
    Ok(res) => {
      eprintln!("Core answered {} on {url}", res.status());
      false
    }
    Err(e) => {
      eprintln!("Core did not answer on {url}: {e}");
      false
    }
  }
}
