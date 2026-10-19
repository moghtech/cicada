//! Loads cicada paths and watches them for changes, the way an
//! embedding application would:
//!
//! ```sh
//! CICADA_CORE_ADDRESS=http://localhost:9120 \
//! CICADA_PRIVATE_KEY=file:.dev/keys/loader.key \
//! CICADA_ONBOARDING_KEY=O_..._O CICADA_DEVICE_NAME=loader-dev \
//! cargo run -p cicada_loader --example watch -- \
//!   app/config.yaml .env --env app/prod
//! ```
//!
//! Every path (a file, or the reserved `.env` for the environments)
//! is loaded with the `--env` environments and its size and hash
//! printed; a `cicada://` path (`cicada://app/config.yaml?env=app/prod`)
//! carries its own environments and is loaded as such. Then the
//! background starts (unless `CICADA_BACKGROUND` did) and each
//! change is printed as it arrives, with the reloaded hashes.

// An example links every dependency of the crate; the lint is per
// target.
#![allow(unused_crate_dependencies)]

use std::{
  hash::{Hash as _, Hasher as _},
  path::Path,
  time::Duration,
};

fn main() -> anyhow::Result<()> {
  mogh_logger::init(
    cicada_client::entities::config::logger::LogConfig::default()
      .with_app(cicada_client::entities::config::logger::LOG_APP),
  )?;

  let mut paths = Vec::new();
  let mut environments = Vec::new();
  let mut args = std::env::args().skip(1);
  while let Some(arg) = args.next() {
    if arg == "--env" {
      let envs = args.next().unwrap_or_default();
      environments.extend(
        envs
          .split(['+', ','])
          .map(str::trim)
          .filter(|env| !env.is_empty())
          .map(String::from),
      );
    } else {
      paths.push(arg);
    }
  }
  if paths.is_empty() {
    anyhow::bail!(
      "usage: watch <path>... [--env app/prod+app2/prod]  (eg. app/config.yaml .env --env app/prod, or cicada://app/config.yaml?env=app/prod)"
    );
  }

  for path in &paths {
    report(path, &environments)?;
  }

  cicada_loader::on_change(|change| {
    println!("[callback] {change}");
  });
  let mut changes = cicada_loader::subscribe();
  if !cicada_loader::background_running() {
    cicada_loader::spawn()?;
  }
  println!("watching for changes...");
  loop {
    if let Some(change) = changes.wait(Duration::from_secs(3600)) {
      println!("[change] {change}");
      // Each entry is reloaded with the environments it was loaded
      // with (a `cicada://` argument's own, not the `--env` ones).
      for loaded in &change.loaded {
        let (path, environments) = match loaded {
          cicada_loader::Loaded::File {
            filesystem,
            path,
            environments,
          } => {
            (format!("{filesystem}/{}", path.display()), environments)
          }
          cicada_loader::Loaded::Environments { environments } => {
            (String::from(".env"), environments)
          }
          _ => continue,
        };
        report(&path, environments)?;
      }
    }
  }
}

/// Loads one path and prints its size and hash (never the
/// contents: they hold secrets). A `cicada://` path names its own
/// environments; any other is a path inside Cicada, loaded with the
/// `--env` ones.
fn report(path: &str, environments: &[String]) -> anyhow::Result<()> {
  let contents = if cicada_loader::is_cicada_path(path) {
    cicada_loader::load_path(path)?
  } else {
    cicada_loader::load(Path::new(path), environments.to_vec())?
  };
  let mut hasher = std::hash::DefaultHasher::new();
  contents.hash(&mut hasher);
  println!(
    "{path}: {} bytes, hash {:016x}",
    contents.len(),
    hasher.finish()
  );
  Ok(())
}
