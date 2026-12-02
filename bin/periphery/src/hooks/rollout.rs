//! The `rollout=` action: restart a Kubernetes workload the way
//! `kubectl rollout restart` does, through the cluster's API (see
//! [crate::kubernetes]). For the pods reading a mount of this
//! Periphery, a Secret it syncs or a volume on the node: a
//! Deployment, StatefulSet or DaemonSet rolls its pods, which start
//! into the new contents.

use std::time::Duration;

use anyhow::{Context as _, anyhow};
use cicada_client::reqwest::StatusCode;

use super::{HookChange, RunOutput, spec::HookParams};
use crate::kubernetes::{
  self, WorkloadKind, excerpt, valid_label, valid_name,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloutAction {
  pub kind: WorkloadKind,
  pub name: String,
  /// `namespace=`; without it, the default one (`kubernetes_namespace`,
  /// else the pod's own, see [kubernetes::default_namespace]),
  /// resolved when the hook runs.
  pub namespace: Option<String>,
  /// `timeout=` for the patch request.
  pub timeout: Duration,
}

impl RolloutAction {
  /// Parses a `rollout=` action: `<kind>/<name>`, or a bare name
  /// for a deployment. The names go into an API path, so they are
  /// held to the API's rules here.
  pub(super) fn parse(
    target: &str,
    params: &mut HookParams<'_>,
  ) -> anyhow::Result<RolloutAction> {
    let (kind, name) = match target.trim().split_once('/') {
      Some((kind, name)) => (
        WorkloadKind::parse(kind).ok_or_else(|| {
          anyhow!(
            "Invalid rollout={} | expected deployment/<name>, statefulset/<name> or daemonset/<name>",
            crate::options::shown(target)
          )
        })?,
        name.trim(),
      ),
      None => (WorkloadKind::Deployment, target.trim()),
    };
    if !valid_name(name) {
      return Err(anyhow!(
        "Invalid rollout={} | the name must be a lowercase DNS subdomain name (alphanumerics, '-' and '.')",
        crate::options::shown(target)
      ));
    }
    let namespace = params
      .one("namespace")
      .map(|namespace| {
        let namespace = namespace.trim();
        if valid_label(namespace) {
          Ok(namespace.to_string())
        } else {
          Err(anyhow!(
            "Invalid namespace={} | a namespace is a lowercase DNS label (alphanumerics and '-', at most 63 characters)",
            crate::options::shown(namespace)
          ))
        }
      })
      .transpose()?;
    Ok(RolloutAction {
      kind,
      name: name.to_string(),
      namespace,
      timeout: params
        .duration("timeout", kubernetes::DEFAULT_TIMEOUT)?,
    })
  }

  /// One line for logs and spans, eg. `rollout restart
  /// deployment/app in apps`.
  pub fn describe(&self) -> String {
    match &self.namespace {
      Some(namespace) => format!(
        "rollout restart {}/{} in {namespace}",
        self.kind, self.name
      ),
      None => format!("rollout restart {}/{}", self.kind, self.name),
    }
  }

  /// One attempt, judged like a webhook's answer (see [judge]).
  pub async fn run(
    &self,
    _change: &HookChange,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    let client = kubernetes::client()?;
    let namespace = match &self.namespace {
      Some(namespace) => namespace.clone(),
      None => client.default_namespace().map(str::to_string).context(
        "rollout: no namespace to restart in | set namespace= on the hook, or kubernetes_namespace (CICADA_KUBERNETES_NAMESPACE); a pod knows its own",
      )?,
    };
    let what = format!(
      "rollout restart {}/{} in {namespace}",
      self.kind, self.name
    );
    let (status, body) = client
      .rollout_restart(
        self.kind,
        &namespace,
        &self.name,
        self.timeout,
      )
      .await?;
    judge(&what, status, &body, output)
  }
}

/// What the API's answer means for the hook: `Ok` on success and
/// on a refusal a retry would not change (a workload that does not
/// exist, a permission the service account lacks, warned about),
/// `Err` on what may pass next time (a conflict, a rate limit, a
/// server error). The answer goes to `output`; a retried failure
/// carries it in its error instead.
fn judge(
  what: &str,
  status: StatusCode,
  body: &str,
  output: &RunOutput,
) -> anyhow::Result<()> {
  match status {
    status if status.is_success() => {
      debug!("[HOOK] {what}: {status}");
      output.push(status.to_string());
      Ok(())
    }
    StatusCode::CONFLICT
    | StatusCode::REQUEST_TIMEOUT
    | StatusCode::TOO_MANY_REQUESTS => {
      Err(anyhow!("{what}: {status} | {}", excerpt(body)))
    }
    status if status.is_client_error() || status.is_redirection() => {
      warn!(
        "[HOOK] {what}: {status}, not retrying | {}",
        excerpt(body)
      );
      output
        .push(format!("{status}, not retrying | {}", excerpt(body)));
      Ok(())
    }
    status => Err(anyhow!("{what}: {status} | {}", excerpt(body))),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Done on success and on refusals a retry would not change,
  /// retried on a conflict, a rate limit and server errors. What is
  /// done records the answer for the run's report; a retried
  /// failure carries it in its error instead.
  #[test]
  fn answers_are_judged_like_a_webhook() {
    let done = |code: u16| {
      let output = RunOutput::new();
      let done = judge(
        "test",
        StatusCode::from_u16(code).unwrap(),
        "{}",
        &output,
      )
      .is_ok();
      assert_eq!(done, output.text().is_some(), "{code}");
      done
    };
    for code in [200, 204, 302, 403, 404, 422] {
      assert!(done(code), "{code}");
    }
    for code in [408, 409, 429, 500, 503] {
      assert!(!done(code), "{code}");
    }
  }

  /// A restart the API took is the run's to log, with its "done"
  /// line: here it is a debug line. A refusal stays a warning.
  #[test]
  fn a_taken_restart_is_left_to_the_run_to_log() {
    use tracing::Level;
    let what = "rollout restart deployment/app in apps";
    let logged = crate::tests::util::Logged::start();
    judge(what, StatusCode::OK, "{}", &RunOutput::new()).unwrap();
    assert!(logged.lines(Level::INFO).is_empty());
    assert_eq!(
      logged.lines(Level::DEBUG),
      [format!("DEBUG [HOOK] {what}: 200 OK")]
    );
    judge(what, StatusCode::NOT_FOUND, "{}", &RunOutput::new())
      .unwrap();
    let lines = logged.lines(Level::INFO);
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert!(
      lines[0].starts_with(&format!(
        "WARN [HOOK] {what}: 404 Not Found, not retrying"
      )),
      "{lines:#?}"
    );
  }
}
