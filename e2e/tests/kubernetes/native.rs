//! Periphery and Core with the cluster: what the docs promise under
//! Mounts (Kubernetes Secret mounts, Kubernetes mounts, `rollout=`)
//! and Connect Devices (platform token onboarding, ephemeral
//! devices). Ported from the scratchpad scripts, which passed 27/27
//! and 21/21 on 2026-10-12.

use cicada_e2e::skip_unless_enabled;

/// A Periphery on the host, the cluster reached over its API:
///
/// - an environment's Secret holds the merged environment, one key
///   per secret, a nested name skipped; labeled managed-by and
///   annotated; `type: Opaque`; a fresh Secret on the first sync runs
///   no rollout;
/// - a filesystem's root files as a ConfigMap (interpolated, a
///   folder and a badly named file skipped), its `certs` folder as a
///   Secret annotated with the path;
/// - a write the service account may not do (the Role lacks `patch`)
///   is retried, not given up on, and lands once the Role is fixed
///   without a restart; the rollout hook restarts the Deployment;
/// - a later change lands within seconds and rolls again; the
///   interpolated ConfigMap follows a secret change and rolls the
///   Deployment reading it; a file edit lands in the ConfigMap;
/// - a deleted secret's key is removed, rolling again;
/// - the Secret is left in place on shutdown; a Secret that is not
///   Periphery's is refused for good, untouched, the ready marker
///   withheld.
#[test]
#[ignore]
fn secrets_configmaps_and_rollouts() {
  skip_unless_enabled!();
  todo!("port of scratchpad/e2e/k8s_run.py")
}

/// A Periphery onboarding with a service account token the cluster
/// minted, through an onboarding key bound to a trusted issuer rule:
///
/// - the bound key hands out no private key; a key bound to a rule
///   that does not exist is refused with 400;
/// - the pod reports ready, its device carries the key's groups and
///   window, is connected, and the policy's secret reached it; Core
///   logged the accepted token with its subject; the audit log records
///   CreateDevice by the onboarding key;
/// - another service account's token is refused by the rule
///   ("matches none of the rules"), no device for it;
/// - the pod gone, its device is deleted after the ten minute window
///   (the clock starts when the pod stops, see the module docs), with
///   a Delete record by Core itself; a returning pod onboards anew
///   under the same name.
#[test]
#[ignore]
fn token_onboarding_and_ephemeral_devices() {
  skip_unless_enabled!();
  todo!("port of scratchpad/e2e/k8s_onboard_run.py")
}

/// The same, with Periphery running inside the cluster as a pod from
/// the locally built image: a projected token volume with Core's
/// audience, in-cluster API discovery, the documented Role, Core
/// reached at the docker bridge address. The deployment shape the
/// docs page and a chart would ship.
#[test]
#[ignore]
fn periphery_as_a_pod() {
  skip_unless_enabled!();
  todo!(
    "build + import the image, deploy, repeat the checks above in the cluster"
  )
}
