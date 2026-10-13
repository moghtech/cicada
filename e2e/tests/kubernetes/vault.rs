//! The cluster's secret tooling against Cicada's Vault API: nothing
//! of Cicada's runs in the cluster. Unverified so far: the login
//! alias (`auth/kubernetes/login`), KV v2 reads with mappings
//! resolved, LIST and the mounts lookup exist, the consumers' edge
//! cases around token handling do not.

use cicada_e2e::skip_unless_enabled;

/// External Secrets Operator (installed with its chart) with a
/// SecretStore of the Vault provider, `version: v2`, Kubernetes auth
/// through the login alias against `/vault/v1`: an ExternalSecret's
/// Secret holds the value (`property: value`), follows a change on
/// its refresh interval, and `dataFrom` finds by LIST.
#[test]
#[ignore]
fn external_secrets_operator() {
  skip_unless_enabled!();
  todo!(
    "helm install external-secrets, SecretStore + ExternalSecret, assert the Secret"
  )
}

/// The Secrets Store CSI driver with the Vault provider: a
/// SecretProviderClass mounting secrets as files into a pod, with the
/// same login.
#[test]
#[ignore]
fn secrets_store_csi_driver() {
  skip_unless_enabled!();
  todo!(
    "install the driver + vault provider, SecretProviderClass, a pod reading the files"
  )
}
