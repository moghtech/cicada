# Encryption Keys

All secret values and file contents are stored in the database **encrypted at rest**, using envelope encryption with **XChaCha20-Poly1305** or **AES-256-GCM**. Every secret, file and checkpoint gets its own data key, wrapped by a named **encryption key**. Admins manage keys in the UI, over the API, or with Terraform. You can encrypt everything under one key, or point different filesystems and environments at different keys. For example, a separate key for `prod` that only production operators initialize.

```mermaid
flowchart LR
  Mem["Core memory"] -->|holds| MK
  Disk["Core host disk"] -->|holds| MK
  KMS["External KMS"] -->|holds| MK
  MK["Encryption key"] -->|wraps| DK["Data key"]
  DK -->|encrypts| Items["Secrets / files / checkpoints"]
```

:::info
The ciphertext in the database and the encryption key material are only useful together. Database contents cannot be read without the key. The key reveals nothing without the database contents. Any attacker needs both in order to gain access to the encrypted contents. Storing the two seperately (different hosts, providers, access rules) should be preferred, so a single breach only compromises one of the two and does not reveal the encrypted contents.
:::

## Key flags

A Cicada instance holds only a single key with each of these flags at any given time. Enabling a flag on a new key disables it on the old key. The same key may hold both flags, as the [first key](#the-first-key) does.

- **Default key**: The UI auto selects this encryption key when creating new environments and filesystems. It is also used when no key is passed in the creation request.
- **App key**: The key used to encrypt the [app secrets](#app-secrets), such as users' TOTP secrets and login provider client secrets.

## Key kinds

The kind determines the source of the encryption key.

| Kind                                                | Stored                                                                                              | On Cicada Core restart                                                                                                                                              |
| --------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`Memory`](#memory-keys)                            | Core's process memory only. The key material is returned once at creation.                          | Data is not readable until an admin initializes the key (`InitializeEncryptionKey`).                                                                                |
| [`Disk`](#disk-keys)                                | A file in Core's key directory, `/config/keys` by default, or at an absolute path on the Core host. | The key loads from the local disk and data is readable immediately.                                                                                                 |
| [`Database`](#database-keys) (**development only**) | The key's own database row                                                                          | The key loads from the database and data is readable immediately                                                                                                    |
| [`External`](#external-keys)                        | An external KMS or secret store                                                                     | Depends on the key provider configuration. Most setups initialize automatically. The exception is a key provider whose credentials are encrypted with a memory key. |

## The first key

By default, Core creates a [disk key](#disk-keys) named **Local** on its first start against an empty database. This key is given both the _Default_ and the _App Key_ [flags](#key-flags), with its key file `Local.ec` generated in the key directory. An existing file there is used in place, as it is for any Disk key. The default key directory is `/config/keys` (the `keys` mount). The first key creation can be skipped with `skip_first_key_creation = true`.

```toml title="core.config.toml"
## The directory holding Disk key files.
## Must be persisted through a volume or bind mount.
key_directory = "/config/keys" # CICADA_KEY_DIRECTORY

## Start without a first key. The install then has no encryption
## key until an admin creates one. For use with Terraform.
skip_first_key_creation = false # CICADA_SKIP_FIRST_KEY_CREATION
```

## Memory keys

Cicada either generates the 32-byte key material or accepts existing material you supply. Core returns the material **once** in the creation response and stores it in its process memory only. Make sure to store it yourself in a password manager, KMS, or hardware token, since **it cannot be retrieved again**. After every Cicada restart, an admin has to **initialize the key** by providing the key material through the UI or an API call.

- **Before it is initialized**, data bound to it cannot be read or written. Devices reading affected environments or filesystems fail to receive contents.
- The key material submitted during initialization is verified against an encrypted blob stored during key creation. Invalid key material will fail to initialize.
- An admin can also **uninitialize** a key (`UninitializeEncryptionKey`), which drops it from Core's memory without a restart. Data encrypted with the key is no longer readable, just as after a restart.

## Disk keys

Disk keys load from a base64url-encoded key file. The file lives in Core's **key directory** unless a super admin names an absolute path on the Core host. An existing file is used as is. Otherwise Cicada generates a key (or takes one you supply) and writes it there, readable only by the Core process user.

```toml title="core.config.toml"
## The directory holding Disk key files.
## Must be persisted through a volume or bind mount.
key_directory = "/config/keys" # CICADA_KEY_DIRECTORY
```

```hcl
resource "cicada_encryption_key" "bootstrap" {
  name = "bootstrap"
  kind = "Disk"
  # Path is optional, it is inferred from the name: '<name>.ec'.
  # It is relative to the configured key_directory (/config/keys).
  # This key is stored at /config/keys/bootstrap.ec.
  path = "bootstrap.ec"

  # Required for rotation: the replacement is created and every
  # reference re-pointed before the old key is deleted.
  lifecycle { create_before_destroy = true }
}
```

- **Loads by itself**, with no initialization step. The key material is checked against the verification blob each time, so a swapped or corrupted file is rejected.
- **The `path` is optional.** Left out, the file is named after the key (`<name>.ec` in the key directory).
- **No two keys share a key file**, archived keys included. A key created with the name of an archived key is refused with `409`. Restore the archived key instead, or use another `path`.
- **With the key directory and the database on different systems**, a single compromised system alone is not enough to decrypt the data.
- **Changing the `path` points the key at another file.** The file must already hold this key's material, verified like a pre-existing file at creation. Otherwise the change is refused with `400`. Renaming a key does not move its file.

## Database keys

Database keys store the base64-encoded master key in the database row itself. They load automatically, with no initialization step after restarts.

:::danger
Database keys are an **unsafe development convenience, not for production**. The master key sits next to the data it encrypts, so database access means plaintext access.
:::

## External keys

**External** keys are loaded from **outside Cicada**. Multiple **Key Providers** can be configured pointing to different external KMS or secret management services to source the keys. **External keys** are then created using the provider. One provider may serve any number of encryption keys.

### Credential storage

A key provider needs to authenticate at its endpoint. It can hold either use a credential, stored encrypted in the database or read from a file, or it can log in with a workload identity. Only use the file option with an agent that delivers short lived credentials to Core.

| Storage                       | Who delivers and rotates it                                                                                                                                                                                 | What guards it                                                                                                                                                                                                                         |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Encrypted on the database** | A Cicada super admin through `credential`. Rotating it is an API call.                                                                                                                                      | The bootstrap key named in `encryption_key`. The host's key file and the database are useless alone, and the credential stays revocable while an attacker works to decrypt it. Use it for a static credentials issued by the provider. |
| **Workload identity**         | The issuing platform, through a token file such as a projected Kubernetes service account token (`jwt_path`). Used with Vault JWT login, Keystone's federated login, or the remote Cicada's token exchange. | The token lives an hour and names only this Core.                                                                                                                                                                                      |
| **Files on the Core host**    | An agent outside Cicada, such as Vault Agent or a projected Kubernetes Secret.                                                                                                                              | Nothing in Cicada. Whoever reads the host disk holds a live credential. Pick it when the agent keeps the file short-lived. A static token in a file is the weakest option.                                                             |

- A workload identity holds no credential. `credential_id` does not apply with it, and neither does a bootstrap key.
- The stored credential is write-only. Reads report only that a credential exists and which bootstrap key wraps it.
- Move the stored credential to another bootstrap key with `UpdateKeyProviderEncryptionKey` or on the provider page in the UI. Changing an existing provider's `encryption_key` in Terraform does the same.

### Bootstrap keys and chains

When credentials are stored in the database, a "bootstrap" key is required to encrypt and decrypt the credential. The bootstrap key's kind sets the posture:

| Bootstrap kind | Posture                                                                                                                                                                                                                                     |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Memory`       | **Unseal.** After every restart, the External keys on the providers it bootstraps stay unloadable until its material is submitted through **Initialize**. Nothing on the host decrypts anything on its own.                                 |
| `Disk`         | **Automatic.** Trades the unseal step for automatic startup, while still protecting against offline disk theft.                                                                                                                             |
| `Database`     | **Colocated.** The credential and its wrapping key share one database, so a database breach alone yields the KMS credential. The KMS still adds revocation, its own audit trail, and destroying the key there to shred everything under it. |
| `External`     | **Chained.** The provider sits behind another provider, for example a Vault token wrapped by a key in OVH KMS. Chains can be any depth, and each key loads the chain behind it on first use. All chains must end at a non-External key      |

:::info
A bootstrap key counts as in use when it encrypts provider credentials. It cannot be archived while any active providers reference it.
:::

### OVH KMS keys

External keys on an OvhKms provider combine the automatic loading of Disk keys with the off-host security of Memory keys. They anchor to a service key in an [OVHcloud KMS](https://www.ovhcloud.com/en/identity-security-operations/key-management-service/). At creation, the 32-byte master key is generated inside the KMS and returned both in plaintext and **wrapped** by your service key. The database stores only the wrapped blob. The plaintext key lives in Core's memory alone, loaded at creation and again on first use after each restart, when the blob is unwrapped through the KMS REST API and checked against the verification blob. There is no initialization step, and a stolen database is useless without access to your KMS.

Three authentication methods are available for OVH KMS:

```hcl
# 1. Use a service account: its client id and secret use hourly access tokens.
resource "cicada_key_provider" "ovh" {
  name           = "ovh-kms"
  kind           = "OvhKms"
  endpoint       = "https://eu-west-rbx.okms.ovh.net"     # regional KMS REST endpoint
  kms_id         = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" # okms domain id, fixed at creation
  credential_id  = var.ovh_client_id                      # the service account's OAuth2 client id
  credential     = var.ovh_client_secret                  # its client secret
  encryption_key = cicada_encryption_key.bootstrap.id     # the bootstrap key the credential is encrypted under
  # auth_endpoint = "https://ca.ovh.com/auth/oauth2/token" # the token endpoint; default: the EU region's
}

# 2. Use an mTLS access certificate issued by the KMS, with its private key (PEM).
resource "cicada_key_provider" "ovh_mtls" {
  name            = "ovh-kms-mtls"
  kind            = "OvhKms"
  endpoint        = "https://eu-west-rbx.okms.ovh.net"
  kms_id          = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
  certificate     = file("kms-access.crt")
  certificate_key = file("kms-access.key")
  encryption_key  = cicada_encryption_key.bootstrap.id
  # Or files on the Core host, a super admin's to set:
  # certificate_path     = "/run/secrets/kms-access.crt"
  # certificate_key_path = "/run/secrets/kms-access.key"
}

# 3. Use a bearer token an agent renews in a file on the Core host.
resource "cicada_key_provider" "ovh_token" {
  name       = "ovh-kms-token"
  kind       = "OvhKms"
  endpoint   = "https://eu-west-rbx.okms.ovh.net"
  kms_id     = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
  token_path = "/run/secrets/ovh-kms-token" # super admin; or credential = var.ovh_kms_token with encryption_key
}

# Create an encryption key using the provider
resource "cicada_encryption_key" "ovh" {
  name               = "prod"
  key_provider       = cicada_key_provider.ovh.id
  key_id             = "7c6b5a49-3827-4605-b4e3-d2c1b0a99887" # the service key wrapping the master key
  keep_generated_key = true                                   # keep the disaster-recovery copy in the state as generated_key (sensitive)
  lifecycle { create_before_destroy = true }
}
```

:::warning
`keep_generated_key` puts the master key in the Terraform state, so [protect it accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data). Without it, a key Terraform creates has no backup.
:::

| Setting                     | Attribute                                      | Meaning                                                                                                                                                                                                                                                                                                                                                                                                       |
| --------------------------- | ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Endpoint                    | `endpoint`                                     | The regional KMS REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`.                                                                                                                                                                                                                                                                                                                                       |
| KMS ID                      | `kms_id`                                       | The KMS (okms) domain id (UUID). Fixed at creation, since the wrapped keys are bound to the domain.                                                                                                                                                                                                                                                                                                           |
| Service account             | `credential_id`, `credential`, `auth_endpoint` | The OAuth2 client id of an [OVHcloud service account](https://docs.ovhcloud.com/en/guides/account-and-service-management/account-information/authenticate-api-with-service-account) and its client secret as the credential. Core exchanges them at `auth_endpoint` for access tokens that last an hour. `auth_endpoint` is optional and defaults to the EU region's `https://www.ovh.com/auth/oauth2/token`. |
| Access certificate          | `certificate`, `certificate_key`               | A KMS [access certificate](https://docs.ovhcloud.com/en/guides/manage-and-operate/kms/okms-authentication-methods) and its private key, both PEM, for mTLS. One PEM may hold both.                                                                                                                                                                                                                            |
| Bearer token                | `credential`                                   | A Personal Access Token, or a service account access token an agent obtains for you.                                                                                                                                                                                                                                                                                                                          |
| Service Key ID (on the key) | `key_id`                                       | The id (UUID) of the service key that wraps the master key. It is a symmetric (AES 256) key with the **wrapKey / unwrapKey** operations enabled. Several keys on one provider may use different service keys.                                                                                                                                                                                                 |

- Each credential is stored encrypted on the database under the `encryption_key`, or may also be read from files on the Core host: `token_path` for the client secret or bearer token, `certificate_path` and `certificate_key_path` for the certificate and its key.
- The identity behind the credential needs an [IAM policy](https://docs.ovhcloud.com/en/guides/account-and-service-management/account-information/iam-policy-ui) on the KMS domain granting two actions. Cicada calls exactly two endpoints on the KMS. `datakey` generates the wrapped master key, and `datakey/decrypt` unwraps it.

```json
{
  "name": "cicada-okms",
  "identities": ["<identity_urn>"],
  "resources": [{ "urn": "<okms_urn>" }],
  "action": [
    "okms:apikms:serviceKey/dataKey/create",
    "okms:apikms:serviceKey/dataKey/decrypt"
  ]
}
```

- **Save the key creation response as a backup.** The response of `CreateEncryptionKey` carries the raw 32-byte master key, base64url encoded, in its `key` field. This is the only time Cicada hands it out. It is your disaster-recovery backup for the day the KMS, or your access to it, goes away. Terraform keeps it in the state as the sensitive `generated_key` when the `cicada_encryption_key` sets `keep_generated_key = true`.
- **One KMS round trip per key per Core process**, so read and write performance matches the other kinds. Keys load at startup, so an unreachable KMS or bad credentials show in the startup logs. A key that fails shows _Uninitialized_ and retries on first use.
- **Uninitialize** drops the cached key, forcing a fresh unwrap and permission check on the next use. Revoking the credential or service key prevents loading on the next restart or uninitialize. A running Core keeps its cached copy until then.

:::warning
Deleting or deactivating the service key in the OVHcloud KMS makes the wrapped master key permanently unrecoverable. Every Cicada key wrapped by it dies with it, once the cached copy drops. Treat the KMS service key's lifecycle as part of your [backup plan](./setup/backup.md).
:::

### OpenStack Key Manager (Barbican) keys

External keys on a Barbican provider store the master key as a secret in an [OpenStack Key Manager](https://docs.openstack.org/barbican/latest/). No key material touches Cicada's database, which holds only the secret ref. On first use after each restart, the key is fetched through the Key Manager REST API, checked against the verification blob and cached in memory. There is no initialization step, and a stolen database is useless without access to your OpenStack project.

Two logins fit Barbican. An application credential is the usual choice, a static id and secret stored in Cicada. Keystone's federated login takes the pod's projected service account token instead, on a cloud whose Keystone trusts the cluster as an identity provider.

```hcl
# An application credential: its id and secret, stored on the database.
resource "cicada_key_provider" "barbican" {
  name           = "openstack-kms"
  kind           = "Barbican"
  endpoint       = "https://keymanager.example.com:9311"  # Key Manager
  auth_endpoint  = "https://keystone.example.com:5000"    # Keystone
  credential_id  = "3a2b1c0d-9e8f-4765-b4a3-c2d1e0f9a8b7" # application credential id
  credential     = var.openstack_app_credential_secret    # or token_path = "/run/secrets/..." (super admin)
  encryption_key = cicada_encryption_key.bootstrap.id
}

# A workload identity: the projected service account token, presented to
# Keystone's federated login and scoped to the project.
resource "cicada_key_provider" "barbican_federated" {
  name                = "openstack-kms-federated"
  kind                = "Barbican"
  endpoint            = "https://keymanager.example.com:9311"
  auth_endpoint       = "https://keystone.example.com:5000"
  jwt_path            = "/var/run/secrets/tokens/keystone"     # super admin
  federation_idp      = "k8s"                                  # the identity provider registered in Keystone
  federation_protocol = "openid"                               # the default
  project_id          = "c1d2e3f4-5a6b-4c7d-8e9f-0a1b2c3d4e5f" # the project the token is scoped to
}

resource "cicada_encryption_key" "barbican" {
  name         = "prod"
  key_provider = cicada_key_provider.barbican.id # no key settings beyond the provider
  lifecycle { create_before_destroy = true }
}
```

| Setting                       | Attribute                                             | Meaning                                                                                                                                                                                                                                                                                                                   |
| ----------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Key Manager Endpoint          | `endpoint`                                            | The Key Manager address, eg. `https://keymanager.example.com:9311`.                                                                                                                                                                                                                                                       |
| Keystone Auth Endpoint        | `auth_endpoint`                                       | The identity endpoint used to authenticate, eg. `https://keystone.example.com:5000`.                                                                                                                                                                                                                                      |
| Application Credential ID     | `credential_id`                                       | The id (UUID) of a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) with access to the Key Manager. Not used with a workload identity.                                                                                                                     |
| Application credential secret | `credential` or `token_path`                          | Inline (encrypted under the bootstrap key) or a file on the Core host.                                                                                                                                                                                                                                                    |
| Workload identity             | `jwt_path`                                            | Optional. A token file on the Core host, such as a projected Kubernetes service account token, presented to Keystone's [federated login](https://docs.openstack.org/keystone/latest/admin/federation/configure_federation.html). The provider then holds no application credential. Setting the path takes a super admin. |
| Federation                    | `federation_idp`, `federation_protocol`, `project_id` | With `jwt_path`. The identity provider and protocol ids of the federated login, and the project the Keystone token is scoped to. `federation_protocol` defaults to `openid`.                                                                                                                                              |

- An External key on it needs no configuration beyond the provider. The secret is created in the Key Manager under the key's name, and only its ref is stored.
- Unlike on OVH KMS, you may supply a pre-existing `key` at creation, since Barbican stores whatever Cicada gives it.
- Either way the create response returns the raw key **once**. Save it as a disaster-recovery backup for **Initialize**, following the steps under [OVH KMS keys](#ovh-kms-keys), in case Key Manager access is lost. Creating the key stores the secret immediately, proving the config works before anything is encrypted under it.
- Startup loading, _Uninitialized_ handling, Initialize / Uninitialize, archiving and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the secret in the Key Manager (or losing the OpenStack project holding it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada never touches the Barbican secret, so clean it up in OpenStack when the key is permanently deleted.
:::

### Vault / OpenBao keys

External keys on a Vault provider store the master key as a KV version 2 secret in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) (identical API). No key material touches Cicada's database, which holds only the KV location. On first use after each restart, the key is fetched through the Vault REST API, checked against the verification blob and cached in memory. There is no initialization step, and a stolen database is useless without access to your Vault.

Three logins fit Vault. A workload identity stores nothing: the pod's projected service account token logs in through the Kubernetes auth method as a role bound to the service account. AppRole stores the role's secret id in Cicada. A token works for a static token stored in Cicada, or for a short lived one that Vault Agent renews in a file on the Core host.

```hcl
# A workload identity: the projected service account token, logged in
# at the Kubernetes auth mount as a role bound to the service account.
resource "cicada_key_provider" "vault" {
  name     = "vault-kms"
  kind     = "Vault" # or OpenBao, identical API
  endpoint = "https://vault.example.com:8200"
  jwt_path = "/var/run/secrets/tokens/vault" # super admin
  role     = "cicada"                        # the Vault role
  # auth_mount = "auth/kubernetes"           # the default; auth/jwt takes the same login
}

# AppRole: the role id with its secret id, stored on the database.
resource "cicada_key_provider" "vault_approle" {
  name           = "vault-kms-approle"
  kind           = "Vault"
  endpoint       = "https://vault.example.com:8200"
  credential_id  = var.vault_role_id
  credential     = var.vault_secret_id
  encryption_key = cicada_encryption_key.bootstrap.id
}

# A token Vault Agent renews in a file on the Core host.
resource "cicada_key_provider" "vault_token" {
  name       = "vault-kms-token"
  kind       = "Vault"
  endpoint   = "https://vault.example.com:8200"
  token_path = "/run/secrets/vault-token" # super admin; or credential = var.vault_token with encryption_key
}

resource "cicada_encryption_key" "vault" {
  name         = "prod"
  key_provider = cicada_key_provider.vault.id # implies kind = "External"
  # The KV v2 location holding the key: loaded when a secret with a
  # `key` field already exists there (super admin), written
  # otherwise. Fixed at creation and never read back; changing
  # `path` replaces the key.
  path = "secret/cicada/master-key"
  lifecycle { create_before_destroy = true }
}
```

| Setting              | Attribute                    | Meaning                                                                                                                                                                                                                                                                                                                                                                                  |
| -------------------- | ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Vault Address        | `endpoint`                   | The server address, eg. `https://vault.example.com:8200`.                                                                                                                                                                                                                                                                                                                                |
| Vault token          | `credential` or `token_path` | Permitted to read the keys' KV locations, and to write them at key creation. Inline (encrypted under the bootstrap key) or a file on the Core host.                                                                                                                                                                                                                                      |
| AppRole Role ID      | `credential_id`              | Optional. Set it to authenticate via [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) instead of a static token. The credential then holds the **secret id**.                                                                                                                                                                                                          |
| Namespace            | `namespace`                  | Optional. The Vault namespace the provider works in, sent as `X-Vault-Namespace` with every request, the AppRole login included. Use `admin` on HCP Vault Dedicated, or a nested one like `admin/team-a`. Unset means the root namespace.                                                                                                                                                |
| KV Mount             | `kv_mount`                   | Optional. The path the KV v2 secrets engine is mounted at, for a nested mount such as `teams/a`. Each key's `path` is then the location under it. Unset, the first segment of a key's `path` names the mount.                                                                                                                                                                            |
| Auth Mount           | `auth_mount`                 | Optional. The path the auth method is mounted at, `auth/` included, for the AppRole login or the JWT login. Core logs in at `{auth_mount}/login`. Unset means `auth/approle` for AppRole and `auth/kubernetes` for a JWT.                                                                                                                                                                |
| Workload identity    | `jwt_path`                   | Optional. A token file on the Core host, such as a projected Kubernetes service account token. Core logs in with it at the auth mount through the [Kubernetes](https://developer.hashicorp.com/vault/docs/auth/kubernetes) or [JWT](https://developer.hashicorp.com/vault/docs/auth/jwt) auth method, as `role`. The provider then holds no token. Setting the path takes a super admin. |
| Role                 | `role`                       | With `jwt_path`. The name of the role the JWT login uses.                                                                                                                                                                                                                                                                                                                                |
| KV Path (on the key) | `path`                       | The KV v2 location to hold the key, as `mount/sub/path`, eg. `secret/cicada/master-key`. With a KV Mount it is the location under it (`cicada/master-key`). It is not a host path, so any admin may create a Vault key on a new location.                                                                                                                                                |

- Like Disk key files, an existing secret at the location is the source of truth. A secret with a `key` field there is loaded and checked against any supplied key. Otherwise the generated or supplied key is written there.
- **Adopting a location's key takes a super admin.** An admin gets `403` before any key material is returned. The create answers with the material of a key that already exists, perhaps another key's.
- Nothing is ever written over. A secret without a `key` field, or one whose current version is deleted or destroyed, is refused with `409`. Pick another `path`.
- Either way the create response returns the raw key **once**. Save it as a disaster-recovery backup for **Initialize**, following the steps under [OVH KMS keys](#ovh-kms-keys), in case Vault access is lost. Creating the key reads or stores the secret immediately, proving the config works before anything is encrypted under it.
- Startup loading, _Uninitialized_ handling, Initialize / Uninitialize, archiving and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).
- The namespace and mounts are part of the provider's connection. While keys live on it, changing one takes a super admin, like the endpoint. A key's stored `path` is not rewritten, so a new namespace or KV Mount reads every key of the provider there. Move the secrets in Vault first.

:::warning
Deleting the KV secret (or the token losing read access to it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada never touches the Vault secret, so clean it up in Vault when the key is permanently deleted.
:::

<details>
<summary>Two creates racing for one location, and namespace / mount syntax</summary>

- The write is create-only (KV v2 check-and-set). Of two creates racing for one location, the second loads the first's key. That is an adoption, so a super admin's.
- The namespace and mounts follow the [secret providers'](./environments.md#vault--openbao-secrets) rules. No surrounding slashes or whitespace, `400` otherwise. An empty string clears one on an update.

</details>

### Cicada keys

External keys on a Cicada provider anchor to an encryption key on **another Cicada Core**, which acts as the KMS through its [WrapKey / UnwrapKey API](#cicada-as-a-kms). At creation, the master key is wrapped by that remote key, and Cicada stores only the wrapped blob, as on OVH KMS. On first use after each restart, the blob is unwrapped at the remote Core, checked against the verification blob and cached in memory. There is no initialization step, and a stolen database is useless without access to the remote Core.

```mermaid
sequenceDiagram
  participant L as This Core
  participant R as Remote Core
  Note over R: a key holding the kms flag
  Note over L: CreateEncryptionKey on a Cicada provider
  L->>R: WrapKey (master key, context)
  R-->>L: wrapped blob, the only thing stored here
  Note over L: each load after a restart
  L->>R: UnwrapKey (blob, context)
  R-->>L: master key, verified and cached
  Note over R: every call lands in the audit trail
```

```hcl
# On the REMOTE Core: a dedicated key flagged for the WrapKey / UnwrapKey api.
resource "cicada_encryption_key" "kek" {
  name = "kek"
  kind = "Disk"
  kms  = true # super admin to change; any enabled remote user may call the api naming it
  lifecycle { create_before_destroy = true }
}

# On THIS Core: connect to the remote as one of its users, with a workload
# identity (a trusted issuer rule on the remote names the user) ...
resource "cicada_key_provider" "upstream" {
  name     = "upstream-kms"
  kind     = "Cicada"
  endpoint = "https://cicada-upstream.example.com"
  jwt_path = "/var/run/secrets/tokens/cicada" # super admin
}

# ... or with an API key of that user ...
resource "cicada_key_provider" "upstream_api_key" {
  name           = "upstream-kms-api-key"
  kind           = "Cicada"
  endpoint       = "https://cicada-upstream.example.com"
  credential_id  = var.upstream_api_key    # K_..._K
  credential     = var.upstream_api_secret # S_..._S
  encryption_key = cicada_encryption_key.bootstrap.id
}

# ... or with one of its signing keys, which never leaves this Core.
resource "cicada_key_provider" "upstream_signing" {
  name           = "upstream-kms-signing"
  kind           = "Cicada"
  endpoint       = "https://cicada-upstream.example.com"
  credential     = var.upstream_signing_key # the signing key's private key, no credential_id
  encryption_key = cicada_encryption_key.bootstrap.id
}

# ... and wrap External keys under the remote key named by key_id.
resource "cicada_encryption_key" "wrapped" {
  name         = "prod"
  kind         = "External"
  key_provider = cicada_key_provider.upstream.id
  key_id       = "kek" # the remote key, by id or name; no `path`
  lifecycle { create_before_destroy = true }
}
```

| Setting                            | Attribute                                                                                                                            | Meaning                                                                                                                                                                                                                                                                        |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Cicada Core Address                | `endpoint`                                                                                                                           | The remote Core's base URL, eg. `https://cicada.example.com`. `http://` is allowed, but mind the warning below. It must be another Core, since an address reaching this Core itself is refused with `400`.                                                                     |
| Auth, **API Key** mode             | `credential_id` = an API key (`K_…_K`) of the remote user; the credential is its secret (`S_…_S`)                                    | Exchanged at the remote for short-lived API tokens.                                                                                                                                                                                                                            |
| Auth, **Signing Key** mode         | `credential_id` empty; the credential is the private key of one of the remote user's [signing keys](./ecosystem/api.md#signing-keys) | The private key never leaves this Core. Both modes are the ones every [Cicada provider](./environments.md#cicada-secrets) has.                                                                                                                                                 |
| Auth, **Workload Identity** mode   | `jwt_path` set, `credential_id` empty, no credential                                                                                 | The token file is exchanged at the remote's `/auth/token` for a short-lived Cicada token. A [trusted issuer](./setup/authentication.mdx#trusted-issuers) rule on the remote names the workload user. Setting the path takes a super admin.                                     |
| API Secret or Signing Key          | `credential` or `token_path`                                                                                                         | Inline (encrypted under the bootstrap key) or a file on the Core host, like the other kinds' credentials. `auth_endpoint`, `kms_id` and the certificate fields do not apply.                                                                                                   |
| Remote Encryption Key (on the key) | `key_id`                                                                                                                             | The encryption key on the remote Core, by id or name, whose WrapKey wraps the master key. It must hold the [`kms` flag](#cicada-as-a-kms) there. `path` does not apply. Prefer the id. A name re-resolves at every load, so a rename on the remote could silently retarget it. |

:::warning
Prefer `https://`. Over plain `http://` the **key material crosses the network unencrypted on every wrap and unwrap**. A signing key does not change that. It keeps the credential off the wire, but here the payload itself is what is sensitive. Core logs a warning for a Cicada key provider on `http://`, and the UI shows one.
:::

- **A dedicated remote user.** The provider acts on the remote as one of that Core's users. Give it a user with a key per consuming Core and a [source IP whitelist](./access-control.md#source-ip-whitelists), as for any [remote Cicada identity](./access-control.md#remote-cicada-identities). The user needs **no policy grants**, since the remote key's `kms` flag is what opens its wrap / unwrap API. The credential is checked against its mode before anything is sent. Signing key mode's host, clock and proxy notes are the [secret provider's](./environments.md#cicada-secrets).
- **A pre-existing key round-trips exactly**, since the remote wraps whatever this Core sends. Either way the create response returns the raw key **once**. Save it as a disaster-recovery backup for **Initialize**, following the steps under [OVH KMS keys](#ovh-kms-keys), in case the remote Core (or your access to it) goes away. Creating the key wraps it immediately, proving the config and credentials work before anything is encrypted under it.
- **The remote sees each load.** Every wrap and unwrap lands in the remote's [audit trail](./audit-logs.md) against its key. Startup loading, _Uninitialized_ handling, Initialize / Uninitialize, archiving and restore behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the wrapping key on the remote Core, or unsetting its `kms` flag there, makes this key unloadable. Without the backed up create-response key it is unrecoverable. Archiving the remote key only pauses wrap and unwrap (`409`) until it is restored. Archiving or deleting the key here never touches the remote one. Treat the remote key's lifecycle as part of your [backup story](./setup/backup.md).
:::

<details>
<summary>Moving to another provider, chained Cores and loops</summary>

- **Moving providers.** The blob only unwraps at the remote key that wrapped it. The key can therefore move to another Cicada provider only when that provider reaches the **same remote Core**, say as another user or through another address.
- **Chains and loops.** Cores can chain, with the remote key being External on a third Core in turn. A wrap or unwrap that comes back to a Core it passed through, or crosses more than 8 Cores, is refused like a [secret mapping loop](./environments.md#cicada-secrets). Cores keying each other in a cycle fail fast instead of recursing.

</details>

### Verifying, updating and deleting a provider

Creating a Vault, Barbican or Cicada provider verifies the credential first. **Test Provider** (`TestKeyProvider`) re-checks it at any time. For OVH KMS the test unwraps one of the provider's keys, so it needs a key. Provider changes apply the next time a key loads. Keys already cached keep working until Core restarts or they are **uninitialized**.

- Changing the `endpoint` (or a Barbican provider's `auth_endpoint`, or a Cicada provider's `credential_id`) needs the credential again in the same update. Core never sends a stored credential to a new endpoint. See [Changing a provider's endpoint](./access-control.md#changing-a-providers-endpoint). A provider on a workload identity needs its `jwt_path` again, which only a super admin sends.
- Once an encryption key lives on a provider (archived ones included), changing its connection or credential takes a super admin. An admin gets `403`. This covers the `endpoint`, a Barbican provider's `auth_endpoint`, the `credential_id`, the inline credential and certificate parts, and the credential file paths. Every load of those keys goes through the endpoint, which is handed their location on the KMS (or their wrapped material), so a provider pointed elsewhere could capture them. Renaming the provider and moving its stored credential to another bootstrap key stay open to any admin.
- Moving a key to another provider (`provider` on `UpdateEncryptionKey`) takes a super admin for the same reason.
- A provider that the app key loads through takes a super admin for every change but a rename. The same goes for a provider that another key [guarding the login providers' client secrets](#app-secrets) loads through.
- Deleting a provider is refused while any _active_ encryption key lives on it, so delete the keys first. Deleting moves it to the [archive](./checkpoints.md#archive), from which it can be restored or permanently deleted.

<details>
<summary>Partial updates, concurrent edits, and archived keys on a provider</summary>

`UpdateKeyProvider` changes only the fields it sends.

- A new `credential` switches the provider to database storage, under `encryption_key` when given, else its current bootstrap key. A file path set by a super admin switches it to files, and a `jwt_path` to the workload identity, clearing the stored credential, the file paths and `credential_id`.
- An empty string clears a credential file path or one part of the stored credential. An OvhKms provider can drop its token and keep its certificate (or the other way round), or drop a separate private key file once the certificate PEM holds the key. Any admin may clear a path.
- What remains must still hold a credential for the kind, or a workload identity. OvhKms needs a token or a certificate, Barbican and Vault a token, and Cicada the API secret or signing key. A workload identity needs its companions, the Vault `role` or Barbican's `federation_idp` and `project_id`. A certificate key path also needs its certificate path. Breaking either rule is `400`, also when two concurrent updates break it together.
- An update keeping a stored credential part is refused with `409` when the stored credential changed after the update read it. A concurrent credential change is therefore never silently reverted. Retry it.
- With the endpoint moving, send the credential inline. For OvhKms that means a complete credential on its own, the token or a `certificate` with its private key. Add a bootstrap `encryption_key` when the provider was on files. The OvhKms parts sent then replace the stored credential, so a token sent alone drops a stored certificate. Or, as a super admin, send every stored path (`token_path`, `certificate_path`, `certificate_key_path`) again or clear it with an empty string. A path left out would still be read and sent to the new endpoint. Anything else is `400`, without naming the missing path.
- An OvhKms update that sends the `endpoint` while keeping a stored part is refused with `409` when a concurrent update moved the endpoint after it read the provider. The kept part would otherwise reach an endpoint it was never entered for. Retry it.
- A Cicada provider's `credential_id` chooses its auth mode, so any change to it needs the credential again. Every update changing its endpoint, credential or `credential_id` is verified against the remote before it is stored, as for [Cicada secret providers](./environments.md#cicada-secrets). Sending the stored endpoint or `credential_id` back (compared trimmed) is no change.

Archived keys keep referencing their provider. They cannot be restored while it is archived, and it cannot be permanently deleted until they are purged.

</details>

## Cicada as a KMS

This is the other side of a [Cicada key](#cicada-keys). Any Core serves as a KMS with an encryption key holding the **`kms` flag**, wrapping other Cores' master keys so only wrapped blobs rest on them. A **super admin** sets the flag (`kms` on `CreateEncryptionKey` / `UpdateEncryptionKey`). Unsetting it is a super admin's move too, since it cuts off every Core wrapped under the key, whose keys then stop loading. The same goes for uninitializing, archiving and permanently deleting a flagged key, with `403` for an admin. Any number of keys can hold the flag. Nothing on this Core lists what rests under one, since the [audit trail](./audit-logs.md) is where its use shows. Unset it as deliberately as you set it.

```bash
# WrapKey: plaintext is standard base64 decoding to 1 to 512 bytes (key
# material, not bulk data); context is optional, at most 256 bytes.
curl -X POST https://cicada.example.com/read/WrapKey \
  -H "X-Api-Key: $CICADA_API_KEY" -H "X-Api-Secret: $CICADA_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "key": "kek", "plaintext": "<base64 key material>", "context": "core-b/prod" }'
# => { "blob": "ck1:..." }   an opaque string of at most 8 KiB; the caller keeps it

# UnwrapKey: the same key and the same context, byte for byte.
curl -X POST https://cicada.example.com/read/UnwrapKey \
  -H "X-Api-Key: $CICADA_API_KEY" -H "X-Api-Secret: $CICADA_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "key": "kek", "blob": "ck1:...", "context": "core-b/prod" }'
# => { "plaintext": "<base64 key material>" }
```

**The flag is the whole grant.** Any enabled user may call both [read requests](./ecosystem/api.md#other-requests-worth-knowing) against a flagged key, with `key` taking the id or the name. Policies play no part. Every call is recorded in the [audit trail](./audit-logs.md) against the key, refused ones included, by id or by name exactly as the request referenced it. The plaintext is never stored here. The blob is the caller's to keep, and only the same context unwraps it.

| Request                      | Answer                                                                                                                                                                                 |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Key without the `kms` flag   | `403`                                                                                                                                                                                  |
| Key awaiting initialization  | `409`                                                                                                                                                                                  |
| Archived key, by id          | `409`. The flag survives the archive, unlike _Default_ and _App Key_. Wrap and unwrap resume on restore, so archiving pauses the Cores wrapped under the key without cutting them off. |
| Archived key, by name        | `404`, since names address active keys                                                                                                                                                 |
| Oversized or malformed input | `400`, naming the field or limit                                                                                                                                                       |
| A blob that does not unwrap  | `400` ("wrong key, blob or context", deliberately no more specific)                                                                                                                    |

:::tip
Dedicate a key to the purpose. Serving other Cores from the [app key](#app-secrets) or a key your own data rests under ties their fate together. A dedicated key can be archived, rotated or retired on its own terms. As with the other Cicada provider kinds, give each consuming Core a [remote user of its own](./access-control.md#remote-cicada-identities) with an API key or signing key and a [source IP whitelist](./access-control.md#source-ip-whitelists). One Core can then be rotated or cut off without touching another, and the audit trail says which Core wrapped what.
:::

## App secrets

**App secrets** are the secrets a login reads. They are users' TOTP two-factor secrets, the client secrets of [stored login providers](./setup/authentication.mdx#stored-on-the-database), and the Mogh supporter key a super admin sets in the UI or with Terraform (served by the [`/supporter` API](./ecosystem/api.md#supporter)). They are envelope encrypted like everything else, each bound to its user or provider, or in the supporter key's case to its own purpose. Every one of them follows the **app key**, the key with the _App Key_ flag. The app key decides whether anyone can log in with TOTP or a stored provider, so only super admins set or clear it. This is done on the key's page, with `app` on `CreateEncryptionKey` / `UpdateEncryptionKey`, or in Terraform. A new install's [first key](#the-first-key) holds the flag from the start. There is no per-user or per-provider key choice.

| Event                                                                    | Where the secret lands, or what is refused                                                                                                                                                                                                                                                                                                              |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A key is chosen as app key (`app: true`)                                 | Every app secret under another key moves onto it, re-encrypting only the wrapped data keys. The key must be loaded, so the move answers `409` while it awaits initialization. Turning the flag off moves nothing.                                                                                                                                       |
| New TOTP enrollment, client secret or supporter key, app key chosen      | Sealed under the app key.                                                                                                                                                                                                                                                                                                                               |
| New client secret, no app key                                            | Refused with `409`, so choose an app key first. The fallback below is whatever key an admin marks _Default_ or creates last, and where client secrets rest is a super admin's call.                                                                                                                                                                     |
| New TOTP secret or supporter key, no app key                             | Falls back to a key that loads by itself at startup (`self_loading` on the key, in `GetEncryptionKey` and `ListEncryptionKeys`). That is the default key if it does, otherwise the most recently created active key that does. Memory keys are skipped. So are External keys whose provider chain ends at a Memory key or runs through an archived one. |
| No app key and no such fallback (a Memory-only instance)                 | Refused with `400`.                                                                                                                                                                                                                                                                                                                                     |
| The picked key awaits initialization                                     | Refused with `409`. A new secret never lands on another key than the one picked.                                                                                                                                                                                                                                                                        |
| The picked key cannot be loaded (a missing key file, an unreachable KMS) | Refused with `503`.                                                                                                                                                                                                                                                                                                                                     |
| A provider saved with its client secret unchanged                        | The secret stays where it is.                                                                                                                                                                                                                                                                                                                           |
| A TOTP login while the key holding the secret cannot be loaded           | TOTP codes are refused with `503` and the reason. The user stays enrolled, so the second factor is still required. Everything else about the account keeps working, including logging in with a recovery code.                                                                                                                                          |
| A startup while the key holding the supporter key cannot be loaded       | The supporter key is ignored with a warning until the next start, so the badge does not show. Core starts anyway.                                                                                                                                                                                                                                       |

[Trusted issuers](./setup/authentication.mdx#trusted-issuers) store nothing secret. The recovery codes shown at TOTP enrollment are stored as bcrypt hashes, not encrypted.

:::warning
The app key can be any kind, Memory included. A **Memory** app key, or an External one whose provider chain ends at a Memory key, is a deliberate trade-off. After every restart, until it is initialized, enrolled users (the admin initializing it included) pass the second factor only with a recovery code, and stored login providers show as disabled. The same happens the moment it is uninitialized. Keep a way in that needs no key, such as a password login without TOTP, an admin's API key, or a login provider from the Core config. The key page warns when the app key does not load by itself after a restart. It also warns before a bulk move carries app secrets onto a key that does not, though the move is allowed.
:::

<details>
<summary>Partial moves and unrotated_app_secrets</summary>

- A move that fails part way, for example on a secret whose current key cannot load, leaves the rest on their previous keys. The key keeps the flag.
- `UpdateEncryptionKey` then returns the error, saying how many moved of how many.
- `CreateEncryptionKey` still succeeds and only logs a warning, since its response carries the only copy of a new Memory key's material. The record it returns has no count, so read the key back with `GetEncryptionKey`.
- How many are left shows as `unrotated_app_secrets` on `GetEncryptionKey` and on the app key's page. A nonzero count marks the app key unhealthy.
- Setting the flag again once the cause is fixed moves the remainder. Use the page's _Finish Move_ button, or `UpdateEncryptionKey` with the key's `id` and `app: true`.
- [Terraform](./ecosystem/terraform.md) sends `app` only when it changes, so re-applying does not finish a move.

</details>

<details>
<summary>Guarding keys and who may change them</summary>

- A key's page lists the users and login providers whose secrets it holds (`GetEncryptionKeyUsage`). The key counts as in use while it does. A [bulk move](#rotation) carries them along, onto a key of any kind.
- A bulk move off the app key takes the _App Key_ flag to the target as well, before any secret moves. App secrets written during the move therefore land on the target.
- Bulk moving off the app key or off a key holding a login provider's client secret, archiving the app key and uninitializing it are super admin only.
- A key _guards_ the login providers' client secrets when it is the app key, when a client secret still rests under it (left behind by an app flag change or a move that did not finish), or when either of those loads through it. In the last case it bootstraps the credential of a key provider on their load chain.
- Uninitializing a guarding key and bulk moving off it take a super admin, as moving any key to another key provider does. So do changes to a key provider a guarding key loads through, except a rename. This covers its connection and credential fields, `UpdateKeyProviderEncryptionKey` and `RotateKeyProviderEnvelopeKey`. A plain admin gets `403`.
- A bulk move checks again as it writes. A plain admin's move never carries a client secret, nor a TOTP secret off a key that became the app key after the move was checked. Those stay on the source key, everything else moves, and the move answers `403`.
- Uninitializing the app key disables TOTP (recovery codes still work) and every stored login provider for everyone until the key loads again. A Memory key only does so once initialized.

</details>

## Ciphers

Every key encrypts with one of two AEAD ciphers, chosen per key as `cipher`. It is set at creation, or changed later with `UpdateEncryptionKey`, the key page, or Terraform. Both use the same 32-byte master key, so switching cipher never touches the key material.

| `cipher`                      | Notes                                                                                                                                                                                                                                                                                                                  |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `XChaCha20Poly1305` (default) | 192-bit random nonces, fast in software on every CPU.                                                                                                                                                                                                                                                                  |
| `Aes256Gcm`                   | AES-256-GCM, hardware accelerated where AES-NI is available. Its 96-bit random nonces bound one key to roughly 2^32 encryptions. Every file, secret and checkpoint is one wrap of the master key, so rotate the master key (`RotateEncryptionKey` onto a fresh key) before a single key approaches billions of writes. |

Every ciphertext carries a **format marker** naming the cipher it was produced with (`$aes256gcm$…` before the base64 payload). Decryption follows the marker, not the key's current setting. Changing a key's cipher therefore applies to new writes only, and existing data keeps decrypting as is. The per-item envelope rotations (`RotateNodeEnvelopeKey`, `RotateSecretEnvelopeKey`, `RotateCheckpointEnvelopeKey`) re-encrypt an item's data under the new cipher. Run them for the items whose switch should be complete. The file and secret pages offer the first two as **Rotate Envelope**. The filesystem / environment wide rotations and `RotateEncryptionKey` only rewrap the data keys, under the target key's cipher. The data keeps the cipher it was written with.

## Bound ciphertexts

Every ciphertext is encrypted with the id of the row holding it as associated data, so it only decrypts where it was written. Someone with write access to the database could copy a ciphertext onto another row, say an old checkpoint over a secret's current value. It then fails to decrypt instead of serving the old value.

| Ciphertext                                                                    | Bound to                                                                                                                                                                                                          |
| ----------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A file's contents                                                             | The file's id                                                                                                                                                                                                     |
| A secret's value                                                              | The secret's id                                                                                                                                                                                                   |
| A checkpoint's data                                                           | The checkpoint's own id, not its file's or secret's. Each checkpoint is encrypted on its own and is never a copy of the live ciphertext. Neither can stand in for the other, and neither can another checkpoint's |
| A provider credential, a login provider's client secret, a user's TOTP secret | The provider's or user's id                                                                                                                                                                                       |
| The supporter key                                                             | Its own purpose (a single row)                                                                                                                                                                                    |

A rollback stays a decrypt and a write. [Restoring a checkpoint](./checkpoints.md) reads it back under its own id and writes the value to the file or secret, encrypted for that row. Rotations rewrap a data key under the associated data it was wrapped with, so moving keys never changes what a ciphertext is bound to.

## Key material in memory

Loaded master keys, unwrapped data keys, decrypted contents, provider credentials and values fetched from remote stores are all held in buffers **wiped when dropped** (via `zeroize`). They never appear in logs.

- **One buffer per master key** for the whole process, shared by reference. Uninitializing it or archiving its key wipes the material as soon as the last request using it completes. Plaintext stays wrapped through interpolation and env file assembly, and is unwrapped only where it becomes an API response body.
- **Periphery does the same** for what it holds long term. The merged secrets kept in memory for an environment mount, and the contents snapshot behind each open file on a FUSE mount (one per file, shared by its open descriptors), are wiped when refreshed, closed or dropped. What Periphery has written to a tmpfs, and what the kernel keeps in its page cache, are the host's to protect.
- **The limit.** This protects against secrets lingering in freed memory on the Core and Periphery hosts. It does not protect against a process image taken while a request is in flight. Keep swap encrypted or disabled and core dumps off, exactly as for any process that decrypts data.

## Rotation

Rotating a resource to a different key re-encrypts only the wrapped data keys, not the data, so rotation is cheap. Checkpoints rotate with their resource, so history is never stranded on an old key. Both keys must be initialized to rotate.

```bash
# Move everything encrypted with `from` onto `to`, archived items included.
curl -X POST https://cicada.example.com/write/RotateEncryptionKey \
  -H "X-Api-Key: $CICADA_API_KEY" -H "X-Api-Secret: $CICADA_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "from": "enckey_...", "to": "enckey_..." }'
# => { "filesystems": 2, "environments": 3, "nodes": 41, "secrets": 17, "checkpoints": 120,
#      "secret_providers": 1, "filesystem_providers": 0, "key_providers": 1,
#      "login_providers": 1, "users": 4, "supporter_key": 1, ... }
```

- **Per filesystem.** Changing a filesystem's key rotates every file on it, archived files and checkpoints included. A rotation that fails part way leaves the rest on their previous keys, and flags the filesystem unhealthy with the unrotated count. Saving the key again rotates the remainder. Terraform does so on the next apply, see [Filesystems](./filesystems.md#encryption-key).
- **Bulk move.** A key's page (`GetEncryptionKeyUsage`) shows everything encrypted with it. That covers filesystems using it, files, secrets, checkpoints, secret / filesystem provider credentials, the KMS credentials of key providers it bootstraps, the [app secrets](#app-secrets) it holds (login provider client secrets, users' TOTP secrets, the supporter key), and archived items still holding ciphertext. From there admins move everything between keys in either direction, via `RotateEncryptionKey`.
- **Flags.** The _Default_ flag stays on the source key. A move off the app key takes the _App Key_ flag along and needs a super admin. So does a move carrying a login provider's client secret, or off a key the app secrets load through (see [App secrets](#app-secrets)).

In [Terraform](./ecosystem/terraform.md), `lifecycle { create_before_destroy = true }` on every `cicada_encryption_key` makes a replacement (`tofu apply -replace=...`) create the new key, re-point every `encryption_key` reference and delete the old key last.

<details>
<summary>Refused targets, partial moves and what counts as a change</summary>

- An archived target key is refused (`400`).
- **Contents stay put.** A rotated file or secret keeps its `updated_at` (a mounted file's mtime). Devices don't fetch it again, and environment fingerprints hold still. Only the per-item envelope rotations (`RotateNodeEnvelopeKey`, `RotateSecretEnvelopeKey`), which re-encrypt the data, count as a change.
- **Partial moves.** A move that fails part way leaves the already-moved items on the new key, and re-running it moves the rest. A move whose target loads through one of the key providers the source bootstraps is refused with `400` before anything moves (see [Key providers](#external-keys)).

</details>

## Deleting is archiving

Deleting a key is blocked while any **active** resource references it, a checkpoint of an active file or secret included. Bulk move everything onto another key (or delete it) first. Deleting a key no active resource references archives it. A `tofu destroy` that archives everything encrypted under a key therefore archives the key too. Deleting an **archived** key removes it permanently, once nothing references it anymore.

| Key state    | Loaded                                                                    | Flags                                                                                                                                | Resources under it                                                                                                                                                                                                       | The next delete                                                                                                                             |
| ------------ | ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------- |
| **Active**   | Yes (a Memory key once initialized)                                       | All                                                                                                                                  | Read and written as usual                                                                                                                                                                                                | Archives the key. Refused while an active resource, or a checkpoint of one, references it.                                                  |
| **Archived** | No. Skipped at startup, hidden from listings, unusable until **restored** | _Default_ and _App Key_ cleared. The [`kms` flag](#cicada-as-a-kms) survives, with wrap and unwrap answering `409` until the restore | Archived resources keep referencing it. Reading their contents (an old version of a soft-deleted secret on the [Vault API](./ecosystem/vault-api.md)) and restoring them answer `409`. Restore the encryption key first. | Purges the key. Refused (`400`) while archived resources still reference it. Purge them from the [archive](./checkpoints.md#archive) first. |
| **Purged**   | Gone                                                                      | Gone                                                                                                                                 | Were purged before it                                                                                                                                                                                                    | None                                                                                                                                        |

- The record is kept while archived, including any KMS-wrapped blob or remote secret ref. Archiving is therefore a clean way to retire, say, an OVH KMS key without Core contacting the KMS on every boot.
- Archiving the app key needs a super admin. So do archiving and purging a key holding the [`kms` flag](#cicada-as-a-kms).
- Restoring initializes the key on the spot, except for Memory keys, which always need their material submitted.

<details>
<summary>A failed load on restore, and the dependency order for restoring and purging</summary>

- A self-loading key whose load fails (an unreachable KMS) still restores. Check `initialized` on the response. The key retries on first use, or takes the backed up material through Initialize.
- An archived key still pins its provider. The provider can be archived too, but not permanently deleted until the key is purged.
- The key cannot be restored while its provider is archived. Restore the provider first.
- Restore the key before the resources. Restoring a resource whose key is archived answers `409`, including a folder holding a file on the key and a file or secret with a checkpoint on it.
- Purge in the opposite order: the archived resources (files, secrets, checkpoints), then the key, then its provider.

</details>
