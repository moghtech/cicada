# Providers

A **provider** is a connection to an external service. It holds the service's endpoint and a credential, and the resources reading through it point at it. One provider serves every resource its kind can provide, so a single Vault provider holds both the KMS that [External keys](./encryption.md#external-keys) live on and the store that [secret mappings](./environments.md#external-secret-providers) read. Admins manage providers in the UI, over the API or with Terraform.

```mermaid
flowchart LR
  P["Provider"] -->|"KMS"| K["External encryption keys"]
  P -->|"secret store"| M["Secret mappings"]
  P -->|"files"| F["Sourced filesystems"]
```

| Kind                                          | Service                                                                                                  | Serves                                                                                                                                          |
| --------------------------------------------- | -------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| [`Cicada`](#cicada)                           | Another Cicada Core                                                                                      | [Encryption keys](./encryption.md#cicada-keys), [secrets](./environments.md#cicada-secrets), [filesystems](./filesystems.md#cicada-filesystems) |
| [`Git`](#git)                                 | A git host                                                                                               | [Filesystems](./filesystems.md#git-filesystems)                                                                                                 |
| [`Vault`](#vault--openbao)                    | [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/), the API is identical | [Encryption keys](./encryption.md#vault--openbao-keys), [secrets](./environments.md#vault--openbao-secrets)                                     |
| [`Barbican`](#openstack-key-manager-barbican) | [OpenStack Key Manager](https://docs.openstack.org/barbican/latest/)                                     | [Encryption keys](./encryption.md#openstack-key-manager-barbican-keys), [secrets](./environments.md#openstack-key-manager-barbican-secrets)     |
| [`OvhKms`](#ovh-kms)                          | [OVHcloud KMS](https://www.ovhcloud.com/en/identity-security-operations/key-management-service/)         | [Encryption keys](./encryption.md#ovh-kms-keys)                                                                                                 |

Each resource names its provider in its `provider` field. A link to a provider whose kind does not serve the resource is refused with `400`. The provider's `serves` field lists what it serves, so a provider list filtered by `serves` offers only the fitting ones.

## Settings

Every provider kind takes these settings. Each provider may take additional settings, listed below.

| Setting                                  | Meaning                                                                                                                                                                                                                                            |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Name** (`name`)                        | Unique among active providers. Names label the provider in lists, errors and log lines.                                                                                                                                                            |
| **Kind** (`kind`)                        | One of the kinds above. Fixed at creation.                                                                                                                                                                                                         |
| **Endpoint** (`endpoint`)                | The service's base URL. The rules per kind are under [Endpoints](#endpoints).                                                                                                                                                                      |
| **Cache TTL** (`cache_ttl_secs`)         | Kinds serving secrets. Fetched values are served from Core's memory cache for this many seconds before they are fetched again, per mapping. Default `120`.                                                                                         |
| **Poll Interval** (`poll_interval_secs`) | Kinds serving filesystems. Seconds between automatic syncs of every filesystem sourced from the provider. Default `300`. `0` turns polling off and leaves **Refresh** as the only trigger.                                                         |
| **Refresh**                              | Kinds serving filesystems. `RefreshProvider` syncs every filesystem sourced from the provider now. `RefreshFilesystem` syncs one.                                                                                                                  |
| **Test**                                 | `TestProvider` verifies the endpoint and the credential against the service. A git host names no repository, so `TestRepository` tests one repository there instead. On a Cicada provider it tests one remote filesystem on top of the connection. |

A setting a kind does not take is refused with `400`, such as a `poll_interval_secs` on a Vault provider.

### Endpoints

Endpoints are plain base URLs without a trailing slash.

| Endpoint                                  | Accepted                                                                                                                                                                                                  |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `https://vault.example.com:8200`          | Yes                                                                                                                                                                                                       |
| `http://openbao.svc:8200`                 | Yes for every kind but Git, so in-cluster services stay reachable, with a warning in Core's log. Mind the [warning](#cicada) for Cicada. A git host refuses it, since the token would travel unencrypted. |
| `/srv/repos`, `file:///srv/repos`         | A git host only, and only a **super admin** sets it. Git then clones straight off the Core host, see [Paths on the Core host](./access-control.md#paths-on-the-core-host).                                |
| `https://user:password@vault.example.com` | No. The credential belongs in the credential field, where it is encrypted and kept out of logs.                                                                                                           |

Changing a provider's `endpoint` needs its credential again in the same update, since Core never sends a stored credential to a new endpoint. The same goes for a Barbican or OVH KMS provider's `auth_endpoint` and a Cicada provider's `credential_id`. See [Changing a provider's endpoint](./access-control.md#changing-a-providers-endpoint).

## Credentials

A provider authenticates at its endpoint with a credential, stored encrypted on the database or read from a file on the Core host. A Vault, Barbican or Cicada provider can log in with a workload identity instead and then holds no credential. Only use the file option with an agent that delivers short lived credentials to Core.

| Storage                                      | Who delivers and rotates it                                                                                                                                                                     | What guards it                                                                                                                                                                                                                                                                                                |
| -------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Encrypted on the database** (`credential`) | An admin, through the API, the UI or Terraform. Rotating it is an API call.                                                                                                                     | The bootstrap key named in `encryption_key`, or the default key when it is left out, as for environments and filesystems. The host's key file and the database are useless alone, and the credential stays revocable while an attacker works to decrypt it. Use it for static credentials the service issues. |
| **Workload identity** (`jwt_path`)           | The issuing platform, through a token file such as a projected Kubernetes service account token. Used with Vault's JWT login, Keystone's federated login or the remote Cicada's token exchange. | The token lives an hour and names only this Core. Setting the path takes a super admin.                                                                                                                                                                                                                       |
| **Files on the Core host** (`token_path`)    | An agent outside Cicada, such as Vault Agent or a mounted Kubernetes Secret. Read on use, so the agent rotates it without touching the API.                                                     | Nothing in Cicada. Whoever reads the host disk holds a live credential. Pick it when the agent keeps the file short lived. A static token in a file is the weakest option. Setting the path takes a super admin.                                                                                              |

- A workload identity holds no credential. `credential_id` does not apply with it, and neither does a bootstrap key.
- The stored credential is write-only. Reads report only that a credential exists (`credential_set`) and which bootstrap key wraps it.
- Move the stored credential to another bootstrap key with `UpdateProviderEncryptionKey` or on the provider page in the UI. Changing an existing provider's `encryption_key` in Terraform does the same.
- A git host serving public repositories holds no credential at all. Every other kind needs one of the three.

### Bootstrap keys and chains

An inline credential is encrypted under a bootstrap key, the default key unless `encryption_key` names another. The bootstrap key's kind sets the posture of every resource served through the provider.

| Bootstrap kind | Posture                                                                                                                                                                                                                                                   |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Memory`       | **Unseal.** After every restart, the provider's credential stays unreadable until the key's material is submitted through **Initialize**. The External keys on the provider stay unloadable until then. Nothing on the host decrypts anything on its own. |
| `Disk`         | **Automatic.** Trades the unseal step for automatic startup, while still protecting against offline disk theft.                                                                                                                                           |
| `Database`     | **Colocated.** The credential and its wrapping key share one database, so a database breach alone yields the credential. The service still adds revocation and its own audit trail.                                                                       |
| `External`     | **Chained.** The provider sits behind another provider, for example a Vault token wrapped by a key in OVH KMS. Chains can be any depth, and each key loads the chain behind it on first use. All chains must end at a non-External key.                   |

:::info
A bootstrap key counts as in use when it encrypts provider credentials. It cannot be archived while any active provider references it. A key cannot bootstrap a provider it loads through itself, so a loop in the chain is refused with `400`.
:::

## Cicada

A `Cicada` provider reaches **another Cicada Core**, read through that Core's API as one of its users. It serves [encryption keys](./encryption.md#cicada-keys) through the remote's [WrapKey / UnwrapKey API](./encryption.md#cicada-as-a-kms), [secrets](./environments.md#cicada-secrets) from the remote's environments and [filesystems](./filesystems.md#cicada-filesystems) from the remote's filesystems. One provider can do all three, as the one remote user.

### Settings

| Setting                              | Meaning                                                                                                                                                                                                                                                                |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Cicada Core Address** (`endpoint`) | The remote Core's base URL, `http://` or `https://` (prefer https, see the warning below), eg. `https://cicada.example.com`, without a query or fragment, and never a local path. It must be another Core: an address reaching this Core itself is refused with `400`. |

### Authentication methods

The provider authenticates as a dedicated non-admin user of the remote, granted read on exactly what this Core sources there. Three authentication methods fit. A workload identity stores nothing, a trusted issuer rule on the remote names the user. A signing key of that user never leaves this Core. An API key of that user stores its secret in Cicada. A Cicada provider always holds one of them.

| Method                | Attributes                                   | Meaning                                                                                                                                                                                                                                                                                                                                                   |
| --------------------- | -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Workload identity** | `jwt_path`                                   | A token file the platform issues and rotates, such as a projected Kubernetes service account token. It is exchanged at the remote's `/auth/token` for a short-lived Cicada token, and a [trusted issuer](./setup/authentication.mdx#trusted-issuers) rule on the remote names the workload user. Nothing is stored. Setting the path takes a super admin. |
| **Signing key**       | `credential` / `token_path`                  | The private key of one of the remote user's [signing keys](./ecosystem/api.md#signing-keys), with `credential_id` empty. Each request is signed for the host of the remote Core's address, and the private key never leaves this Core.                                                                                                                    |
| **API key**           | `credential_id`, `credential` / `token_path` | The API key (`K_…_K`) of the remote user, with its secret (`S_…_S`) as the credential. The secret is sent only to the remote's `CreateApiToken` endpoint, which returns a one hour [API token](./ecosystem/api.md#short-lived-api-tokens) used for subsequent requests.                                                                                   |

`auth_endpoint` does not apply. See [Remote Cicada identities](./access-control.md#remote-cicada-identities) for setting up the remote user and its keys.

### Terraform example

```hcl
# A workload identity: the projected service account token, exchanged at
# the remote for a short lived Cicada token.
resource "cicada_provider" "upstream" {
  name     = "upstream"
  kind     = "Cicada"
  endpoint = "https://cicada.upstream.example.com"
  jwt_path = "/var/run/secrets/tokens/cicada" # super admin
}

# An API key of the remote user, with its secret.
resource "cicada_provider" "upstream_api_key" {
  name           = "upstream-api-key"
  kind           = "Cicada"
  endpoint       = "https://cicada.upstream.example.com"
  credential_id  = var.upstream_api_key               # K_..._K
  credential     = var.upstream_api_secret            # S_..._S
  encryption_key = cicada_encryption_key.bootstrap.id # optional: the bootstrap key, else the default key
}

# A signing key of the remote user: every request is signed here.
resource "cicada_provider" "upstream_signing" {
  name           = "upstream-signing"
  kind           = "Cicada"
  endpoint       = "https://cicada.upstream.example.com"
  credential     = var.upstream_signing_key # the signing key's private key, no credential_id
  encryption_key = cicada_encryption_key.bootstrap.id
}
```

:::warning
Over plain `http://`, secret values and file contents cross the network unencrypted, and anyone on the network path can forge responses. In API key mode, the API secret and the tokens travel in cleartext as well. A signing key keeps the credential off the wire, but not the values. **In any case, use https wherever possible**. Core logs a warning for any Cicada provider on `http://`, and the UI shows an alert indicator as well.
:::

### Additional notes

- **A dedicated remote user.** Give the provider a user of its own on the remote, with a key per consuming Core and a [source IP whitelist](./access-control.md#source-ip-whitelists). A remote user with admin rights is logged as a warning, since the provider only needs read grants. The grants it needs are listed under [Remote Cicada identities](./access-control.md#remote-cicada-identities).
- **Signing key mode** depends on the remote knowing the provider's address (its `host`, or one of its `extra_hosts`), on both Cores' clocks being within the remote's tolerance, and on no proxy rewriting paths or retrying requests.
- **Changing or rotating the credential.** Changing `credential_id` to another API key or mode also needs the `credential` again in the same update, since the stored credential belongs to the old key or mode. Creating or updating a provider tests the credential against the remote, and a failure to authenticate refuses the request. To rotate without a gap, create a new key for the remote user, send the new `credential_id` and credential in one update, then delete the old key on the remote, which cuts off any active tokens.
- **Chains and loops.** Cores can chain, with the remote sourcing its own secrets, filesystems or keys from a third Core in turn. Each request carries the ids of the Cores it passed through, and a Core finding its own id among them refuses the request with `508 Loop Detected`. Requests past **8 Core hops** are refused the same way.

## Git

A `Git` provider is a git host whose repositories [filesystems](./filesystems.md#git-filesystems) sync from. Its endpoint is the host's base URL, and each sourced filesystem names the repository path (`org/configs`). The two are appended to form the clone URL.

### Settings

| Setting                   | Meaning                                                                                                                                                                                                                                                                                 |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Endpoint** (`endpoint`) | The host's base URL, eg. `https://gitlab.example.com`, without a trailing slash. Plain `http://` is refused with `400`. An endpoint that is not an `https://` URL (eg. a local path or a `file://` URL of a directory of repositories on the Core host) takes a **super admin** to set. |

### Authentication methods

A git host takes an https token, or none for public repositories. Store the token in Cicada, or point at a file an agent renews on the Core host, such as a GitHub App installation token a sidecar mints.

| Method          | Attributes                  | Meaning                                                                                                              |
| --------------- | --------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| **Https token** | `credential` / `token_path` | A token with read access to the repositories, stored in Cicada or read from a file an agent renews on the Core host. |
| **None**        |                             | Public repositories need no credential.                                                                              |

### Terraform example

```hcl
# A self-hosted host with its token in a file on the Core host, polled
# every minute.
resource "cicada_provider" "gitlab" {
  name               = "gitlab"
  kind               = "Git"
  endpoint           = "https://gitlab.example.com"
  token_path         = "/run/secrets/gitlab-token" # super admin
  poll_interval_secs = 60                          # default 300; 0 leaves Refresh as the only trigger
}

# A token stored on the Cicada database, encrypted under the default key.
resource "cicada_provider" "github" {
  name       = "github"
  kind       = "Git"
  endpoint   = "https://github.com"
  credential = var.github_token
  # encryption_key = cicada_encryption_key.bootstrap.id # another bootstrap key than the default
}

# Public repositories need no credential at all.
resource "cicada_provider" "github_public" {
  name     = "github-public"
  kind     = "Git"
  endpoint = "https://github.com"
}
```

### Additional notes

- **Test Repository** (`TestRepository`) lists the remote's refs for a repository on the provider, verifying the endpoint, credential and repository. Creating a git provider verifies nothing, since the host names no repository to reach.
- An update may drop the stored token with `clear_credential`, which moves the provider to serving public repositories. On the other kinds the credential can only be replaced.
- Core keeps a bare clone of each synced repository under `repo_cache_directory`. It is purely a cache, safe to clear at any time and fine on tmpfs, and anything missing is refetched on the next sync.

## Vault / OpenBao

A `Vault` provider reaches a **KV version 2** secrets engine in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/), the API is identical. It serves [encryption keys](./encryption.md#vault--openbao-keys) and [secrets](./environments.md#vault--openbao-secrets).

### Settings

| Setting                        | Meaning                                                                                                                                                                                                                                                                                                                |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Vault Address** (`endpoint`) | The server address, eg. `https://vault.example.com:8200`.                                                                                                                                                                                                                                                              |
| **Namespace** (`namespace`)    | Optional. The [namespace](https://developer.hashicorp.com/vault/docs/enterprise/namespaces) the provider works in, sent as `X-Vault-Namespace` with every request, the login included. Use `admin` on HCP Vault Dedicated, or a nested one such as `admin/team-a` on Vault Enterprise. Unset means the root namespace. |
| **KV Mount** (`kv_mount`)      | Optional. The path the KV v2 secrets engine is mounted at, for a mount at a nested path such as `teams/a`. Each key's and mapping's `path` is then the location under it. Unset, the first segment of a `path` names the mount.                                                                                        |

Changing `namespace` or `kv_mount` rewrites no stored path. Every mapping's `path` is read in the new namespace or with the new mount from then on, and every key living on the provider is relocated, archived ones included. A key whose secret was not moved there in Vault first fails to load, while keys already loaded stay in memory until Core restarts or they are uninitialized.

### Authentication methods

Three authentication methods fit Vault. A workload identity stores nothing: the pod's projected service account token logs in through the Kubernetes auth method as a role bound to the service account. AppRole stores the role's secret id in Cicada. A token works for a static token stored in Cicada, or for a short lived one that Vault Agent renews in a file on the Core host.

| Method                | Attributes                                   | Meaning                                                                                                                                                                                                                                                                                                                                                      |
| --------------------- | -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Workload identity** | `jwt_path`, `role`, `auth_mount`             | A token file on the Core host, such as a projected Kubernetes service account token. Core logs in with it through the [Kubernetes](https://developer.hashicorp.com/vault/docs/auth/kubernetes) or [JWT](https://developer.hashicorp.com/vault/docs/auth/jwt) auth method, as `role`. The provider then holds no token. Setting the path takes a super admin. |
| **AppRole**           | `credential_id`, `credential` / `token_path` | The [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) role id, with the secret id as the credential.                                                                                                                                                                                                                                        |
| **Token**             | `credential` / `token_path`                  | A static Vault token stored in Cicada, or a short lived one Vault Agent renews in a file on the Core host.                                                                                                                                                                                                                                                   |

`auth_mount` is optional. It is the path the auth method is mounted at, `auth/` included, and Core logs in at `{auth_mount}/login`. Unset means `auth/approle` for AppRole and `auth/kubernetes` for a workload identity. Every method ends in a Vault token. Its policy must cover what the provider serves: the [mappings' paths](./environments.md#vault-token-policy), and the keys' KV locations, read on every load and written at key creation.

### Terraform example

```hcl
# A workload identity: the projected service account token, logged in at
# the Kubernetes auth mount as a role bound to the service account.
resource "cicada_provider" "vault" {
  name     = "vault"
  kind     = "Vault" # or OpenBao, identical API
  endpoint = "https://vault.example.com:8200"
  jwt_path = "/var/run/secrets/tokens/vault" # super admin
  role     = "cicada"                        # the Vault role
  # auth_mount = "auth/kubernetes"           # the default; auth/jwt takes the same login
}

# AppRole login on a namespaced Vault, its KV v2 engine mounted at a nested path.
resource "cicada_provider" "vault_approle" {
  name           = "vault-approle"
  kind           = "Vault"
  endpoint       = "https://vault.example.com:8200"
  namespace      = "admin"                            # optional: HCP Vault Dedicated, or a Vault Enterprise namespace
  kv_mount       = "teams/a"                          # optional: key and mapping paths are then locations under this mount
  credential_id  = var.vault_role_id                  # the AppRole role id, the credential is then its secret id
  credential     = var.vault_secret_id                # or token_path = "/var/lib/cicada/vault-secret-id" (super admin)
  encryption_key = cicada_encryption_key.bootstrap.id # optional: the bootstrap key, else the default key
  # auth_mount = "auth/team-approle"                  # optional: where AppRole is mounted, default auth/approle
}

# A token Vault Agent renews in a file on the Core host.
resource "cicada_provider" "vault_token" {
  name       = "vault-token"
  kind       = "Vault"
  endpoint   = "https://vault.example.com:8200"
  token_path = "/run/secrets/vault-token" # super admin; or credential = var.vault_token with encryption_key
}
```

### Additional notes

- `namespace`, `kv_mount` and `auth_mount` are written without surrounding slashes or whitespace, and every `/`-separated segment is plain: not empty, `.` or `..`, and without `%`, `?`, `#`, `\` or control characters. `auth_mount` starts with `auth/`.
- A Vault provider pointed at another Core's [Vault compatible API](./ecosystem/vault-api.md) works, and carries the [hop count](#cicada) between Cores like a Cicada provider. Prefer the Cicada kind, which reads the native API and needs no Vault token.

## OpenStack Key Manager (Barbican)

A `Barbican` provider reaches an [OpenStack Key Manager](https://docs.openstack.org/barbican/latest/). It serves [encryption keys](./encryption.md#openstack-key-manager-barbican-keys) and [secrets](./environments.md#openstack-key-manager-barbican-secrets).

### Settings

| Setting                                      | Meaning                                                                              |
| -------------------------------------------- | ------------------------------------------------------------------------------------ |
| **Key Manager Endpoint** (`endpoint`)        | The Key Manager address, eg. `https://keymanager.example.com:9311`.                  |
| **Keystone Auth Endpoint** (`auth_endpoint`) | The identity endpoint used to authenticate, eg. `https://keystone.example.com:5000`. |

### Authentication methods

Two authentication methods fit Barbican. An application credential is the usual choice, a static id and secret stored in Cicada. Keystone's federated login takes the pod's projected service account token instead, on a cloud whose Keystone trusts the cluster as an identity provider.

| Method                     | Attributes                                                        | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                              |
| -------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Application credential** | `credential_id`, `credential` / `token_path`                      | The id (UUID) of a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) with access to the Key Manager, and its secret as the credential.                                                                                                                                                                                                                                 |
| **Workload identity**      | `jwt_path`, `federation_idp`, `federation_protocol`, `project_id` | A token file on the Core host, such as a projected Kubernetes service account token, presented to Keystone's [federated login](https://docs.openstack.org/keystone/latest/admin/federation/configure_federation.html) under the identity provider and protocol ids, and scoped to `project_id`. `federation_protocol` defaults to `openid`. The provider then holds no application credential. Setting the path takes a super admin. |

### Terraform example

```hcl
# Application credential with id and secret stored on the database.
resource "cicada_provider" "barbican" {
  name           = "openstack"
  kind           = "Barbican"
  endpoint       = "https://keymanager.example.com:9311"  # Key Manager
  auth_endpoint  = "https://keystone.example.com:5000"    # Keystone, where the credential is sent to authenticate
  credential_id  = "3a2b1c0d-9e8f-4765-b4a3-c2d1e0f9a8b7" # application credential id
  credential     = var.openstack_app_credential_secret    # or token_path = "/run/secrets/..." (super admin)
  encryption_key = cicada_encryption_key.bootstrap.id
}

# Workload identity with service account token projected to a file
# presented to Keystone's federated login and scoped to the project.
resource "cicada_provider" "barbican_federated" {
  name                = "openstack-federated"
  kind                = "Barbican"
  endpoint            = "https://keymanager.example.com:9311"
  auth_endpoint       = "https://keystone.example.com:5000"
  jwt_path            = "/var/run/secrets/tokens/keystone"     # super admin
  federation_idp      = "k8s"                                  # the identity provider registered in Keystone
  federation_protocol = "openid"                               # the default
  project_id          = "c1d2e3f4-5a6b-4c7d-8e9f-0a1b2c3d4e5f" # the project the token is scoped to
}
```

### Additional notes

- The credential needs the standard access of the Key Manager: listing secrets (`GET /v1/secrets`) and reading payloads (`GET /v1/secrets/{id}/payload`) for [secrets](./environments.md#openstack-key-manager-barbican-secrets), and creating secrets for [encryption keys](./encryption.md#openstack-key-manager-barbican-keys).
- Barbican secrets are static, so change detection uses the secret `href` and needs no extra permissions.

## OVH KMS

An `OvhKms` provider reaches an [OVHcloud KMS](https://www.ovhcloud.com/en/identity-security-operations/key-management-service/) domain. It serves [encryption keys](./encryption.md#ovh-kms-keys) only.

### Settings

| Setting                   | Meaning                                                                                             |
| ------------------------- | --------------------------------------------------------------------------------------------------- |
| **Endpoint** (`endpoint`) | The regional KMS REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`.                             |
| **KMS ID** (`kms_id`)     | The KMS (okms) domain id (UUID). Fixed at creation, since the wrapped keys are bound to the domain. |

### Authentication methods

OVHcloud offers no workload identity, so every method keeps a secret in Cicada or in a file. A service account is the usual choice. Its client id and secret are stored in Cicada and exchanged for access tokens that last an hour. An access certificate authenticates with mTLS, its PEM stored in Cicada. A bearer token works for a Personal Access Token stored in Cicada, or for a service account token an agent renews in a file on the Core host.

| Method                 | Attributes                                                                     | Meaning                                                                                                                                                                                                                                                                                                                                                                                                       |
| ---------------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Service account**    | `credential_id`, `credential` / `token_path`, `auth_endpoint`                  | The OAuth2 client id of an [OVHcloud service account](https://docs.ovhcloud.com/en/guides/account-and-service-management/account-information/authenticate-api-with-service-account) and its client secret as the credential. Core exchanges them at `auth_endpoint` for access tokens that last an hour. `auth_endpoint` is optional and defaults to the EU region's `https://www.ovh.com/auth/oauth2/token`. |
| **Access certificate** | `certificate` / `certificate_path`, `certificate_key` / `certificate_key_path` | A KMS [access certificate](https://docs.ovhcloud.com/en/guides/manage-and-operate/kms/okms-authentication-methods) and its private key, both PEM, for mTLS. One PEM may hold both.                                                                                                                                                                                                                            |
| **Bearer token**       | `credential` / `token_path`                                                    | A Personal Access Token stored in Cicada, or a service account access token an agent renews in a file on the Core host.                                                                                                                                                                                                                                                                                       |

### Terraform example

```hcl
# Service account with client id and secret stored on the database.
resource "cicada_provider" "ovh" {
  name           = "ovh-kms"
  kind           = "OvhKms"
  endpoint       = "https://eu-west-rbx.okms.ovh.net"     # regional KMS REST endpoint
  kms_id         = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" # okms domain id, fixed at creation
  credential_id  = var.ovh_client_id                      # the service account's OAuth2 client id
  credential     = var.ovh_client_secret                  # its client secret
  encryption_key = cicada_encryption_key.bootstrap.id     # optional: the bootstrap key, else the default key
  # auth_endpoint = "https://ca.ovh.com/auth/oauth2/token" # the token endpoint; default: the EU region's
}

# Access certificate with its private key (PEM) stored on the database.
resource "cicada_provider" "ovh_mtls" {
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

# Bearer token written to a file on the Core host and renewed by an agent.
resource "cicada_provider" "ovh_token" {
  name       = "ovh-kms-token"
  kind       = "OvhKms"
  endpoint   = "https://eu-west-rbx.okms.ovh.net"
  kms_id     = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
  token_path = "/run/secrets/ovh-kms-token" # or credential = var.ovh_kms_token with encryption_key
}
```

### Additional notes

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

- Listing service keys needs an IAM grant a wrap-only credential lacks, so creating the provider only checks its configuration and logs a service account in. **Test** unwraps one of the provider's keys, so it needs a key on the provider. Creating the first key exercises the KMS.

## Verifying, updating and deleting a provider

Creating a Vault, Barbican or Cicada provider verifies the credential first. **Test** re-checks it at any time. For OVH KMS the test unwraps one of the provider's keys, so it needs a key. A git host is tested per repository. Provider changes apply to the next fetch, sync or key load. Keys already cached keep working until Core restarts or they are **uninitialized**.

- Changing the `endpoint` (or a Barbican or OVH KMS provider's `auth_endpoint`, or a Cicada provider's `credential_id`) needs the credential again in the same update. Core never sends a stored credential to a new endpoint. See [Changing a provider's endpoint](./access-control.md#changing-a-providers-endpoint). A provider on a workload identity needs its `jwt_path` again, which only a super admin sends.
- Changing the endpoint or credential of a provider serving filesystems syncs every sourced filesystem right away. A rename or a new poll interval does not.
- Once an encryption key lives on a provider (archived ones included), changing its connection or credential takes a super admin. An admin gets `403`. This covers the `endpoint`, the `auth_endpoint`, the `credential_id`, the inline credential and certificate parts, the credential file paths, the workload identity (`jwt_path` and its companions), dropping a git host's credential, and a Vault provider's `namespace`, `kv_mount` and `auth_mount`. Every load of those keys goes through the endpoint, which is handed their location on the KMS (or their wrapped material), so a provider pointed elsewhere could capture them. Renaming the provider, its cache and poll settings, and moving its stored credential to another bootstrap key stay open to any admin.
- Moving a key to another provider (`provider` on `UpdateEncryptionKey`) takes a super admin for the same reason.
- A provider that the app key loads through takes a super admin for every change but a rename. The same goes for a provider that another key [guarding the login providers' client secrets](./encryption.md#app-secrets) loads through.
- Deleting a provider is refused while any _active_ encryption key lives on it, so delete the keys first. Deleting moves it to the [archive](./checkpoints.md#archive), from which it can be restored or permanently deleted. An archived provider resolves no mapping and syncs no filesystem. Its sources keep their filesystems locked, so half-stale trees are not edited by accident, and restoring it resumes syncing. Permanently deleting it releases the filesystems, leaving the synced files in place and editable, and drops its mappings.

<details>
<summary>Partial updates, concurrent edits, and archived keys on a provider</summary>

`UpdateProvider` changes only the fields it sends.

- A new `credential` switches the provider to database storage, under `encryption_key` when given, else its current bootstrap key, else the default key. A file path set by a super admin switches it to files, and a `jwt_path` to the workload identity, clearing the stored credential, the file paths and `credential_id`.
- An empty string clears a credential file path or one part of the stored credential. An OvhKms provider can drop its token and keep its certificate (or the other way round), or drop a separate private key file once the certificate PEM holds the key. Any admin may clear a path.
- What remains must still hold a credential for the kind, or a workload identity. OvhKms needs a token or a certificate, Barbican and Vault a token, and Cicada the API secret or signing key. A workload identity needs its companions, the Vault `role` or Barbican's `federation_idp` and `project_id`. A certificate key path also needs its certificate path. Breaking either rule is `400`, also when two concurrent updates break it together. A git host alone may end up without a credential.
- An update keeping a stored credential part is refused with `409` when the stored credential changed after the update read it. A concurrent credential change is therefore never silently reverted. Retry it.
- With the endpoint moving, send the credential inline. For OvhKms that means a complete credential on its own, the token or a `certificate` with its private key. The OvhKms parts sent then replace the stored credential, so a token sent alone drops a stored certificate. Or, as a super admin, send every stored path (`token_path`, `certificate_path`, `certificate_key_path`) again or clear it with an empty string. A path left out would still be read and sent to the new endpoint. Anything else is `400`, without naming the missing path.
- An update that sends the `endpoint` while keeping a stored part is refused with `409` when a concurrent update moved the connection after it read the provider. The kept part would otherwise reach an endpoint it was never entered for. Retry it.
- A Cicada provider's `credential_id` chooses its auth mode, so any change to it needs the credential again. Every update changing its endpoint, credential or `credential_id` is verified against the remote before it is stored. Sending the stored endpoint or `credential_id` back (compared trimmed) is no change.

Archived keys keep referencing their provider. They cannot be restored while it is archived, and it cannot be permanently deleted until they are purged.

</details>
