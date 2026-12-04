# Providers

A **provider** is a connection to an external service. It holds the service's endpoint and authentication method, and "provides" them for any number of other resources to use the service. Clients holding the `provider:` [capabilities](./access-control/roles-and-capabilities.md#providers) may manage providers in the UI, over the [API](./integrations/api.md), or with [Terraform](./integrations/terraform.md).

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

## Settings

Every provider kind accepts these settings. Each provider may accept additional settings, listed below.

| Setting                                  | Meaning                                                                                                                                                                                    |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Name** (`name`)                        | Unique among active providers. Names label the provider in lists, errors, and log lines.                                                                                                   |
| **Kind** (`kind`)                        | One of the kinds above. Fixed at creation.                                                                                                                                                 |
| **Endpoint** (`endpoint`)                | The service's base URL. The rules per kind are under [Endpoints](#endpoints).                                                                                                              |
| **Cache TTL** (`cache_ttl_secs`)         | Kinds serving secrets. Fetched values are served from Cicada's memory cache for this many seconds before they are fetched again, per mapping. Default `120`.                               |
| **Poll Interval** (`poll_interval_secs`) | Kinds serving filesystems. Seconds between automatic syncs of every filesystem sourced from the provider. Default `300`. `0` turns polling off and leaves **Refresh** as the only trigger. |

### Endpoints

Endpoints are plain base URLs without a trailing slash.

| Endpoint                                  | Accepted                                                                                        |
| ----------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `https://vault.example.com:8200`          | Yes                                                                                             |
| `http://openbao.svc:8200`                 | Yes for every kind but `Git`, which requires `https`.                                           |
| `/srv/repos`, `file:///srv/repos`         | Only `Git`. The repository is then sourced from the host filesystem.                            |
| `https://user:password@vault.example.com` | No. The credential belongs in the credential field, where it is encrypted and kept out of logs. |

#### Changing a provider's endpoint

Cicada will never send a stored credential to a new endpoint. Otherwise, a client could change the endpoint to a server of their own to exfiltrate the credential. Therefore, any update changing the `endpoint` of a provider must also supply the credential in the same update, or the update is refused. The same goes for a Barbican or OVH KMS provider's `auth_endpoint`, and for a Cicada provider's `credential_id`. The provider pages in the UI ask for the credential again when the endpoint changes, and the [Terraform provider](./integrations/terraform.md) will send the configured one along in the update request.

Creating a Vault, Barbican, or Cicada provider verifies the connection against the service. An OVH KMS provider is verified through its keys: creating the first key exercises the KMS. An update stores a connection change unverified, so a provider can be repaired while its service is down. Run **Test** on the provider page (`TestProvider`) after an update to prove the stored endpoint and credential.

## Credentials

A provider authenticates with the endpoint using its credential, stored encrypted on the database or read from a file on the Cicada host. A Vault, Barbican, or Cicada provider can also log in with a workload identity, and then holds no credential. Only use the file option with an agent that delivers short lived credentials to Cicada, otherwise it is the weakest option.

| Storage                                      | Who delivers and rotates it                                                                                                                                                                      | What guards it                                                                                                                                                                                           |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Encrypted on the database** (`credential`) | A client holding `provider:connect`, through the API, the UI, or Terraform. Rotating it is an API call.                                                                                          | The `encryption_key`. The host's key file and the database are useless alone, and the credential stays revocable while an attacker works to decrypt it. Use this when services issue static credentials. |
| **Workload identity** (`jwt_path`)           | The issuing platform, through a token file such as a projected Kubernetes service account token. Used with Vault's JWT login, Keystone's federated login, or the remote Cicada's token exchange. | The token lives an hour and names only this Cicada.                                                                                                                                                      |
| **Files on the Cicada host** (`token_path`)  | An agent outside Cicada, such as Vault Agent or a mounted Kubernetes Secret. Read on every use. The agent rotates it without touching the API.                                                   | Nothing in Cicada. Whoever reads the host disk holds a live credential. Pick it when the agent keeps the file short lived. A static token in a file is the weakest option.                               |

- Stored credentials are write-only. Reads report only that a credential exists and which encryption key wraps it.
- Move the stored credential to another encryption key on the provider page in the UI or with Terraform.
- A git host serving public repositories doesn't require a credential. Every other kind needs one of the three.

### Bootstrap keys and chains

An inline credential is encrypted under a "bootstrap" encryption key. The bootstrap key's kind sets the posture of every resource served through the provider.

| Bootstrap kind | Posture                                                                                                                                                                                                                                                   |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Memory`       | **Unseal.** After every restart, the provider's credential stays unreadable until the key's material is submitted through **Initialize**. The External keys on the provider stay unloadable until then. Nothing on the host decrypts anything on its own. |
| `Disk`         | **Automatic.** Trades the unseal step for automatic startup, while still protecting against offline disk theft.                                                                                                                                           |
| `Database`     | **Colocated.** The credential and its wrapping key share one database, so a database breach alone yields the credential. The service still adds revocation and its own audit trail.                                                                       |
| `External`     | **Chained.** The provider sits behind another provider, for example a Vault token wrapped by a key in OVH KMS. Chains can be any depth, and each key loads the chain behind it on first use. All chains must end at a non-External key.                   |
| `Split`        | **Combined.** Loads automatically when every part of the [split key](./encryption.md#split-keys) is initialized.                                                                                                                                          |

:::info
A bootstrap key counts as in use when it encrypts provider credentials. It cannot be archived while any active provider references it. A key cannot bootstrap a provider it loads through itself. Any loop in the chain is refused with `400`. Uninitializing a bootstrap key also unloads the External keys on the providers it bootstraps.
:::

## Cicada

A `Cicada` provider connects with **another Cicada Core** as one of its users. It serves [encryption keys](./encryption.md#cicada-keys) through the remote's [WrapKey / UnwrapKey API](./encryption.md#cicada-as-a-kms), can map [secrets](./environments.md#cicada-secrets) from the remote's environments, and can sync the remote's [filesystems](./filesystems.md#cicada-filesystems) as a local mirror.

### Settings

| Setting                                | Meaning                                                                                 |
| -------------------------------------- | --------------------------------------------------------------------------------------- |
| **Remote Cicada Address** (`endpoint`) | The remote Cicada's base URL, `http://` or `https://` eg. `https://cicada.example.com`. |

### Authentication methods

The provider authenticates as a dedicated non-admin user of the remote, granted read on exactly what this Cicada sources there. Three authentication methods fit. A workload identity stores nothing, a trusted issuer rule on the remote names the user. A signing key of that user never leaves this Cicada. An API key of that user stores its secret in Cicada. A Cicada provider always holds one of them.

| Method                | Attributes                                   | Meaning                                                                                                                                                                                                                                                                                          |
| --------------------- | -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Workload identity** | `jwt_path`                                   | A token file the platform issues and rotates, such as a projected Kubernetes service account token. It is exchanged at the remote's `/auth/token` for a short-lived Cicada token, and a [trusted issuer](./setup/authentication.mdx#trusted-issuers) rule on the remote names the workload user. |
| **Signing key**       | `credential` / `token_path`                  | The private key of one of the remote user's [signing keys](./integrations/api.md#signing-keys), with `credential_id` empty. Each request is signed for the host of the remote Cicada's address, and the private key never leaves this Cicada.                                                    |
| **API key**           | `credential_id`, `credential` / `token_path` | The API key (`K_…_K`) of the remote user, with its secret (`S_…_S`) as the credential. The secret is sent only to the remote's `CreateApiToken` endpoint, which returns a one hour [API token](./integrations/api.md#short-lived-api-tokens) used for subsequent requests.                       |

`auth_endpoint` does not apply. The remote user creates its keys on its **Profile** page, one per provider, so each can be rotated or revoked on its own.

### Terraform example

```hcl
# Workload identity with a projected service account token
# exchanged at the remote for a short lived Cicada token.
resource "cicada_provider" "upstream" {
  name     = "upstream"
  kind     = "Cicada"
  endpoint = "https://cicada.upstream.example.com"
  jwt_path = "/var/run/secrets/tokens/cicada" # admin only
}

# Signing key of the remote user.
resource "cicada_provider" "upstream_signing" {
  name           = "upstream-signing"
  kind           = "Cicada"
  endpoint       = "https://cicada.upstream.example.com"
  credential     = var.upstream_signing_key # the signing key's private key, no credential_id
  encryption_key = cicada_encryption_key.bootstrap.id
}

# API key of the remote user.
resource "cicada_provider" "upstream_api_key" {
  name           = "upstream-api-key"
  kind           = "Cicada"
  endpoint       = "https://cicada.upstream.example.com"
  credential_id  = var.upstream_api_key               # K_..._K
  credential     = var.upstream_api_secret            # S_..._S
  encryption_key = cicada_encryption_key.bootstrap.id # optional: the bootstrap key, else the default key
}
```

:::warning
Over plain `http://`, secret values and file contents cross the network unencrypted, and anyone on the network path can forge responses. In API key mode, the API secret and the tokens travel in cleartext as well. A signing key keeps the credential off the wire, but not the values. **In any case, use https wherever possible**. Cicada logs a warning for any Cicada provider on `http://`, and the UI shows an alert indicator as well.
:::

### Additional notes

- Use a dedicated remote user and give the credential a [source IP whitelist](./access-control/index.md#source-ip-whitelists). Cicada logs a warning if the remote user is an admin. Give the remote user only the access that the provider uses. For secrets and files only the `reader` role is required. For encryption keys, the remote user needs `encryption_key:wrap` on any keys in use. See [Cicada as a KMS](./encryption.md#cicada-as-a-kms).
- Cicadas can chain, with the remote sourcing its own secrets, filesystems, or keys from a third Cicada, and so on with more Cicadas.
- A `token_path` file has to match the method. Cicada refuses a file holding a private key in API key mode, so a signing key is never sent as a secret.
- A signing key signs each request including the [post-quantum key](./setup/advanced.mdx#post-quantum-signatures). See [Signing keys](./integrations/api.md#signing-keys).

## Git

A `Git` provider hosts repositories which can in turn source [filesystems](./filesystems.md#git-filesystems). The provider stores the endpoint and access token, while each sourced filesystem names the repository path (`<namespace>/<repository>`). The two are appended to form the clone URL.

### Settings

| Setting                   | Meaning                                                                                                              |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| **Endpoint** (`endpoint`) | The git provider's base URL, eg. `https://gitlab.example.com`, without a trailing slash. Plain `http://` is refused. |

### Authentication methods

A git host accepts an https token, or none for public repositories. Store the token in Cicada, or point at a file an agent renews on the Cicada host, such as a GitHub App installation token mounted by a sidecar.

| Method          | Attributes                  | Meaning                                                                                                                |
| --------------- | --------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| **Https token** | `credential` / `token_path` | A token with read access to the repositories, stored in Cicada or read from a file an agent renews on the Cicada host. |
| **None**        |                             | Public repositories need no credential.                                                                                |

### Terraform example

```hcl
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

- **Test Repository** (`TestRepository`) lists the remote's refs for a repository on the provider, verifying the endpoint, credential, and repository. Creating a git provider verifies nothing, since the host names no repository to reach.
- Cicada keeps a bare clone of each synced repository under `repo_cache_directory`. It is purely a cache, safe to clear at any time and fine on tmpfs, and anything missing is refetched on the next sync.

## Vault / OpenBao

A `Vault` provider connects to a **KV version 2** secrets engine in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/). It serves [secrets](./environments.md#vault--openbao-secrets) and [encryption keys](./encryption.md#vault--openbao-keys).

### Settings

| Setting                        | Meaning                                                                                                                                                                                                                                        |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Vault Address** (`endpoint`) | The server address, eg. `https://vault.example.com:8200`.                                                                                                                                                                                      |
| **Namespace** (`namespace`)    | Optional. The [namespace](https://developer.hashicorp.com/vault/docs/enterprise/namespaces) the provider uses. Use `admin` on HCP Vault Dedicated, or a nested one such as `admin/team-a` on Vault Enterprise. Unset means the root namespace. |
| **KV Mount** (`kv_mount`)      | Optional. The path the KV v2 secrets engine is mounted at, for a mount at a nested path such as `teams/a`. Each key's and mapping's `path` is then relative to this mount path.                                                                |

### Authentication methods

Three authentication methods fit Vault. A workload identity stores nothing: the pod's projected service account token logs in through the Kubernetes auth method as a role bound to the service account. AppRole stores the role's secret id in Cicada. A token works for a static token stored in Cicada, or for a short lived one that Vault Agent renews in a file on the Cicada host.

| Method                | Attributes                                   | Meaning                                                                                                                                                                                                                                                                                                   |
| --------------------- | -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Workload identity** | `jwt_path`, `role`, `auth_mount`             | A token file on the Cicada host, such as a projected Kubernetes service account token. Cicada logs in with it through the [Kubernetes](https://developer.hashicorp.com/vault/docs/auth/kubernetes) or [JWT](https://developer.hashicorp.com/vault/docs/auth/jwt) auth method using the configured `role`. |
| **AppRole**           | `credential_id`, `credential` / `token_path` | The [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) role id, with the secret id as the credential.                                                                                                                                                                                     |
| **Token**             | `credential` / `token_path`                  | A static Vault token stored encrypted in the database, or a short lived one Vault Agent renews in a file on the Cicada host.                                                                                                                                                                              |

`auth_mount` is optional. Unset it uses `auth/approle` for AppRole and `auth/kubernetes` for a workload identity. Whichever method logs in, its policy must cover what the provider serves, see [Vault policy](#vault-policy).

### Terraform example

```hcl
# Workload identity using projected service account token, logged in at
# the Kubernetes auth mount as a role bound to the service account.
resource "cicada_provider" "vault" {
  name     = "vault"
  kind     = "Vault" # or OpenBao, identical API
  endpoint = "https://vault.example.com:8200"
  jwt_path = "/var/run/secrets/tokens/vault" # admin only
  role     = "cicada"                        # the Vault role
  # auth_mount = "auth/kubernetes"           # the default; auth/jwt accepts the same token
}

# AppRole login on a namespaced Vault, its KV v2 engine mounted at a nested path.
resource "cicada_provider" "vault_approle" {
  name           = "vault-approle"
  kind           = "Vault"
  endpoint       = "https://vault.example.com:8200"
  namespace      = "admin"                            # optional: HCP Vault Dedicated, or a Vault Enterprise namespace
  kv_mount       = "teams/a"                          # optional: key and mapping paths are then locations under this mount
  credential_id  = var.vault_role_id                  # the AppRole role id, the credential is then its secret id
  credential     = var.vault_secret_id                # or token_path = "/var/lib/cicada/vault-secret-id" (admin only)
  encryption_key = cicada_encryption_key.bootstrap.id # optional: the bootstrap key, else the default key
  # auth_mount = "auth/team-approle"                  # optional: where AppRole is mounted, default auth/approle
}

# A token Vault Agent renews in a file on the Cicada host.
resource "cicada_provider" "vault_token" {
  name       = "vault-token"
  kind       = "Vault"
  endpoint   = "https://vault.example.com:8200"
  token_path = "/run/secrets/vault-token" # admin only; or credential = var.vault_token with encryption_key
}
```

### Vault policy

The identity the provider logs in as needs a policy covering everything the provider serves. Encryption keys and secret mappings require slightly different capabilities.

```hcl title="cicada-policy.hcl"
# Encryption keys: read on every load, create at key creation. The
# wildcard covers each rotation's new path (master-key-v1, -v2, ...).
path "secret/data/cicada/*" { capabilities = ["read", "create"] }

# A Map mode mapping: its values and their change metadata.
path "secret/data/app/prod"     { capabilities = ["read"] }
path "secret/metadata/app/prod" { capabilities = ["read"] }

# A Path mode mapping: each name's value, the names and their change metadata.
path "secret/data/app/files/*"     { capabilities = ["read"] }
path "secret/metadata/app/files"   { capabilities = ["list"] }
path "secret/metadata/app/files/*" { capabilities = ["read", "list"] }
```

Write the policy, then attach it to the login the provider uses.

```bash
vault policy write cicada cicada-policy.hcl

# Workload identity: the role the provider logs in as (`role`).
vault write auth/kubernetes/role/cicada token_policies=cicada \
  bound_service_account_names=cicada bound_service_account_namespaces=cicada

# AppRole: the role whose role id is the provider's credential_id.
vault write auth/approle/role/cicada token_policies=cicada

# Token: a periodic token for Vault Agent to renew.
vault token create -policy=cicada -period=24h
```

:::info
In Path mode, the secret name inside a `[[placeholder]]` (case sensitive) becomes part of the Vault request path: `[[db/password]]` reads `{path}/db/password`. The `*` grants covers these nested secrets too.
:::

## OpenStack Key Manager (Barbican)

A `Barbican` provider connects to [OpenStack Key Manager](https://docs.openstack.org/barbican/latest/). It serves [encryption keys](./encryption.md#openstack-key-manager-barbican-keys) and [secrets](./environments.md#openstack-key-manager-barbican-secrets).

### Settings

| Setting                                      | Meaning                                                                              |
| -------------------------------------------- | ------------------------------------------------------------------------------------ |
| **Key Manager Endpoint** (`endpoint`)        | The Key Manager address, eg. `https://keymanager.example.com:9311`.                  |
| **Keystone Auth Endpoint** (`auth_endpoint`) | The identity endpoint used to authenticate, eg. `https://keystone.example.com:5000`. |

### Authentication methods

Two authentication methods fit Barbican. An application credential is most common, which is just a static id / secret stored in Cicada. Keystone's federated login can also accept a pod's projected service account token instead, on a cloud whose Keystone trusts the cluster as an identity provider.

| Method                     | Attributes                                                        | Meaning                                                                                                                                                                                                                                                                                                                                       |
| -------------------------- | ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Application credential** | `credential_id`, `credential` / `token_path`                      | The id (UUID) of a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) with access to the Key Manager, and the associated secret as the credential.                                                                                                                               |
| **Workload identity**      | `jwt_path`, `federation_idp`, `federation_protocol`, `project_id` | A token file on the Cicada host, such as a projected Kubernetes service account token, presented to Keystone's [federated login](https://docs.openstack.org/keystone/latest/admin/federation/configure_federation.html) under the identity provider and protocol ids, and scoped to `project_id`. `federation_protocol` defaults to `openid`. |

### Terraform example

```hcl
# Application credential with id and secret stored on the database.
resource "cicada_provider" "barbican" {
  name           = "openstack"
  kind           = "Barbican"
  endpoint       = "https://keymanager.example.com:9311"  # Key Manager
  auth_endpoint  = "https://keystone.example.com:5000"    # Keystone, where the credential is sent to authenticate
  credential_id  = "3a2b1c0d-9e8f-4765-b4a3-c2d1e0f9a8b7" # application credential id
  credential     = var.openstack_app_credential_secret    # or token_path = "/run/secrets/..."
  encryption_key = cicada_encryption_key.bootstrap.id
}

# Workload identity with service account token projected to a file
# presented to Keystone's federated login and scoped to the project.
resource "cicada_provider" "barbican_federated" {
  name                = "openstack-federated"
  kind                = "Barbican"
  endpoint            = "https://keymanager.example.com:9311"
  auth_endpoint       = "https://keystone.example.com:5000"
  jwt_path            = "/var/run/secrets/tokens/keystone"
  federation_idp      = "k8s"                                  # the identity provider registered in Keystone
  federation_protocol = "openid"                               # the default
  project_id          = "c1d2e3f4-5a6b-4c7d-8e9f-0a1b2c3d4e5f" # the project the token is scoped to
}
```

### Additional notes

- The credential needs the standard access to the Key Manager: listing secrets (`GET /v1/secrets`) and reading payloads (`GET /v1/secrets/{id}/payload`) for [secrets](./environments.md#openstack-key-manager-barbican-secrets), and creating secrets for [encryption keys](./encryption.md#openstack-key-manager-barbican-keys).
- Barbican secrets are static, so change detection uses the secret `href` and needs no extra permissions.

## OVH KMS

An `OvhKms` provider reaches an [OVHcloud KMS](https://www.ovhcloud.com/en/identity-security-operations/key-management-service/) domain. It serves [encryption keys](./encryption.md#ovh-kms-keys) only.

### Settings

| Setting                   | Meaning                                                                                             |
| ------------------------- | --------------------------------------------------------------------------------------------------- |
| **Endpoint** (`endpoint`) | The regional KMS REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`.                             |
| **KMS ID** (`kms_id`)     | The KMS (okms) domain id (UUID). Fixed at creation, since the wrapped keys are bound to the domain. |

### Authentication methods

A service account authenticates with its client id / secret, which are stored in Cicada and exchanged for access tokens that last an hour. An access certificate authenticates with mTLS with its PEM stored in Cicada. A bearer token works for a Personal Access Token stored in Cicada, or for a service account token which an agent renews in a file.

| Method                 | Attributes                                                                     | Meaning                                                                                                                                                                                                                                                                                                                                                                                                         |
| ---------------------- | ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Service account**    | `credential_id`, `credential` / `token_path`, `auth_endpoint`                  | The OAuth2 client id of an [OVHcloud service account](https://docs.ovhcloud.com/en/guides/account-and-service-management/account-information/authenticate-api-with-service-account) and its client secret as the credential. Cicada exchanges them at `auth_endpoint` for access tokens that last an hour. `auth_endpoint` is optional and defaults to the EU region's `https://www.ovh.com/auth/oauth2/token`. |
| **Access certificate** | `certificate` / `certificate_path`, `certificate_key` / `certificate_key_path` | A KMS [access certificate](https://docs.ovhcloud.com/en/guides/manage-and-operate/kms/okms-authentication-methods) and its private key, both PEM, for mTLS. One PEM may hold both.                                                                                                                                                                                                                              |
| **Bearer token**       | `credential` / `token_path`                                                    | A Personal Access Token stored in Cicada, or a service account access token an agent renews in a file on the Cicada host.                                                                                                                                                                                                                                                                                       |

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
  # Or files on the Cicada host, which only admins can set:
  # certificate_path     = "/run/secrets/kms-access.crt"
  # certificate_key_path = "/run/secrets/kms-access.key"
}

# Bearer token written to a file on the Cicada host and renewed by an agent.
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
