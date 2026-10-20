# Environments and Secrets

A **Secret** is a named value stored encrypted, such as a database password, API token, or private key.

## Environments

Every secret belongs to an **environment** like `app` or `app/prod`. Secrets can be stored locally, encrypted, or sourced externally through [secret mappings](#external-secret-providers) on the environment. Environments can be stacked (represented by `/`), with children environments inheriting their parents' secrets.

```mermaid
flowchart TB
  app["app"] -->|"inherit from app"| dev["app/dev"]
  app -->|"inherit from app"| prod["app/prod"]
  prod -.->|"apply versioned overrides"| prodv1["app/prod/v1"]
```

Secrets resolve with highest priority from the terminating child environment, followed by each parent all the way up the tree. In practice, shared variables go in `app`, while ones that differ by environment go into `app/dev` and `app/prod`.

| Environment   | `DATABASE_URI`                           | `STRIPE_KEY` | `SENTRY_DSN`                      |
| ------------- | ---------------------------------------- | ------------ | --------------------------------- |
| `app`         | _unset_                                  | _unset_      | `https://..@sentry.example.com/1` |
| `app/dev`     | `postgres://dev:dev@postgres:5432`       | `sk_test_..` | _inherited_                       |
| `app/prod`    | `postgres://prod:fa3..@pg.production.io` | _unset_      | _inherited_                       |
| `app/prod/v1` | _inherited_                              | `sk_live_..` | _inherited_                       |

```hcl
# prod lives at app/prod and inherits app's secrets beneath its own
resource "cicada_environment" "app" {
  name = "app"
}

resource "cicada_environment" "prod" {
  name   = "prod"
  parent = cicada_environment.app.id # the parent's id, not a path
}

# Shared by every stage, held once in the parent
resource "cicada_secret" "sentry_dsn" {
  name        = "SENTRY_DSN"
  environment = cicada_environment.app.id
  data        = var.sentry_dsn
}

# Differs per stage, held in the child
resource "cicada_secret" "database_uri" {
  name        = "DATABASE_URI"
  environment = cicada_environment.prod.id
  description = "Primary Postgres, read-write user"
  data        = var.prod_database_uri
}
```

### Combining environments

Environments can be combined at read time, even across environment stacks (`env=shared+app/prod`). Each environment is first expanded with all its ancestors, skipping any environment already seen in prior expansions. The resulting flat environment list applies in order. On a secret name collision between environments, the environment showing up later in the list takes precedence.

| Requested         | Applied in order, the last winning                           |
| ----------------- | ------------------------------------------------------------ |
| `app/prod`        | `app`, `app/prod`                                            |
| `app/prod+shared` | `app`, `app/prod`, `shared`                                  |
| `shared+app/prod` | `shared`, `app`, `app/prod`                                  |
| `app/prod+app`    | `app`, `app/prod`, the trailing `app` being already in place |

### Environment name rules

An environment's `name` is one path segment, and its **path** is the ancestor names joined by `/`.

| Rule                                                                   | Why                                                                                         |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| One path component: not `.` or `..`, no `/`, unique among its siblings | The name is one segment of the environment's path, which becomes a directory in mount specs |
| At most 255 bytes                                                      | A file name's limit on most filesystems                                                     |
| None of `+`, `,`, `&`, `\|`, `;`, `?`, `=` or a line break             | They separate the environment lists of mount specs (`env=app/prod+shared`)                  |

**Secret names** are unique _within_ an environment, so the same name can exist in different environments. A secret name can be up to 1024 bytes long, and may use `/` for Vault style paths. See [name rules](./ecosystem/api.md#name-rules) for more details.

## Environment files

Environments can be read and written as one `.env` file. It is the quickest way to see what an environment holds, to import and edit secrets in bulk, and to manage them as code. Suppose `app/prod` holds three secrets locally, inherits a fourth from `app`, and one (`SESSION_SECRET`) is served by an [external secret mapping](#external-secret-providers). `GetEnvironmentEnvFile` renders them ordered by name, with each secret's description as `#` comments above its entry.

```bash title="app.env"
# Primary Postgres, read-write user
DATABASE_URI=postgres://2faa63b1af89:7e328c2e2ecc@pg.production.io

# via environment 'app'
SENTRY_DSN=https://..@sentry.example.com/1

# via secret mapping 'vault-prod'
SESSION_SECRET=8f1d4c02a9

STRIPE_KEY=sk_live_..
```

Exports **include inherited and externally resolved secrets by default**, each under a comment naming where it comes from (`# via environment 'app'`, `# via secret mapping 'vault-prod'`), so it is clear where values come from. When asked for several environments, they merge last-wins, just like file interpolation.

### Writing secrets from a file

Writing goes the other way through the same file, via the UI editor, `UpdateEnvironmentEnvFile`, or the **terraform `cicada_environment_env_file` resource**. Keep the file next to your terraform config (gitignored) and hand it over with `file()`.

:::warning
Secret values end up in Terraform state, so [protect it accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data).
:::

```hcl
# Set secrets using .env files and terraform

resource "cicada_environment" "app" {
  name = "app"
}

resource "cicada_environment" "prod" {
  name   = "prod"
  parent = cicada_environment.app.id # lives at app/prod
}

resource "cicada_environment_env_file" "prod" {
  environment = cicada_environment.prod.id
  env_file    = file("${path.module}/app.env")

  # Secrets no longer in file are deleted, default 'false'
  delete_unlisted = true
}
```

- Only secrets whose value or description actually changed are written, so re-applying an unchanged file is a no-op.
- Secrets missing from the file are left alone unless `delete_unlisted` is set. Note that this will archive the secrets, requiring a later purge to delete fully. Leave it off when some secrets in the environment are managed by hand.

### Change detection

Devices consume environments directly using [environment mounts](./mounts.md#environment-mounts) and need to know when any values are updated. To this end, they use `GetEnvironmentsFingerprint` for a cheap opaque hash over an environment set's secret material. Mounts compare that instead of the values themselves to drive change detection. When a change is detected, it arrives on the downstream tmpfs in realtime, and triggers any configured [change hooks](./mounts.md#change-hooks).

:::info
Some external mappings cannot provide a fingerprint, so those secrets only update at the reconcile interval rather than realtime. This can be because the external credential is missing the required permissions, see [Credential permissions](#credential-permissions).
:::

## History and deletion

Secrets support [checkpoints](./checkpoints.md) for version history, and deleting one archives it rather than destroying it.

| Function         | Mechanism                                                                             |
| ---------------- | ------------------------------------------------------------------------------------- |
| Version history  | Every change creates a [checkpoint](./checkpoints.md)                                 |
| Undo a delete    | Deleting archives the secret, restore it from the [archive](./checkpoints.md#archive) |
| Destroy for good | Purge the archive entry                                                               |

## Access control

[Policies](./access-control.md#policies) grant groups the right to read an environment's secrets, **values included**, and optionally includes the write grant (`secret_write`). Additionally, a group with a name exactly matching an environment's path can read the environment with no policy ([implied access](./access-control.md#implied-access)). Grants flow _up_ the environment stack, from child to parent, but never down. This means an `app/prod` grant also includes an `app` environment grant, but not the other way around. Creating and configuring environments is admin-only.

## External Secret Providers

**Secret Providers** allow environments to inherit from external stores like Hashicorp Vault or OpenStack Barbican. Once the provider is set up, configure **Secret Mappings** to connect specific secret paths on the provider with Cicada environments. An environment holds any number of mappings, with their priority determined by their ordering in the mapping list (lowest first).

```mermaid
flowchart LR
  ref["a reference to SECRET_NAME"] --> local["the environment's own secrets"]
  local -->|"miss"| m0["mapping at position 0"]
  m0 -->|"miss"| m1["mapping at position 1, ..."]
  local -->|"hit"| value["final value, first hit wins"]
  m0 -->|"hit"| value
  m1 -->|"hit"| value
  m0 -.-|"cached per mapping for cache_ttl_secs"| cache["Core memory cache"]
```

```hcl
resource "cicada_secret_provider" "vault" {
  name     = "vault"
  kind     = "Vault" # or OpenBao, identical API
  endpoint = "https://vault.example.com:8200"
  # Exactly one of `credential` (stored encrypted on the Cicada
  # database) / `token_path` (file on the Core host, super admin):
  credential = var.vault_token
  # token_path = "/var/lib/cicada/vault-token"
}

# The KV v2 secret at secret/app/prod holds every name as a key to value map
resource "cicada_secret_mapping" "vault_prod" {
  name            = "vault-prod"
  environment     = cicada_environment.prod.id
  secret_provider = cicada_secret_provider.vault.id
  position        = 0 # the default
  mode            = "Map"
  path            = "secret/app/prod"
}
```

### Modes

Mappings resolve names in one of two **modes**. What `path` and `field` mean depends on the provider's kind, listed under each kind below.

| Mode            | `path`                                                        | `field`                                                                            | Fetches                                          |
| --------------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------------- | ------------------------------------------------ |
| `Map` (default) | The one remote secret holding every name as a key → value map | Not used                                                                           | One fetch per TTL serves all names               |
| `Path`          | The location each name has its own remote secret under        | Vault only. The key within each fetched secret holding the value. Default: `value` | One fetch per name per TTL, including any misses |

### Credentials

A provider holds its kind's connection settings plus a credential, which can be supplied two ways. A Vault, Barbican or Cicada provider can log in with a workload identity instead, and then holds no credential.

| Credential storage                                        | How it is kept and used                                                                                                                                                                                                                                                                                                             |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Encrypted on the database** (`credential`), the default | Envelope encrypted under one of your encryption keys like any secret, managed through the API / UI, and write-only, so reads never return it.                                                                                                                                                                                       |
| **A file on the Core host** (`token_path`)                | Read on use, so it can be rotated externally by a Vault agent sidecar or a mounted Kubernetes secret without touching the API. Setting or changing the path takes a super admin, since Core sends the file's contents to the provider's endpoint (see [Paths on the Core host](./access-control.md#paths-on-the-core-host)).        |
| **A workload identity** (`jwt_path`)                      | A token file the platform issues and rotates, such as a projected Kubernetes service account token, read on use. The provider logs in with it and stores no credential: a Vault JWT login, Keystone's federated login, or the remote Core's token exchange, see each kind. Setting the path takes a super admin, like `token_path`. |

### Endpoints

Endpoints are plain base URLs. [Filesystem providers](./filesystems.md) and [key providers](./encryption.md#external-keys) follow the same rules.

| Endpoint                                  | Accepted                                                                                                                                                                                                                                                                                 |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `https://vault.example.com:8200`          | Yes                                                                                                                                                                                                                                                                                      |
| `http://openbao.svc:8200`                 | Yes, plain `http://` stays allowed for in-cluster OpenBao and for Cicada Cores, secret and [filesystem](./filesystems.md#cicada-filesystems) providers alike (mind the [warning](#cicada-secrets) for Cicada). A [git filesystem provider](./filesystems.md#git-filesystems) refuses it. |
| `https://user:password@vault.example.com` | No, the credential belongs in the credential field, where it is encrypted and kept out of logs.                                                                                                                                                                                          |

Changing a provider's `endpoint`, or a Barbican provider's `auth_endpoint`, needs its credential provided again in the same update. See [Changing a provider's endpoint](./access-control.md#changing-a-providers-endpoint).

### Credential permissions

External provider credential require a few capabilities to work correctly. Reading values is the baseline. In addition:

- `Path` mode will **enumerate names** during env file exports, so the credential needs list capabilities.
- Change detection will **read change metadata** for the fingerprint, so the credential needs metadata capabilities.

The exact grants are listed under each provider kind below.

### Vault / OpenBao secrets

Reads a **KV version 2** secrets engine in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) (identical API).

#### Settings

| Setting                                                                 | On       | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----------------------------------------------------------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Vault Address** (`endpoint`)                                          | provider | The server address, eg. `https://vault.example.com:8200`.                                                                                                                                                                                                                                                                                                                                                                                                                     |
| **Namespace** (`namespace`)                                             | provider | Optional. The [namespace](https://developer.hashicorp.com/vault/docs/enterprise/namespaces) the provider works in, sent as `X-Vault-Namespace` with every request, the AppRole login included. Use `admin` on HCP Vault Dedicated, or a nested one such as `admin/team-a` on Vault Enterprise. If unset, will use the `root` namespace.                                                                                                                                       |
| **KV Mount** (`kv_mount`)                                               | provider | Optional. The path the KV v2 secrets engine is mounted at, for a mount at a nested path such as `teams/a`: each mapping's `path` is then the location under it. Unset, the first segment of a mapping's `path` names the mount.                                                                                                                                                                                                                                               |
| **AppRole Role ID** (`credential_id`)                                   | provider | Optional. Set it to authenticate via [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) instead of a static token, in which case the credential holds the **secret id**.                                                                                                                                                                                                                                                                                      |
| **Auth Mount** (`auth_mount`)                                           | provider | Optional. The path the auth method is mounted at, `auth/` included, for the AppRole login or the JWT login: Core logs in at `{auth_mount}/login`. Unset, `auth/approle` for AppRole and `auth/kubernetes` for a JWT.                                                                                                                                                                                                                                                          |
| **Vault token**, or the AppRole secret id (`credential` / `token_path`) | provider | Supplied inline (encrypted under an encryption key) or as a file path on the **Core host**.                                                                                                                                                                                                                                                                                                                                                                                   |
| **Workload identity** (`jwt_path`)                                      | provider | Optional. A token file on the **Core host**, such as a projected Kubernetes service account token. Core logs in with it at the auth mount through the [Kubernetes](https://developer.hashicorp.com/vault/docs/auth/kubernetes) or [JWT](https://developer.hashicorp.com/vault/docs/auth/jwt) auth method, as **Role**. The provider then holds no token. Setting the path takes a super admin.                                                                                |
| **Role** (`role`)                                                       | provider | With a workload identity. The name of the role the JWT login uses.                                                                                                                                                                                                                                                                                                                                                                                                            |
| **KV Path** (`path`)                                                    | mapping  | The KV v2 location, `mount/sub/path`, or with a **KV Mount** the location under it, `sub/path`. In Map mode the KV secret there holds the name → value map. In Path mode each name is read at `path/{name}`, and `sub/path` may be omitted to read names directly under the mount (under a KV Mount, the whole `path`). It stays under its mount like a Vault key's location: empty, `.` or `..` components and `%`, `?`, `#`, `\` or control characters are refused (`400`). |
| **Field** (`field`)                                                     | mapping  | Path mode only. The key within each fetched KV secret holding the value. Default `value`.                                                                                                                                                                                                                                                                                                                                                                                     |

#### Terraform example

Three logins fit Vault. A workload identity stores nothing: the pod's projected service account token logs in through the Kubernetes auth method. AppRole stores the role's secret id in Cicada. A token works for a static token stored in Cicada, or for a short lived one that Vault Agent renews in a file on the Core host.

```hcl
# A workload identity: the projected service account token, logged in at
# the Kubernetes auth mount as a role bound to the service account.
resource "cicada_secret_provider" "vault" {
  name     = "vault"
  kind     = "Vault" # or OpenBao, identical API
  endpoint = "https://vault.example.com:8200"
  jwt_path = "/var/run/secrets/tokens/vault" # super admin
  role     = "cicada"                        # the Vault role
  # auth_mount = "auth/kubernetes"           # the default; auth/jwt takes the same login
}

# AppRole login on a namespaced Vault, its KV v2 engine mounted at a nested path.
resource "cicada_secret_provider" "vault_approle" {
  name          = "vault-approle"
  kind          = "Vault"
  endpoint      = "https://vault.example.com:8200"
  namespace     = "admin"             # optional: HCP Vault Dedicated, or a Vault Enterprise namespace
  kv_mount      = "teams/a"           # optional: mapping paths are then locations under this mount
  credential_id = var.vault_role_id   # the AppRole role id, the credential is then its secret id
  credential    = var.vault_secret_id # or token_path = "/var/lib/cicada/vault-secret-id" (super admin)
  # auth_mount = "auth/team-approle" # optional: where AppRole is mounted, default auth/approle
}

# A token Vault Agent renews in a file on the Core host.
resource "cicada_secret_provider" "vault_token" {
  name       = "vault-token"
  kind       = "Vault"
  endpoint   = "https://vault.example.com:8200"
  token_path = "/run/secrets/vault-token" # super admin; or credential = var.vault_token
}

# Path mode: each name is its own KV secret under teams/a/app/prod, so
# [[DB_PASSWORD]] reads teams/a/app/prod/DB_PASSWORD, its `password` field.
resource "cicada_secret_mapping" "vault_prod_path" {
  name            = "vault-prod-path"
  environment     = cicada_environment.prod.id
  secret_provider = cicada_secret_provider.vault_approle.id
  mode            = "Path"
  path            = "app/prod" # under the KV Mount; without one, mount/sub/path
  field           = "password" # optional, default "value"
}
```

:::info
In Path mode, the secret name inside a `[[placeholder]]` becomes part of the Vault request path: `[[db/password]]` reads `{path}/db/password`. Every `/`-separated component must be non-empty, and not `.` or `..`, and the name must not contain `%`, `?`, `#`, `\` or control characters (tabs, line breaks). An invalid name never reaches the provider so always resolves to nothing.
:::

#### Vault token policy

The vault token's policy needs the following capabilities on all paths used in mappings.

| Purpose                       | Capability                                                                                                                                |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Values in Map mode            | `read` on `{mount}/data/{sub/path}`                                                                                                       |
| Values in Path mode           | `read` on `{mount}/data/{sub/path}/*`                                                                                                     |
| Name enumeration in Path mode | `list` on `{mount}/metadata/{sub/path}`                                                                                                   |
| Change metadata in Map mode   | `read` on `{mount}/metadata/{sub/path}`                                                                                                   |
| Change metadata in Path mode  | `list` on `{mount}/metadata/{sub/path}`, and `read` and `list` on `{mount}/metadata/{sub/path}/*` (its folders are listed too, see below) |

A complete Path mode policy for `secret/app` looks like this.

```hcl
path "secret/data/app/*"     { capabilities = ["read"] }
path "secret/metadata/app"   { capabilities = ["list"] }
path "secret/metadata/app/*" { capabilities = ["read", "list"] }
```

Note that a Path mode placeholder may name a nested secret (`[[db/password]]` reads `{path}/db/password`), so the mapping's change metadata should cover nested secrets too.

A Map mode mapping at `secret/app` needs this instead.

```hcl
path "secret/data/app"     { capabilities = ["read"] }
path "secret/metadata/app" { capabilities = ["read"] }
```

### OpenStack Key Manager (Barbican) secrets

Reads secret payloads by name from an [OpenStack Key Manager (Barbican)](https://docs.openstack.org/barbican/latest/).

#### Settings

| Setting                                                                | On       | Meaning                                                                                                                                                                                                                                                                                                                       |
| ---------------------------------------------------------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Key Manager Endpoint** (`endpoint`)                                  | provider | eg. `https://keymanager.example.com:9311`.                                                                                                                                                                                                                                                                                    |
| **Keystone Auth Endpoint** (`auth_endpoint`)                           | provider | The identity endpoint used to authenticate, eg. `https://keystone.example.com:5000`.                                                                                                                                                                                                                                          |
| **Application Credential ID** (`credential_id`)                        | provider | The id (UUID) of a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) with access to the Key Manager. Not used with a workload identity.                                                                                                                         |
| **Application credential secret** (`credential` / `token_path`)        | provider | Supplied inline (encrypted under an encryption key) or as a file path on the **Core host**.                                                                                                                                                                                                                                   |
| **Workload identity** (`jwt_path`)                                     | provider | Optional. A token file on the **Core host**, such as a projected Kubernetes service account token, presented to Keystone's [federated login](https://docs.openstack.org/keystone/latest/admin/federation/configure_federation.html). The provider then holds no application credential. Setting the path takes a super admin. |
| **Federation** (`federation_idp`, `federation_protocol`, `project_id`) | provider | With a workload identity. The identity provider and protocol ids of the federated login, and the project the Keystone token is scoped to. `federation_protocol` defaults to `openid`.                                                                                                                                         |
| **Map Secret Name** (`path`, Map mode)                                 | mapping  | The exact name of the secret whose payload holds the name → value map, as a JSON object or `KEY=VALUE` lines (`#` comments and blank lines skipped).                                                                                                                                                                          |
| **Name Prefix** (`path`, Path mode)                                    | mapping  | Optional, prepended to each name, so each is read from the payload of the secret named `{prefix}{name}`, eg. `cicada/DB_PASSWORD`. Empty reads the name itself.                                                                                                                                                               |

#### Terraform example

Two logins fit Barbican. An application credential is the usual choice, a static id and secret stored in Cicada. Keystone's federated login takes the pod's projected service account token instead, on a cloud whose Keystone trusts the cluster as an identity provider.

```hcl
# An application credential: its id and secret, stored on the database.
resource "cicada_secret_provider" "barbican" {
  name          = "openstack"
  kind          = "Barbican"
  endpoint      = "https://keymanager.example.com:9311"  # Key Manager
  auth_endpoint = "https://keystone.example.com:5000"    # Keystone, where the credential is sent to authenticate
  credential_id = "3a2b1c0d-9e8f-4765-b4a3-c2d1e0f9a8b7" # application credential id
  credential    = var.openstack_app_credential_secret    # or token_path = "/run/secrets/..." (super admin)
}

# A workload identity: the projected service account token, presented to
# Keystone's federated login and scoped to the project.
resource "cicada_secret_provider" "barbican_federated" {
  name                = "openstack-federated"
  kind                = "Barbican"
  endpoint            = "https://keymanager.example.com:9311"
  auth_endpoint       = "https://keystone.example.com:5000"
  jwt_path            = "/var/run/secrets/tokens/keystone"     # super admin
  federation_idp      = "k8s"                                  # the identity provider registered in Keystone
  federation_protocol = "openid"                               # the default
  project_id          = "c1d2e3f4-5a6b-4c7d-8e9f-0a1b2c3d4e5f" # the project the token is scoped to
}

# Map mode: the payload of the secret named app-prod-env holds every name,
# as a JSON object or KEY=VALUE lines.
resource "cicada_secret_mapping" "barbican_prod" {
  name            = "barbican-prod"
  environment     = cicada_environment.prod.id
  secret_provider = cicada_secret_provider.barbican.id
  mode            = "Map"
  path            = "app-prod-env" # the exact secret name
}

# Path mode: one secret per name under a prefix, so [[DB_PASSWORD]] reads
# the payload of the secret named app/prod/DB_PASSWORD. Tried after the
# Map mode mapping (position 1).
resource "cicada_secret_mapping" "barbican_prod_each" {
  name            = "barbican-prod-each"
  environment     = cicada_environment.prod.id
  secret_provider = cicada_secret_provider.barbican.id
  position        = 1
  mode            = "Path"
  path            = "app/prod/" # the name prefix; empty reads each name itself
}
```

- Barbican secrets hold a single payload, so there is no `field` to pick.
- If several secrets share a name, the newest is served.
- The application credential needs only the standard read access
  - Listing secrets (`GET /v1/secrets`)
  - Reading payloads (`GET /v1/secrets/{id}/payload`).
  - Since Barbican secrets are static, fingerprinting uses the secret `href` and needs no extra permissions.

### Cicada secrets

Reads the secrets from an environment on another Cicada Core, so Cores can be effectively chained. A mapping serves the remote environment's **full resolved view**, the same as an env file export. A remote Core can also act as a [filesystem provider](./filesystems.md#cicada-filesystems) or an [encryption key provider](./encryption.md#cicada-keys) (KMS).

#### Settings

| Setting                                                         | On       | Meaning                                                                                                                                                                                                                                                          |
| --------------------------------------------------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Cicada Core Address** (`endpoint`)                            | provider | The remote Core's base URL, `http://` or `https://` (prefer https, see the warning below), eg. `https://cicada.example.com`, without a query or fragment. It must be another Core: an address reaching this Core itself is refused with `400`.                   |
| **Auth** (`credential_id`)                                      | provider | Chooses how the provider authenticates. **API Key** mode sets the remote **API Key** (`K_…_K`), **Signing Key** mode leaves it empty, and so does **Workload Identity** mode, which sets `jwt_path` instead. `auth_endpoint` does not apply.                     |
| **API Secret** or **Signing Key** (`credential` / `token_path`) | provider | The API key's secret, or the signing key's private key, supplied inline (encrypted under an encryption key) or as a file path on the **Core host**.                                                                                                              |
| **Remote Environment** (`path`)                                 | mapping  | One environment on the remote, by id (`env_…`) or path (`app/prod`), trimmed of surrounding whitespace and `/`. Prefer the id: a path follows the remote's renames, so once that environment moves and another takes its path, the mapping serves the other one. |
| **Mode**                                                        | mapping  | Only **Map** mode applies, with the remote environment as the map. Path mode and `field` are refused with `400`.                                                                                                                                                 |

#### Terraform example

The provider authenticates as a dedicated non-admin user of the remote, granted read on exactly the sourced environments. Three logins fit. A workload identity stores nothing, a trusted issuer rule on the remote names the user. An API key of that user stores its secret in Cicada. A signing key of that user never leaves this Core.

```hcl
# A workload identity: the projected service account token, exchanged at
# the remote for a short lived Cicada token.
resource "cicada_secret_provider" "upstream" {
  name     = "upstream"
  kind     = "Cicada"
  endpoint = "https://cicada.upstream.example.com"
  jwt_path = "/var/run/secrets/tokens/cicada" # super admin
}

# An API key of the remote user, with its secret.
resource "cicada_secret_provider" "upstream_api_key" {
  name          = "upstream-api-key"
  kind          = "Cicada"
  endpoint      = "https://cicada.upstream.example.com"
  credential_id = var.upstream_api_key    # K_..._K
  credential    = var.upstream_api_secret # S_..._S
}

# A signing key of the remote user: every request is signed here.
resource "cicada_secret_provider" "upstream_signing" {
  name       = "upstream-signing"
  kind       = "Cicada"
  endpoint   = "https://cicada.upstream.example.com"
  credential = var.upstream_signing_key # the signing key's private key, no credential_id
}

resource "cicada_secret_mapping" "upstream_prod" {
  name            = "upstream-prod"
  environment     = cicada_environment.prod.id
  secret_provider = cicada_secret_provider.upstream.id
  mode            = "Map"      # the only mode for Cicada
  path            = "app/prod" # the remote environment, by id (env_...) or path
}
```

:::warning
Over plain `http://`, the secret values cross the network unencrypted, and anyone on the network path can forge responses. In API key mode, the API secret and the tokens travel in cleartext as well. A signing key keeps the credential off the wire, but not the values. **In any case, use https wherever possible**. Core logs a warning for any Cicada provider on `http://`, and the UI shows an alert indicator as well.
:::

#### Auth modes

The provider acts on the remote Cicada as a user, using either a signing key or an api key to authenticate.

| Mode              | `credential_id`      | Credential                                                                                                                | Exposure                                                                                                                                                                                                                                                     |
| ----------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Signing key       | _empty_              | the private key of one of the remote user's [signing keys](./ecosystem/api.md#signing-keys)                               | Each request is signed for the host of the remote Core's address, and the private key never leaves the local Core.                                                                                                                                           |
| API key           | The API key, `K_…_K` | The API secret, `S_…_S`                                                                                                   | The secret is sent only to the remote's `CreateApiToken` endpoint, which returns a one hour [API token](./ecosystem/api.md#short-lived-api-tokens) used for subsequent requests.                                                                             |
| Workload identity | _empty_              | none: `jwt_path` names a token file the platform issues and rotates, such as a projected Kubernetes service account token | The token is exchanged at the remote's `/auth/token` for a short-lived Cicada token, and a [trusted issuer](./setup/authentication.mdx#trusted-issuers) rule on the remote names the workload user. Nothing is stored. Setting the path takes a super admin. |

See [Remote Cicada identities](./access-control.md#remote-cicada-identities) for setting up the remote user and its keys.

#### Changing or rotating the credential

Changing `credential_id` to another API key or mode also needs the `credential` again in the same update. The reasoning is the same as for an [endpoint change](./access-control.md#changing-a-providers-endpoint), since the stored credential belongs to the old key or mode. Creating or updating a provider will test the credentials, and a failure to authenticate refuses the request. A remote user with admin rights is logged as a warning, since the provider only needs read grants.

To rotate credentials without a gap:

1. Create a new credential for the remote user.
2. Send the new `credential_id` and credential in one update.
3. Delete the old key on the remote (cuts off any active tokens).

#### Chaining Cicadas

Mappings can chain across Cores, `A` mapping an environment of `B` that maps one of `C`. Each request carries the ids of the Cores it passed through, and a Core finding its own id among them refuses the request with `508 Loop Detected`. Requests past **8 Core hops** are refused the same way. A Vault provider pointed at another Core's [Vault compatible API](./ecosystem/vault-api.md) also carries the id and hop count to perform the same checks.
