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

**Secret mappings** let environments inherit secrets from an external store, such as Hashicorp Vault, OpenStack Barbican or another Cicada Core. The store is a [provider](./providers.md), configured once with its endpoint and credential, and a mapping connects one location on it with one environment. An environment holds any number of mappings, with their priority determined by their ordering in the mapping list (lowest first).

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
# The KV v2 secret at secret/app/prod holds every name as a key to value map
resource "cicada_secret_mapping" "vault_prod" {
  name        = "vault-prod"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.vault.id # a Vault provider, see Providers
  position    = 0                        # the default
  mode        = "Map"
  path        = "secret/app/prod"
}
```

### Modes

Mappings resolve names in one of two **modes**. What `path` and `field` mean depends on the provider's kind, listed under each kind below.

| Mode            | `path`                                                        | `field`                                                                            | Fetches                                          |
| --------------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------------- | ------------------------------------------------ |
| `Map` (default) | The one remote secret holding every name as a key → value map | Not used                                                                           | One fetch per TTL serves all names               |
| `Path`          | The location each name has its own remote secret under        | Vault only. The key within each fetched secret holding the value. Default: `value` | One fetch per name per TTL, including any misses |

A mapping's provider holds the connection and the credential, and serves the values it fetched from a memory cache for its `cache_ttl_secs`. Setting one up, its authentication methods and the rules for changing its endpoint or credential are on the [Providers](./providers.md) page. A provider whose kind serves no secrets, such as a git host, is refused with `400`.

### Credential permissions

External provider credential require a few capabilities to work correctly. Reading values is the baseline. In addition:

- `Path` mode will **enumerate names** during env file exports, so the credential needs list capabilities.
- Change detection will **read change metadata** for the fingerprint, so the credential needs metadata capabilities.

The exact grants are listed under each provider kind below.

### Vault / OpenBao secrets

Reads a **KV version 2** secrets engine through a [Vault / OpenBao provider](./providers.md#vault--openbao). The provider's namespace and KV mount apply to every mapping on it.

#### Settings

| Setting              | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **KV Path** (`path`) | The KV v2 location, `mount/sub/path`, or with a **KV Mount** on the provider the location under it, `sub/path`. In Map mode the KV secret there holds the name → value map. In Path mode each name is read at `path/{name}`, and `sub/path` may be omitted to read names directly under the mount (under a KV Mount, the whole `path`). It stays under its mount like a Vault key's location: empty, `.` or `..` components and `%`, `?`, `#`, `\` or control characters are refused (`400`). |
| **Field** (`field`)  | Path mode only. The key within each fetched KV secret holding the value. Default `value`.                                                                                                                                                                                                                                                                                                                                                                                                     |

#### Terraform example

```hcl
# Path mode: each name is its own KV secret under teams/a/app/prod, so
# [[DB_PASSWORD]] reads teams/a/app/prod/DB_PASSWORD, its `password` field.
resource "cicada_secret_mapping" "vault_prod_path" {
  name        = "vault-prod-path"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.vault_approle.id # a Vault provider with kv_mount = "teams/a", see Providers
  mode        = "Path"
  path        = "app/prod" # under the KV Mount; without one, mount/sub/path
  field       = "password" # optional, default "value"
}
```

:::info
In Path mode, the secret name inside a `[[placeholder]]` becomes part of the Vault request path: `[[db/password]]` reads `{path}/db/password`. Every `/`-separated component must be non-empty, and not `.` or `..`, and the name must not contain `%`, `?`, `#`, `\` or control characters (tabs, line breaks). An invalid name never reaches the provider so always resolves to nothing.
:::

#### Vault token policy

The token the provider's [authentication method](./providers.md#vault--openbao) ends in needs the following capabilities on all paths used in mappings.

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

Reads secret payloads by name through an [OpenStack Key Manager (Barbican) provider](./providers.md#openstack-key-manager-barbican).

#### Settings

| Setting                                | Meaning                                                                                                                                                         |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Map Secret Name** (`path`, Map mode) | The exact name of the secret whose payload holds the name → value map, as a JSON object or `KEY=VALUE` lines (`#` comments and blank lines skipped).            |
| **Name Prefix** (`path`, Path mode)    | Optional, prepended to each name, so each is read from the payload of the secret named `{prefix}{name}`, eg. `cicada/DB_PASSWORD`. Empty reads the name itself. |

#### Terraform example

```hcl
# Map mode: the payload of the secret named app-prod-env holds every name,
# as a JSON object or KEY=VALUE lines.
resource "cicada_secret_mapping" "barbican_prod" {
  name        = "barbican-prod"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.barbican.id # a Barbican provider, see Providers
  mode        = "Map"
  path        = "app-prod-env" # the exact secret name
}

# Path mode: one secret per name under a prefix, so [[DB_PASSWORD]] reads
# the payload of the secret named app/prod/DB_PASSWORD. Tried after the
# Map mode mapping (position 1).
resource "cicada_secret_mapping" "barbican_prod_each" {
  name        = "barbican-prod-each"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.barbican.id
  position    = 1
  mode        = "Path"
  path        = "app/prod/" # the name prefix; empty reads each name itself
}
```

- Barbican secrets hold a single payload, so there is no `field` to pick.
- If several secrets share a name, the newest is served.
- The credential needs only the standard read access, listed under the [provider](./providers.md#openstack-key-manager-barbican).

### Cicada secrets

Reads the secrets from an environment on another Cicada Core through a [Cicada provider](./providers.md#cicada), so Cores can be effectively chained. A mapping serves the remote environment's **full resolved view**, the same as an env file export. The same provider can also source [filesystems](./filesystems.md#cicada-filesystems) from the remote and use it as a [KMS](./encryption.md#cicada-keys).

#### Settings

| Setting                         | Meaning                                                                                                                                                                                                                                                          |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Remote Environment** (`path`) | One environment on the remote, by id (`env_…`) or path (`app/prod`), trimmed of surrounding whitespace and `/`. Prefer the id: a path follows the remote's renames, so once that environment moves and another takes its path, the mapping serves the other one. |
| **Mode**                        | Only **Map** mode applies, with the remote environment as the map. Path mode and `field` are refused with `400`.                                                                                                                                                 |

The remote user needs read on each mapped environment, see [Remote Cicada identities](./access-control.md#remote-cicada-identities).

#### Terraform example

```hcl
resource "cicada_secret_mapping" "upstream_prod" {
  name        = "upstream-prod"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.upstream.id # a Cicada provider, see Providers
  mode        = "Map"                       # the only mode for Cicada
  path        = "app/prod"                  # the remote environment, by id (env_...) or path
}
```

#### Chaining Cicadas

Mappings can chain across Cores, `A` mapping an environment of `B` that maps one of `C`. Each request carries the ids of the Cores it passed through, and a Core finding its own id among them refuses the request with `508 Loop Detected`. Requests past **8 Core hops** are refused the same way. A Vault provider pointed at another Core's [Vault compatible API](./ecosystem/vault-api.md) also carries the id and hop count to perform the same checks.
