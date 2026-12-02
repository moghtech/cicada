# Environments and Secrets

A **Secret** is a key-value pair with the value stored encrypted, such as a database password, API token, or private key.

## Environments

Every secret belongs to an **environment** like `app` or `app/prod`. Secrets can be stored locally or sourced externally through [secret mappings](#external-secret-providers) on the environment. Environments can be stacked (represented by `/`), with children environments inheriting their parents' secrets.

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

| Rule                                                                          | Why                                                                                         |
| ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| One path component. No `.` or `..`, no `/`, must be unique among its siblings | The name is one segment of the environment's path, which becomes a directory in mount specs |
| At most 255 bytes                                                             | A file name's limit on most filesystems                                                     |
| None of `+`, `,`, `&`, `\|`, `;`, `?`, `=`, or a line break                   | These characters may be used in mount specs (`env=app/prod+shared`)                         |

**Secret names** are unique _within_ an environment, so the same name can exist in different environments. A secret name can be up to 1024 bytes long, and may use `/` for Vault style paths. See [name rules](./integrations/api.md#name-rules) for more details.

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

Devices consume environments directly using [environment mounts](./delivery/mounts.md#environment-mounts) and need to know when any values are updated. To this end, they use `GetEnvironmentsFingerprint` for a cheap opaque hash over an environment set's secret material. Mounts compare that instead of the values themselves to drive change detection. A mount with [`keys=`](./delivery/mounts.md#environment-spec-parameters) uses a fingerprint including only the named keys, so a change of a secret outside of the list is not considered. When a change is detected, the new contents arrive on the downstream tmpfs mount in realtime and triggers any configured [change hooks](./delivery/change-hooks.md).

:::info
Some external mappings cannot provide a fingerprint, so those secrets only update at the reconcile interval rather than realtime. This can be because the external credential is missing the required permissions, see [Credential permissions](#credential-permissions).
:::

## History and deletion

Secrets support [checkpoints](./checkpoints.md) for version history, and deleting one archives it rather than destroying it.

| Feature             | Mechanism                                                                                                                                    |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| Version history     | Every change creates a [checkpoint](./checkpoints.md). Cicada keeps the newest checkpoints only, see [Retention](./checkpoints.md#retention) |
| Undo a delete       | Deleting archives the secret, restore it from the [archive](./checkpoints.md#archive)                                                        |
| Destroy permanently | Purge the archive entry                                                                                                                      |

## Access control

[Policies](./access-control/index.md#policies) grant groups [capabilities](./access-control/index.md#capabilities) on environments. [`secret:read`](./access-control/roles-and-capabilities.md#secrets) reveals the secrets' **values**. `secret:create`, `secret:update`, `secret:rename`, `secret:move`, and `secret:delete` manage them. The `reader`, `editor`, and `writer` [roles](./access-control/roles-and-capabilities.md#roles) bundle these capabilities as required. Additionally, members of a group with a name exactly matching an environment's path may read that environment with no policy ([implied access](./access-control/index.md#implied-access)).

Creating and configuring environments requires the [`environment:` capabilities](./access-control/roles-and-capabilities.md#environments), and their secret mappings the `mapping:` ones. Nesting an environment under another requires `environment:attach` on the parent, see [Attach](./access-control/index.md#attach). Renaming or moving an environment changes its path and the paths below it, so also requires `environment:rename` or `environment:move` on each environment whose path changes, see [Naming](./access-control/index.md#naming). A move also requires `secret:read` on each side of the move.

A grant on an environment covers that environment alone. Its merged reads return the values it inherits from its parents, but the parent environments themselves stay out of reach. A direct read of a parent's secret is refused. Policies can use [subtree entries](./access-control/index.md#environment-subtree-entries) to apply grants to all children of the named environment. See [Environment subtree entries](./access-control/index.md#environment-subtree-entries).

## External Secret Providers

**Secret mappings** let environments inherit secrets from an external store, such as [Hashicorp Vault](./providers.md#vault--openbao), [OpenStack Barbican](./providers.md#openstack-key-manager-barbican), or another [Cicada Core](./providers.md#cicada). The external store is configured once as a [provider](./providers.md) and then connected with any number of environments through mappings. A mapping points to a specific location on the provider, like a Vault secret path, and maps all secrets under that path into the Cicada environment. An environment can hold any number of mappings, with their priority determined by their ordering in the mapping list.

```mermaid
flowchart LR
  ref["Reference to SECRET_NAME"] --> local["The environment's own secrets"]
  local -->|"miss"| m0["Mapping at position 0"]
  m0 -->|"miss"| m1["Mapping at position 1, ..."]
  local -->|"hit"| value["Final value, first hit wins"]
  m0 -->|"hit"| value
  m1 -->|"hit"| value
  m0 -.-|"cached per mapping"| cache["Cicada memory cache"]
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

| Mode            | `path`                                                                       | `field`                                                                     | Fetches                                           |
| --------------- | ---------------------------------------------------------------------------- | --------------------------------------------------------------------------- | ------------------------------------------------- |
| `Map` (default) | The path to a single remote secret holding every name as a `key: value` map. | Not used.                                                                   | One fetch per TTL serves all names.               |
| `Path`          | The path to a "folder" of secrets .                                          | Vault only. The key within each secret holding the value. Default: `value`. | One fetch per name per TTL, including any misses. |

The secret list of an environment also shows the names that its mappings give. These rows have a label with the name of the mapping. You cannot change these secrets in Cicada, they are stored on the external secret provider. A client with `secret:list` on the environment can see these names.

### Credential permissions

External provider credential require a few capabilities to work correctly. Reading values is the baseline. In addition:

- `Path` mode will **enumerate names** during env file exports, so the credential needs list capabilities.
- Change detection will **read change metadata** for the fingerprint, so the credential needs metadata capabilities.

The exact grants are listed under each provider kind on the [Providers](./providers.md) page, such as the [Vault policy](./providers.md#vault-policy).

### Cicada secrets

Reads the secrets from an environment on **another Cicada Core** through a [Cicada provider](./providers.md#cicada), so Cicadas can be effectively chained. A mapping serves the remote environment's **full resolved view**, including its own parents and mappings. The Cicada provider can also source [filesystems](./filesystems.md#cicada-filesystems) from the remote and use it as a [KMS](./encryption.md#cicada-keys).

#### Settings

Only **Map** mode applies to Cicada secret mappings:

| Setting                         | Meaning                                                                   |
| ------------------------------- | ------------------------------------------------------------------------- |
| **Remote Environment** (`path`) | Select one environment on the remote by path (`app/prod`) or id (`env_…`) |

The remote user needs `secret:read` on each mapped environment, see [the Cicada provider](./providers.md#cicada).

#### Terraform example

```hcl
resource "cicada_secret_mapping" "upstream_prod" {
  name        = "upstream-prod"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.upstream.id # a Cicada provider, see Providers
  path        = "app/prod"                  # the remote environment, by id (env_...) or path
  # mode      = "Map"                       # the mode defaults to "Map". Using "Path" will fail.
}
```

#### Chaining Cicadas

Mappings can chain across Cicadas, for example a Cicada `A` mapping an environment of `B` that maps one of `C`. Each request carries the ids of the Cicadas it passed through, and a Cicada finding its own id among them refuses the request with `508 Loop Detected`. Requests past **8 Cicada hops** are refused the same way. A Vault provider pointed at another Cicada's [Vault compatible API](./integrations/vault-api.md) also carries the id and hop count to perform the same checks.

### Vault / OpenBao secrets

Reads a **KV version 2** secrets engine through a [Vault / OpenBao provider](./providers.md#vault--openbao). The provider's **namespace** and **KV mount** apply to every mapping using the provider.

#### Settings

| Setting              | Mode   | Meaning                                                                                                                                                                                            |
| -------------------- | ------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **KV Path** (`path`) | `Map`  | The KV v2 secret holding the `key: value` map. It is written `sub/path` under the provider's **KV Mount**.                                                                                         |
| **KV Path** (`path`) | `Path` | The KV v2 location each name is read under, at `path/{name}`. It is written `sub/path` under the provider's **KV Mount**. `sub/path` may be omitted to read names directly under the **KV Mount**. |
| **Field** (`field`)  | `Path` | The key within each fetched KV secret holding the value. Default `value`.                                                                                                                          |

:::info
In both modes the `path` must stay under its mount. Empty, `.`, or `..` components are refused with `400`. So are `%`, `?`, `#`, `\`, and control characters.
:::

#### Terraform example

```hcl
# Path mode: each name is its own KV secret under teams/a/app/prod, so
# [[DB_PASSWORD]] reads teams/a/app/prod/DB_PASSWORD at the `password` field.
resource "cicada_secret_mapping" "vault_prod_path" {
  name        = "vault-prod-path"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.vault_approle.id # a Vault provider with kv_mount = "teams/a", see Providers
  mode        = "Path"
  path        = "app/prod" # under the KV Mount; without one, mount/sub/path
  field       = "password" # optional, default "value"
}
```

:::tip
In Path mode, the secret name inside a `[[placeholder]]` (case sensitive) becomes part of the Vault request path: `[[db/password]]` reads `{path}/db/password`.
:::

:::info
The provider's identity needs `read` on each mapping's values, and `list` and `read` on its metadata for names and change detection. See [Vault policy](./providers.md#vault-policy).
:::

### OpenStack Key Manager (Barbican) secrets

Reads secret payloads by name through an [OpenStack Key Manager (Barbican) provider](./providers.md#openstack-key-manager-barbican).

#### Settings

| Setting                      | Mode   | Meaning                                                                                                                                                                                                               |
| ---------------------------- | ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Map Secret Name** (`path`) | `Map`  | The exact name of the secret whose payload holds the `key: value` map as a JSON object or `KEY=VALUE` lines (`#` comments and blank lines are skipped).                                                               |
| **Name Prefix** (`path`)     | `Path` | Optional. This path is _prepended_ to each name, so each is read from the payload of the secret named `{prefix}{name}`, eg. `path = "cicada/"` reads `cicada/DB_PASSWORD`. Empty (the default) reads the name itself. |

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

- Barbican secrets hold a single payload, so there is no `field` to pick. `Map` mode requires the Barbican secret writer to format secrets as JSON or `KEY=VALUE` lines themselves.
- If several secrets share a name, the newest is served.
- The credential needs only the standard read access, listed under the [provider](./providers.md#openstack-key-manager-barbican).
