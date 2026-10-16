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
- Values end up in terraform state like any secret-holding resource, so [protect the state accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data).

### Change detection

Devices consume environments directly using [environment file mounts](./mounts.md#environment-file-mounts) and need to know when any values are updated. To this end, they use `GetEnvironmentsFingerprint` for a cheap opaque hash over an environment set's secret material. Mounts compare that instead of the values themselves to drive change detection. When a change is detected, it arrives on the downstream tmpfs in realtime, and triggers any configured [change hooks](./mounts.md#change-hooks).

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

A provider holds its kind's connection settings plus a credential, which can be supplied two ways.

| Credential storage                                        | How it is kept and used                                                                                                                                                                                                                                                                                                      |
| --------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Encrypted on the database** (`credential`), the default | Envelope encrypted under one of your encryption keys like any secret, managed through the API / UI, and write-only, so reads never return it.                                                                                                                                                                                |
| **A file on the Core host** (`token_path`)                | Read on use, so it can be rotated externally by a Vault agent sidecar or a mounted Kubernetes secret without touching the API. Setting or changing the path takes a super admin, since Core sends the file's contents to the provider's endpoint (see [Paths on the Core host](./access-control.md#paths-on-the-core-host)). |

### Endpoints

Endpoints are plain base URLs. [Filesystem providers](./filesystems.md) and [key providers](./encryption.md#key-providers) follow the same rules.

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

| Setting                                                                 | On       | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----------------------------------------------------------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Vault Address** (`endpoint`)                                          | provider | The server address, eg. `https://vault.example.com:8200`.                                                                                                                                                                                                                                                                                                                                                                                                                     |
| **Namespace** (`namespace`)                                             | provider | Optional. The [namespace](https://developer.hashicorp.com/vault/docs/enterprise/namespaces) the provider works in, sent as `X-Vault-Namespace` with every request, the AppRole login included. Use `admin` on HCP Vault Dedicated, or a nested one such as `admin/team-a` on Vault Enterprise. If unset, will use the `root` namespace.                                                                                                                                       |
| **KV Mount** (`kv_mount`)                                               | provider | Optional. The path the KV v2 secrets engine is mounted at, for a mount at a nested path such as `teams/a`: each mapping's `path` is then the location under it. Unset, the first segment of a mapping's `path` names the mount.                                                                                                                                                                                                                                               |
| **AppRole Role ID** (`credential_id`)                                   | provider | Optional. Set it to authenticate via [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) instead of a static token, in which case the credential holds the **secret id**.                                                                                                                                                                                                                                                                                      |
| **AppRole Mount** (`approle_mount`)                                     | provider | Optional. The path the AppRole auth method is mounted at, `auth/` included: Core logs in at `{approle_mount}/login`. Unset, `auth/approle`.                                                                                                                                                                                                                                                                                                                                   |
| **Vault token**, or the AppRole secret id (`credential` / `token_path`) | provider | Supplied inline (encrypted under an encryption key) or as a file path on the **Core host**.                                                                                                                                                                                                                                                                                                                                                                                   |
| **KV Path** (`path`)                                                    | mapping  | The KV v2 location, `mount/sub/path`, or with a **KV Mount** the location under it, `sub/path`. In Map mode the KV secret there holds the name → value map. In Path mode each name is read at `path/{name}`, and `sub/path` may be omitted to read names directly under the mount (under a KV Mount, the whole `path`). It stays under its mount like a Vault key's location: empty, `.` or `..` components and `%`, `?`, `#`, `\` or control characters are refused (`400`). |
| **Field** (`field`)                                                     | mapping  | Path mode only. The key within each fetched KV secret holding the value. Default `value`.                                                                                                                                                                                                                                                                                                                                                                                     |

:::info
In Path mode, the secret name inside a `[[placeholder]]` becomes part of the Vault request path: `[[db/password]]` reads `{path}/db/password`. Every `/`-separated component must be non-empty, and not `.` or `..`, and the name must not contain `%`, `?`, `#`, `\` or control characters (tabs, line breaks). An invalid name never reaches the provider so always resolves to nothing.
:::

#### Vault token policy

The vault token's policy needs the capabilities its mappings actually use (per mapping, with `path` = `mount/sub/path`, or `{kv_mount}/{path}` under a KV Mount). In a namespace the policy lives in that namespace, and its paths are relative to it.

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

A Path mode placeholder may name a nested secret (`[[db/password]]` reads `{path}/db/password`), so the mapping's change metadata covers nested secrets too: Core walks the location's folders, breadth first, and a rotated nested secret moves the [fingerprint](#change-detection) like a top-level one.

A Map mode mapping at `secret/app` needs this instead.

```hcl
path "secret/data/app"     { capabilities = ["read"] }
path "secret/metadata/app" { capabilities = ["read"] }
```

The connectivity probe (provider create, **Test Provider**) only calls `auth/token/lookup-self`, which every token may do, after the AppRole login when one is configured.

<details>
<summary>Bounds of the nested secret walk, and what name enumeration lists</summary>

The walk is bounded like a synced tree's: at most 100,000 entries listed, 256 folders deep and 256 MiB of names. Past a bound (or without `list` on the folders) the mapping has no change metadata, the fingerprint is `volatile`, and devices read the environment in full instead of trusting it. Name enumeration (the [env file](#environment-files) export) stays the location's own names.

</details>

### OpenStack Key Manager (Barbican) secrets

Reads secret payloads by name from an [OpenStack Key Manager (Barbican)](https://docs.openstack.org/barbican/latest/).

| Setting                                                         | On       | Meaning                                                                                                                                                            |
| --------------------------------------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Key Manager Endpoint** (`endpoint`)                           | provider | eg. `https://keymanager.example.com:9311`.                                                                                                                         |
| **Keystone Auth Endpoint** (`auth_endpoint`)                    | provider | The identity endpoint used to authenticate, eg. `https://keystone.example.com:5000`.                                                                               |
| **Application Credential ID** (`credential_id`)                 | provider | The id (UUID) of a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) with access to the Key Manager. |
| **Application credential secret** (`credential` / `token_path`) | provider | Supplied inline (encrypted under an encryption key) or as a file path on the **Core host**.                                                                        |
| **Map Secret Name** (`path`, Map mode)                          | mapping  | The exact name of the secret whose payload holds the name → value map, as a JSON object or `KEY=VALUE` lines (`#` comments and blank lines skipped).               |
| **Name Prefix** (`path`, Path mode)                             | mapping  | Optional, prepended to each name, so each is read from the payload of the secret named `{prefix}{name}`, eg. `cicada/DB_PASSWORD`. Empty reads the name itself.    |

- Barbican secrets hold a single payload, so there is no `field` to pick. Where several secrets share a name (every stored version is its own secret), the newest is served.
- Names travel as a query parameter and are exact-matched client-side, needing no path checking.
- The application credential needs only the standard read access: listing secrets (`GET /v1/secrets`, which also backs the by-name lookup) and reading payloads (`GET /v1/secrets/{id}/payload`). Name enumeration and change metadata reuse the listing, so Barbican needs nothing extra.
- The connectivity probe is a Keystone login plus a one-item listing, exercising that same access.

### Cicada secrets

Reads the secrets of an environment on another Cicada Core, through that Core's own API, so Cores can be layered, one holding what several others share. A mapping serves the remote environment's **full resolved view**, what an env file export of it holds. A remote Core can also act as a KMS, wrapping the master keys of its External [encryption keys](./encryption.md#cicada-keys), through a Cicada **key provider** with the same address and auth modes.

```mermaid
sequenceDiagram
  participant P as Periphery mount
  participant L as This Core
  participant R as Remote Core
  P->>L: sync, fingerprint first
  L->>L: own secrets, then the mapping chain
  L->>R: GetEnvironmentSecrets as the remote user
  R-->>L: the remote environment's full resolved view
  L->>L: cache per mapping for cache_ttl_secs
  L-->>P: interpolated file or env file
```

```hcl
# The provider authenticates as a dedicated non-admin user of the remote,
# granted read on exactly the sourced environments.
resource "cicada_secret_provider" "upstream" {
  name          = "upstream"
  kind          = "Cicada"
  endpoint      = "https://cicada.upstream.example.com"
  credential_id = var.upstream_api_key    # K_..._K; omit for signing key auth
  credential    = var.upstream_api_secret # S_..._S, or the signing key's private key
}

resource "cicada_secret_mapping" "upstream_prod" {
  name            = "upstream-prod"
  environment     = cicada_environment.prod.id
  secret_provider = cicada_secret_provider.upstream.id
  mode            = "Map"      # the only mode for Cicada
  path            = "app/prod" # the remote environment, by id (env_...) or path
}
```

#### Settings

| Setting                                                         | On       | Meaning                                                                                                                                                                                                                                                          |
| --------------------------------------------------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Cicada Core Address** (`endpoint`)                            | provider | The remote Core's base URL, `http://` or `https://` (prefer https, see the warning below), eg. `https://cicada.example.com`, without a query or fragment. It must be another Core: an address reaching this Core itself is refused with `400`.                   |
| **Auth** (`credential_id`)                                      | provider | Chooses how the provider authenticates. **API Key** mode sets the remote **API Key** (`K_…_K`), **Signing Key** mode leaves it empty. `auth_endpoint` does not apply.                                                                                            |
| **API Secret** or **Signing Key** (`credential` / `token_path`) | provider | The API key's secret, or the signing key's private key, supplied inline (encrypted under an encryption key) or as a file path on the **Core host**.                                                                                                              |
| **Remote Environment** (`path`)                                 | mapping  | One environment on the remote, by id (`env_…`) or path (`app/prod`), trimmed of surrounding whitespace and `/`. Prefer the id: a path follows the remote's renames, so once that environment moves and another takes its path, the mapping serves the other one. |
| **Mode**                                                        | mapping  | Only **Map** mode applies, with the remote environment as the map. Path mode and `field` are refused with `400`.                                                                                                                                                 |

#### Auth modes

The provider acts on the remote as one of its users, in one of two modes.

| Mode        | `credential_id`                    | Credential                                                                                                           | On the wire                                                                                                                                                                                                                 |
| ----------- | ---------------------------------- | -------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| API key     | the remote user's API key, `K_…_K` | its secret, `S_…_S`                                                                                                  | The secret goes only to the remote's `CreateApiToken`, which returns a one hour [API token](./ecosystem/api.md#short-lived-api-tokens) that every other request carries. Tokens are cached and replaced before they expire. |
| Signing key | empty                              | the private key of one of the remote user's [signing keys](./ecosystem/api.md#signing-keys), PKCS#8 as base64 or PEM | Nothing reusable. Each request is signed for the host of the remote Core's address, and the private key never leaves this Core.                                                                                             |

The credential is checked against its mode before anything is sent. See [Remote Cicada identities](./access-control.md#remote-cicada-identities) for setting up the remote user and its keys.

<details>
<summary>Refused credentials, and signing key mode's hosts, clocks and proxies</summary>

A combined `K_…:S_…` value, an API key or secret without `credential_id`, a public key, a private key that is not an Ed25519 key, and a raw key of 32 characters or fewer are refused with `400`, and the error never repeats the value.

Signing key mode depends on the remote's configured addresses and on clocks. API key mode depends on none of these.

- Each request is signed for the host of the provider's address, which the remote accepts only as its `host` or one of its [`extra_hosts`](./setup/advanced.mdx#signed-request-hosts). When it is neither, the remote refuses every request, and the provider's error reads `The remote Cicada Core does not take signed requests for the host of this provider's endpoint: add the endpoint's address to the remote's extra_hosts (or use the address in its host)`.
- The remote refuses a signature further than its [`signed_request_timestamp_tolerance_ms`](./setup/advanced.mdx#signed-request-timestamps) from its own clock (a second by default, which also has to cover the time the request takes to arrive), so keep both Cores on NTP, or raise the remote's tolerance across slow links.
- Requests are signed on their path relative to the address, so a reverse proxy serving the remote under a path prefix must strip it.
- No proxy may retry a request, since the remote refuses a signature it has already seen.

</details>

#### Changing or rotating the credential

Changing `credential_id` to another API key or mode also needs the `credential` again in the same update. The reasoning is the same as for an [endpoint change](./access-control.md#changing-a-providers-endpoint), since the stored credential belongs to the old key or mode. Creating the provider, **Test Provider**, and every update that changes its address, credential or `credential_id` check with the remote that the credential successfully authenticates before storing it. A remote user with admin rights on the remote Cicada is logged as a warning here, since the provider only needs read grants.

To rotate without a gap:

1. Create a new key for the remote user.
2. Send the new `credential_id` and credential in one update.
3. Delete the old key on the remote, which also cuts off the tokens minted from it.

#### What a mapping serves

- The remote environment's **full resolved view**: the secrets it inherits from its ancestors, its own, and the values the remote's own secret mappings resolve for it.
- Local secrets still win. A secret the local environment holds itself outranks the mapping, while the mapping outranks everything the local environment inherits from its own ancestors, so mapping `app/prod` onto a remote environment lets the remote's whole view, what it inherits included, override the local `app`.
- One read grant on the remote environment, which covers what it inherits, serves values, names and change detection. Mounts follow the remote through its fingerprint (`GetEnvironmentsFingerprint`), which covers what the remote environment inherits, holds and maps, and when that is volatile, because one of the remote's own mappings cannot be fingerprinted, the local one is volatile too (see [Credential permissions](#credential-permissions)).
- Mappings can chain across Cores, `A` mapping an environment of `B` that maps one of `C`, up to 3 hops. Each request carries its hop count, and the remote refuses one past 3 hops with `508 Loop Detected`, so mappings between Cores that form a loop fail fast instead of recursing. A Vault provider pointed at another Core's [Vault compatible API](./ecosystem/vault-api.md) counts the same: its requests carry the hop count too, and that API refuses one past the limit the same way. Never map Cores onto each other in a cycle: with warm caches a loop does not fail, each Core serves the other what it cached, and stale values circle between them instead.

<details>
<summary>Caching, rate limits, errors, and remote audit logs</summary>

- Failures, such as an unreachable remote or a refused credential, are cached like values, for the provider's `cache_ttl_secs` but at most 30 seconds, so device polls do not pile onto a failing remote.
- After the remote refuses the credential, the provider also waits a minute before trying again (**Test Provider** and **Test Mapping** retry at once), since every refusal counts against the remote's [login rate limit](./setup/authentication.mdx#sessions) for this Core's IP, which all providers reaching that remote share.
- Once the remote answers `429`, what it counts (signed requests and token mints) waits the time the remote names, at most five minutes, for every provider reaching it.
- On the remote, each fetch of the map is a `GetEnvironmentSecrets` read by the remote user, recorded in its [audit log](./audit-logs.md) against the environment and the ancestors it read through. The fingerprint checks and the connection check are metadata and not recorded.
- API key mode adds a `CreateApiToken` write about once an hour, and verifying a new or changed configuration one more, revoked (`RevokeApiToken`) right after.
- A `403` from the remote means the environment does not exist or is not granted to the remote user (the remote does not say which), or that the request came from outside the user's or key's source IP whitelist. Errors carry the remote's own message, never the credential.

</details>

:::warning
Over plain `http://`, the secret values cross the network unencrypted, and anyone on the path can forge the responses. In API key mode the API secret and the tokens travel in the clear as well. A signing key keeps the credential off the wire, but not the values, so use https wherever possible. Core logs a warning for a Cicada provider on `http://`, secret and [filesystem provider](./filesystems.md#cicada-filesystems) alike, and the UI shows one as well.
:::
