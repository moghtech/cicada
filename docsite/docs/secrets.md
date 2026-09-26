# Environments and Secrets 

A **Secret** is a named value stored encrypted in Cicada Core, such as a database password, API token, or private key. [Template files](./templates.md) reference secrets by name and Cicada resolves them at delivery time, so values never live in your config files, images, or repos.

## Environments

Every secret belongs to an **environment**, a named container like `app` or `app/prod`. It carries the [encryption key](./encryption.md) protecting every secret it holds, and the [secret mappings](#secret-providers) unresolved names fall back to. Names are unique *within* an environment, so the same name can exist in many with different values. A secret name can be up to 1024 bytes long, and may use `/` for Vault style paths (see the [name rules](./ecosystem/api.md#name-rules)).

Environments form a **tree**. An environment's `name` is one path segment (not empty, not `.` or `..`, no `/`, at most 255 bytes), unique among its siblings, and its **path** is the ancestor names joined by `/`. A name also cannot contain `+`, `,`, `&`, `|`, `;`, `?`, `=` or a line break: they separate the environment lists of mount specs (`env=app/prod+shared`), the specs themselves, `CICADA_ENVIRONMENTS` and `cicada://…?env=` paths, which have no escape, so such a name would address other environments. A child **inherits** its ancestors: a read of `app/prod` layers `app` first, then `app/prod`, so a name the child does not hold resolves from the parent and one it does hold overrides it. Put what every stage of an app shares in `app`, what differs in `app/dev` and `app/prod`. Which axis goes on top is yours to pick (`app/prod` or `prod/app`, any depth), and a parent holding no secrets is simply a namespace.

| Environment | `DATABASE_URI` | `STRIPE_KEY` | `SENTRY_DSN` |
|---|---|---|---|
| `app` | | | `https://..@sentry.example.com/1` |
| `app/dev` | `postgres://dev:dev@postgres:5432` | `sk_test_..` | *inherited* |
| `app/prod` | `postgres://2faa63b1af89:7e328c2e2ecc@pg.production.io` | `sk_live_..` | *inherited* |

Environments are also the unit of access control. [Policies](./access-control.md) grant groups the right to read an environment's secrets, **values included** (secret reads, env file exports, the Vault API and interpolation alike), and optionally to manage them (`secret_write`). Grants flow *up* the tree, never down: a group granted `app/prod` reads what it inherits from `app` through the exports, the Vault API and interpolation (the secret reads by id or name stay with `app/prod`'s own secrets), while a group granted `app` alone cannot read `app/prod`. Creating and configuring environments is admin-only, since an environment carries its encryption key.

Mounts, interpolation requests, and the [Vault compatible API](./ecosystem/vault-api.md) address environments by path, so renaming or moving one (changing its parent) changes those paths for its whole subtree. Several environments can still be layered explicitly in one request (`app/prod+app2/prod`, later ones winning), each expanded to its ancestors first. An environment with active children is not archived until they are (or in the same batch), and a child is restored only under an active parent, which a batch restore brings back first whatever order it lists them in.

## Environment files

Environments can be read and written as one `.env` file. It is the quickest way to see what an environment holds, to import and edit secrets in bulk, and to manage them as code.

Suppose `app/prod` holds three secrets. One of them (`SESSION_SECRET`) is served by an [external secret mapping](#secret-providers) rather than stored in Cicada. `GetEnvironmentEnvFile` renders them ordered by name, with each secret's description as `#` comments above its entry.

```bash
# app.env

# Primary Postgres, read-write user
DATABASE_URI=postgres://2faa63b1af89:7e328c2e2ecc@pg.production.io

# via secret mapping 'vault-prod'
SESSION_SECRET=8f1d4c02a9

STRIPE_KEY=sk_live_..
```

Exports **include externally resolved secrets by default**, annotated `# via secret mapping '<name>'` so it is clear which values don't live in Cicada, and **inherited secrets**, annotated `# via environment '<path>'` above the entry's own description. Ask for several environments and they merge last-wins, like file interpolation. Flows that import the result back, like the UI editor and terraform, pass `local_only`, which leaves mapping and inherited entries out, so a round trip can't copy a remote or a parent's value into the environment.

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

Each `NAME=value` line is one secret, and `#` comments directly above an entry become its description. An `export ` prefix and a leading byte order mark (as editors on Windows save) are accepted, and a name no secret may hold (see [name rules](./ecosystem/api.md#name-rules)), such as the `#A` of `export #A=1`, is refused with its line number before anything is written. Only secrets whose value or description actually changed are written and [audited](./audit-logs.md), so re-applying an unchanged file is a no-op. Secrets missing from the file are left alone unless `delete_unlisted` is set — leave it off when other secrets in the environment are managed elsewhere, by `cicada_secret` resources or by hand. The API response lists what the edit touched (`created`, `updated`, `deleted`, `unchanged`), and a `local_only` export round-trips through the import unchanged. Values end up in terraform state like any secret-holding resource, so protect the state accordingly, and don't manage one name with both this resource and a `cicada_secret`.

Devices consume the same file through [environment file mounts](./mounts.md#environment-file-mounts), and Periphery only re-fetches it when something changed. `GetEnvironmentsFingerprint` returns a cheap opaque hash over an environment set's secret material, plus a `volatile` flag when a mapping's store could not be fingerprinted. Mounts compare that instead of re-reading values every sync, and the same detection drives pushed notifications, which is why unfingerprintable stores only update at the reconcile interval. See [Credential permissions](#credential-permissions) for what this asks of an external credential.

## Rotation

Since values resolve at delivery time to any number of devices, rotating a secret everywhere is a single update in Cicada. It is pushed over the device websocket to every mount interpolating it, landing within a second, while FUSE mounts serve it on the next read.

## History and deletion

Secrets support [checkpoints](./checkpoints.md) for version history, and deleting one archives it rather than destroying it. The encrypted value stays recoverable until the archive entry is purged.

## Secret Providers

A **Secret Provider** is the connection to an external store like Hashicorp Vault or OpenStack Barbican, holding its endpoint and one credential. **Secret Mappings** decide which remote locations serve which environments, so one credential serves any number of locations on that store.

A mapping is one resolution rule, a remote location (mode + path) serving one environment. An environment holds any number, ordered by **position**, which runs up to 2^63 - 1 (`9223372036854775807`; a larger one is refused with `400`). Interpolation resolves local secrets first, then the mapping chain in ascending order, and the first mapping holding the name wins. Local secrets therefore double as an override for external providers.

Mappings resolve names in one of two **modes**.

- **Map** mode holds every name in one remote secret as a key → value map, so one fetch per TTL serves all of them.
- **Path** mode gives each name its own remote secret under the mapping's `path`.

What `path` and `field` mean depends on the provider's kind, listed below. A provider holds its kind's connection settings plus a credential, supplied one of two ways.

- **Encrypted on the database**, the default. Envelope encrypted under one of your encryption keys like any secret, managed through the API / UI, and write-only, so reads never return it.
- **A file on the Core host** (`token_path`), read on use, so it can be rotated externally by a Vault agent sidecar or a mounted Kubernetes secret without touching the API. Setting or changing the path takes a super admin, since Core sends the file's contents to the provider's endpoint (see [Paths on the Core host](./access-control.md#paths-on-the-core-host)).

Endpoints are plain base URLs. One carrying credentials (`https://user:password@vault.example.com`) is refused with `400`, since the credential belongs in the credential field where it is encrypted and kept out of logs. Plain `http://` stays allowed for in-cluster OpenBao. [Filesystem providers](./filesystems.md) and [key providers](./encryption.md#key-providers) follow the same rule.

Changing a provider's `endpoint`, or a Barbican provider's `auth_endpoint` (the Keystone endpoint its application credential secret is sent to), needs its credential again in the same update, since Core never sends a stored credential to a new endpoint. Sending the stored value back (compared trimmed) is no change. Send a new `credential`, or, as a super admin, the `token_path` (even unchanged). Otherwise the update is refused with `400`, so a plain admin changing the endpoint of a provider on a credential file enters the credential inline instead. See [Changing a provider's endpoint](./access-control.md#changing-a-providers-endpoint).

Both kinds also back [encryption key providers](./encryption.md#key-providers) (which add OVH KMS). Their credentials are encrypted under a bootstrap key of your choice, or kept on the Core host.

Fetched values are cached in Core memory per mapping (the provider's `cache_ttl_secs`, default 120 seconds, and like `position` at most 2^63 - 1), Path mode misses included, so template reads don't hammer the store. Updating or deleting a mapping or provider drops the cache immediately. Mappings are plain config, so deleting one takes effect at once and the environment falls back to the rest of the chain. Providers and environments archive-before-delete instead. Archiving a provider suspends its mappings while keeping their config, and archiving an environment stops it resolving while its secrets wait for restore. Purging either deletes them.

Creating a provider verifies the credential against the store, and **Test Provider** re-checks any time. Creating a mapping (and **Test Mapping**) verifies the location in Map mode by fetching the map and listing its names. Path mode verifies only authentication, so a wrong `path` resolves no names.

Access control is unchanged. A policy granting an environment grants its mapping-backed values too.

### Credential permissions

What the credential needs depends on how its mappings are used. Reading values is the baseline. Two things ask for more. **Enumerating names**, since env file exports and mounts include mapping entries by default, so Path mode mappings must be listable. **Reading change metadata**, the fingerprint that lets mounts skip unchanged contents. Neither returns secret values. Exact grants are listed under each kind below.

Missing capabilities degrade predictably.

- Interpolation and Map mode value reads work with the value capabilities alone.
- A Path mode mapping without name enumeration fails env file exports and environment mounts on its environment, with an error naming the mapping.
- Without change metadata, mounts still work but the fingerprint is reported volatile, so Periphery re-reads contents every reconcile sync (each audited as a content read) instead of only on change. Consider a shorter per-mount `sync=` than the `300s` default.

### Vault / OpenBao secrets

Reads a **KV version 2** secrets engine in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) (identical API).

A Vault **secret provider** takes these settings.

- **Vault Address** is the server address, eg. `https://vault.example.com:8200`.
- **AppRole Role ID** is optional. Set it to authenticate via [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) (`auth/approle/login`) instead of a static token, in which case the credential holds the **secret id**.
- The **Vault token**, or the AppRole secret id, supplied inline (encrypted under an encryption key) or as a file path on the **Core host**.

A **mapping** on it takes these settings.

- **KV Path** is the KV v2 location, `mount/sub/path`. In Map mode the KV secret there holds the name → value map. In Path mode each name is read at `path/{name}`, and `sub/path` may be omitted to read names directly under the mount.
- **Field** applies in Path mode and names the key within each fetched KV secret holding the value. Default `value`.

Since a Path mode lookup builds a request path from the placeholder name, the name is checked first. Every `/`-separated component must be non-empty and not `.` or `..`, and the name must not contain `%`, `?` or `#`. A failing name never reaches the provider and resolves to nothing, with one warning per interpolation, so `${../other-team/password}` cannot read outside the mapping's location.

The token's policy needs the capabilities its mappings actually use (per mapping, with `path` = `mount/sub/path`).

| Purpose | Capability |
| --- | --- |
| Values in Map mode | `read` on `{mount}/data/{sub/path}` |
| Values in Path mode | `read` on `{mount}/data/{sub/path}/*` |
| Name enumeration in Path mode | `list` on `{mount}/metadata/{sub/path}` |
| Change metadata in Map mode | `read` on `{mount}/metadata/{sub/path}` |
| Change metadata in Path mode | `list` on `{mount}/metadata/{sub/path}` and `read` on `{mount}/metadata/{sub/path}/*` |

A complete Path mode policy for `secret/app` looks like this.

```hcl
path "secret/data/app/*"     { capabilities = ["read"] }
path "secret/metadata/app"   { capabilities = ["list"] }
path "secret/metadata/app/*" { capabilities = ["read"] }
```

A Map mode mapping at `secret/app` needs this instead.

```hcl
path "secret/data/app"     { capabilities = ["read"] }
path "secret/metadata/app" { capabilities = ["read"] }
```

The connectivity probe (provider create, **Test Provider**) only calls `auth/token/lookup-self`, which every token may do, after the AppRole login when one is configured.

### OpenStack Key Manager (Barbican) secrets

Reads secret payloads by name from an [OpenStack Key Manager (Barbican)](https://docs.openstack.org/barbican/latest/).

A Barbican **secret provider** takes these settings.

- **Key Manager Endpoint**, eg. `https://keymanager.example.com:9311`.
- **Keystone Auth Endpoint**, the identity endpoint used to authenticate, eg. `https://keystone.example.com:5000`.
- **Application Credential ID**, the id (UUID) of a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) with access to the Key Manager.
- The **application credential secret**, supplied inline (encrypted under an encryption key) or as a file path on the **Core host**.

A **mapping** on it takes these settings.

- **Map Secret Name** applies in Map mode and is the exact name of the secret whose payload holds the name → value map, as a JSON object or `KEY=VALUE` lines (`#` comments and blank lines skipped).
- **Name Prefix** is optional in Path mode and is prepended to each name, so each is read from the payload of the secret named `{prefix}{name}`, eg. `cicada/DB_PASSWORD`. Empty reads the name itself.

Barbican secrets hold a single payload, so there is no `field` to pick. Names travel as a query parameter and are exact-matched client-side, needing no path checking. Where several secrets share a name (every stored version is its own secret), the newest is served.

The application credential needs only the standard read access, listing secrets (`GET /v1/secrets`, which also backs the by-name lookup) and reading payloads (`GET /v1/secrets/{id}/payload`). Name enumeration and change metadata reuse the listing, so Barbican needs nothing extra. The connectivity probe is a Keystone login plus a one-item listing, exercising that same access.
