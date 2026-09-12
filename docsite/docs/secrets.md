# Secrets and Environments

A **Secret** is a named value stored encrypted in Cicada Core. This could be a database password, an API token, or a private key. Secrets are referenced by name from [template files](./templates.md) and resolved at delivery time, so the actual values never live in your config files, images, or repos.

## Environments

Every secret belongs to an **environment**. This is a named, commonly consumer-specific container like `app1-base`, `app1-dev`, `app1-prod`. It holds the environment-wide [encryption key](./encryption.md) which encrypts every secret it contains. It also defines any [secret mappings](#secret-providers) its unresolved local secrets fall back to. Secret names are unique *within* an environment, so the same name can exist in many environments with different values:

| Environment | `DATABASE_URI` | `STRIPE_KEY` |
|---|---|---|
| `app1-dev` | `postgres://dev:dev@postgres:5432` | `sk_test_..` |
| `app1-prod` | `postgres://2faa63b1af89:7e328c2e2ecc@pg.production.io` | `sk_live_..` |

Environments are also the unit of access control for secrets: [policies](./access-control.md) grant groups the ability to interpolate secrets from specific environments, and optionally to manage them (`secret_write`). Creating, configuring, and deleting environments themselves is admin-only — an environment carries its encryption key, so environment config is key management.

Mounts, interpolation requests, and the [Vault compatible API](./ecosystem/vault-api.md) address environments by name, so renaming an environment changes those paths.

## Environment files

An environment's secrets can be consumed as one `.env` file: exported over the API (`GetEnvironmentEnvFile`), edited in the UI env file editor, managed as code with the terraform `cicada_environment_env_file` resource, or kept written to a file on devices by [environment file mounts](./mounts.md#environment-file-mounts). Calls to this API **include externally resolved secrets by default**, each annotated with a `# via secret mapping '<name>'` comment. If called passing more than one environment, they are merged together in last-wins order (same as file interpolation). Flows that edit local secrets and import the result back (the UI editor, the terraform resource) request `local_only`, which leaves mapping entries out.

The update side is `UpdateEnvironmentEnvFile`. This API call takes one environment plus the `.env` text. `#` comment lines directly above an entry become that secret's description, only secrets whose value or description actually changed are written, and secrets missing from the file are left alone unless `delete_unlisted` is set. The response lists the names each part of the edit touched (`created`, `updated`, `deleted`, `unchanged`). A single environment's `local_only` export round-trips through the import without changes.

Periphery only re-fetches secret contents when something changed: Core exposes a cheap fingerprint over an environment set's secret material (the `GetEnvironmentsFingerprint` read, which uses an opaque hash to compare for equality, plus a `volatile` flag when some mapping's store could not be fingerprinted) that mounts check instead of re-reading values on every sync. The same change detection drives the pushed change notifications, which is why stores that cannot be fingerprinted only update at the reconcile interval. See [Credential permissions](#credential-permissions) for what an external secret provider credential needs to grant for this to work correctly.

## Rotation

Because values are resolved at delivery time, rotating a secret is a single update in Cicada. The change is pushed to every tmpfs and environment mount (env file or secret directory) interpolating that secret over the device websocket — the new value typically lands within a second — and FUSE mounts serve it on the very next read. Nothing needs to be redeployed or re-provisioned. The exception is a value rotated directly in an external store whose change metadata Cicada cannot fingerprint: that only lands at the mount's reconcile interval (`300s` by default, `sync=` per mount).

## History and deletion

Secrets support [checkpoints](./checkpoints.md) for version history, and deleting a secret archives it rather than destroying it. The encrypted value remains recoverable until the archive entry is purged.

## Secret Providers

A **Secret Provider** is the connection to an external secret store like Hashicorp Vault or OpenStack Barbican: the store's endpoint and one credential. Which remote locations serve which environments is configured per **Secret Mapping**, so one credential serves any number of locations on the same store.

A **Secret Mapping** is one resolution rule on a provider: a remote location (mode + path) serving one environment. An environment can hold any number of mappings, ordered by **position**. During interpolation, a secret name resolves from local environment secrets first, then afterward from the external mapping chain in ascending order. The first mapping holding the name wins (lowest 'position'). So local secrets also double as an override mechanism for external providers.

Mappings resolve names in one of two **modes**:

- **Map** — one remote secret holds every name as a key → value map. One fetch per TTL serves all names.
- **Path** — each name is its own remote secret under the mapping's `path`.

What `path` (and, where it applies, `field`) means is decided by the provider's kind, listed under each kind below. A provider is configured with the connection settings of its kind and a credential, supplied exactly one of two ways:

- **Encrypted on the database** (the default): the credential is envelope encrypted under one of your encryption keys, just like secrets and file data, and managed entirely through the API / UI. It is write-only: reads never return it.
- **A file on the Core host** (`token_path`): the credential is read from the file on use, so it can be rotated externally — for example by a Vault agent sidecar or a mounted Kubernetes secret — without touching the Cicada API.

Endpoints are plain base URLs: one carrying credentials in the URL itself (`https://user:password@vault.example.com`) is refused with `400`, since the credential belongs in the credential field where it is encrypted and kept out of logs. Plain `http://` stays allowed — an in-cluster OpenBao is a common deployment. [Filesystem providers](./filesystems.md) and [key providers](./encryption.md#key-providers) hold their endpoints to the same rule.

Both kinds also back [encryption key providers](./encryption.md#key-providers) (which add OVH KMS), connected exactly the same way. Those are the root of trust, so their credentials are stored more narrowly: encrypted only under local Disk / Memory bootstrap keys, or kept on the Core host.

Fetched values are cached in Core memory with a per-mapping TTL (the provider's `cache_ttl_secs`, default 120 seconds), including misses in Path mode, so template reads don't hammer the remote store. Updating or deleting a mapping (or its provider) drops the cache immediately. Mappings are plain configuration: deleting one is immediate — the environment falls back to the remaining chain — while providers keep the usual archive-before-delete: archiving suspends its mappings' resolution (config kept), and permanent deletion removes them. Environments archive-before-delete too: an archived environment stops resolving entirely (its secrets stay put for restore), and purging it deletes its secrets and mappings.

Creating a provider verifies the credential against the remote store first, and the **Test Provider** action re-checks connectivity any time. Creating a mapping (and **Test Mapping**) verifies the remote location in Map mode by fetching the map and listing its names; in Path mode only authentication is verified — a wrong `path` simply resolves no names.

Access control is unchanged: environments are the permission unit, so a policy granting an environment grants the mapping-backed values in it too.

### Credential permissions

What the credential must be allowed to do on the remote store depends on how its mappings are used. Reading values is the baseline. Two things ask for slightly more: **enumerating names** — environment file exports and mounts include mapping entries by default, so Path mode mappings must be listable — and **reading change metadata** — the fingerprint Core computes so periphery mounts only re-read contents when something actually changed. Metadata reads and listings return no secret values. The exact grants are listed under each kind below.

Missing capabilities degrade predictably:

- Interpolation and Map mode value reads work with the value capabilities alone.
- A Path mode mapping without name enumeration fails environment exports — and environment mounts, env file or secret directory — on its environment, with an error naming the mapping.
- Without the change-metadata capabilities, mounts still work but Core reports the environments' fingerprint as volatile: periphery falls back to re-reading contents every reconcile sync (each read audited as a content read), instead of only when something changed. Since the default reconcile interval is `300s`, environments with such unfingerprintable external secrets may want a shorter per-mount `sync=`.

### Vault / OpenBao secrets

Reads a **KV version 2** secrets engine in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) (identical API).

A Vault **secret provider** is configured with:

- **Vault Address** — the server address, eg. `https://vault.example.com:8200`.
- **AppRole Role ID** (optional) — set it to authenticate via [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) (`auth/approle/login`) instead of a static token; the credential then holds the **secret id**.
- The **Vault token** — or the AppRole secret id — supplied inline (stored encrypted under an encryption key) or as a file path on the **Core host**.

A **mapping** on it is configured with:

- **KV Path** — the KV v2 location, `mount/sub/path`. In Map mode the KV secret there holds the name → value map (its whole data). In Path mode each name is read at `path/{name}`, and `sub/path` may be omitted to read names directly under the mount.
- **Field** (Path mode) — the key within each fetched KV secret holding the value. Default `value`.

Because a Path mode lookup builds a request path out of the placeholder name, the name is checked before anything is sent: every `/`-separated component must be non-empty and not `.` or `..`, and the name must not contain `%`, `?` or `#`. A name that fails never reaches the provider and simply resolves to nothing — the same as a secret that isn't there — with one warning per interpolation. So `${../other-team/password}` cannot read outside the location the mapping scopes the environment to.

The token's policy needs the capabilities its mappings actually use (per mapping, with `path` = `mount/sub/path`):

| Purpose | Capability |
| --- | --- |
| Values — Map mode | `read` on `{mount}/data/{sub/path}` |
| Values — Path mode | `read` on `{mount}/data/{sub/path}/*` |
| Name enumeration — Path mode | `list` on `{mount}/metadata/{sub/path}` |
| Change metadata — Map mode | `read` on `{mount}/metadata/{sub/path}` |
| Change metadata — Path mode | `list` on `{mount}/metadata/{sub/path}` and `read` on `{mount}/metadata/{sub/path}/*` |

A complete policy for a Path mode mapping at `secret/app`:

```hcl
path "secret/data/app/*"     { capabilities = ["read"] }
path "secret/metadata/app"   { capabilities = ["list"] }
path "secret/metadata/app/*" { capabilities = ["read"] }
```

and for a Map mode mapping at `secret/app`:

```hcl
path "secret/data/app"     { capabilities = ["read"] }
path "secret/metadata/app" { capabilities = ["read"] }
```

The connectivity probe (provider create, **Test Provider**) only calls `auth/token/lookup-self` — which every token may do — after the AppRole login when one is configured.

### OpenStack Key Manager (Barbican) secrets

Reads secret payloads by name from an [OpenStack Key Manager (Barbican)](https://docs.openstack.org/barbican/latest/).

A Barbican **secret provider** is configured with:

- **Key Manager Endpoint** — eg. `https://keymanager.example.com:9311`.
- **Keystone Auth Endpoint** — the identity endpoint used to authenticate, eg. `https://keystone.example.com:5000`.
- **Application Credential ID** — the id (UUID) of a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) with access to the Key Manager.
- The **application credential secret** — supplied inline (stored encrypted under an encryption key) or as a file path on the **Core host**.

A **mapping** on it is configured with:

- **Map Secret Name** (Map mode) — the exact name of the secret whose payload holds the name → value map, as a JSON object or `KEY=VALUE` lines (`#` comments and blank lines skipped).
- **Name Prefix** (Path mode, optional) — prepended to each name: each name is read from the payload of the secret named `{prefix}{name}`, eg. `cicada/DB_PASSWORD`. Empty reads the name itself.

Barbican secrets hold a single payload, so there is no `field` to pick. Names travel as a query parameter and are exact-matched client-side, so they need no path checking; where several secrets share a name — every stored version is its own secret — the newest is the one served.

The application credential needs the standard secret read access its interpolation use already required: listing secrets (`GET /v1/secrets`, which also backs the by-name lookup) and reading payloads (`GET /v1/secrets/{id}/payload`). Name enumeration and change metadata reuse the listing, so Barbican needs nothing extra. The connectivity probe (provider create, **Test Provider**) is a Keystone login followed by a one-item secret listing, so it exercises that same access.
