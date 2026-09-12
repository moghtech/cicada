# Secrets and Environments

A **Secret** is a named value stored encrypted in Cicada Core. This could be a database password, an API token, or a private key. Secrets are referenced by name from [template files](./templates.md) and resolved at delivery time, so the actual values never live in your config files, images, or repos.

## Environments

Every secret belongs to an **environment**. This is a named, commonly consumer-specific container like `app1-base`, `app1-dev`, `app1-prod`. It holds the environment-wide [encryption key](./encryption.md) which encrypts every secret it contains. It also defines any [secret mappings](#secret-providers) its unresolved local secrets fall back to. Secret names are unique *within* an environment, so the same name can exist in many environments with different values:

| Environment | `STRIPE_KEY` |
|---|---|
| `stripe-test` | `sk_test_..` |
| `stripe-live` | `sk_live_...` |

Environments are also the unit of access control for secrets: [policies](./access-control.md) grant groups the ability to interpolate secrets from specific environments, and optionally to manage them (`secret_write`). Creating, configuring, and deleting environments themselves is admin-only — an environment carries its encryption key, so environment config is key management.

Mounts, interpolation requests, and the [Vault compatible API](./ecosystem/vault-api.md) address environments by name, so renaming an environment changes those paths.

## Secret Providers

A **Secret Provider** is the connection to an external secret store like Hashicorp Vault or Bitwarden Password Manager: the store's endpoint and one credential. Which remote locations serve which environments is configured per **Secret Mapping**, so one credential serves any number of locations on the same store.

A **Secret Mapping** is one resolution rule on a provider: a remote location (mode + path) serving one environment. An environment can hold any number of mappings, ordered by **position**. During interpolation, a secret name resolves from local environment secrets first, then afterward from the external mapping chain in ascending order. The first mapping holding the name wins (lowest 'position'). So local secrets also double as an override mechanism for external providers.

Three kinds of store are supported, each with its own connection settings:

| Provider kind | Endpoint | Credential ID | Credential |
|---|---|---|---|
| **Vault / OpenBao** | The Vault address, eg. `https://vault.example.com:8200` | *Optional.* An AppRole role id | A Vault token, or the AppRole **secret id** when a role id is set |
| **Barbican** | The Key Manager endpoint, eg. `https://keymanager.example.com:9311` | *Required.* The [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) id (UUID) | The application credential secret |
| **Bitwarden / Vaultwarden** | The server base address serving `/api` and `/identity`: your Vaultwarden address, or `https://vault.bitwarden.com` / `https://vault.bitwarden.eu` | *Required.* The account's personal API key `client_id` (`user.<uuid>`), from *Settings → Security → Keys* in the web vault | The API key **client secret** *and* the account **master password** |

An endpoint is a plain base URL: one carrying credentials in the URL itself (`https://user:password@vault.example.com`) is refused with `400`, since the credential belongs in the credential field where it is encrypted and kept out of logs. Plain `http://` stays allowed — an in-cluster OpenBao is a common deployment. [Filesystem providers](./filesystems.md) and [key providers](./encryption.md#key-providers) hold their endpoints to the same rule.

The credential is stored one of two ways:

- **Encrypted on the database** (the default): the credential is envelope encrypted under one of your encryption keys, just like secrets and file data, and managed entirely through the API / UI. It is write-only: reads never return it. A Bitwarden credential's two parts are required together and stored encrypted as one.
- **A file on the Core host** (`token_path`): the credential is read from the file on use, so it can be rotated externally — for example by a Vault agent sidecar or a mounted Kubernetes secret — without touching the Cicada API. The file holds the credential above as plain text; for Bitwarden it holds both parts as JSON, `{"client_secret": "...", "password": "..."}`.

All three kinds also back [encryption key providers](./encryption.md#key-providers) (which add OVH KMS), connected exactly the same way. Those are the root of trust, so their credentials are stored more narrowly: encrypted only under local Disk / Memory bootstrap keys, or kept on the Core host.

### Mapping modes

Mappings resolve names in one of two **modes**. In **Map** mode one remote secret holds every name as a key → value map, so a single fetch per TTL serves all names:

| Provider kind | `path` — the remote secret holding the map | `field` |
|---|---|---|
| **Vault / OpenBao** | The KV v2 location, `mount/sub/path`. The secret's data is the map | — |
| **Barbican** | The secret's exact name. Its payload is the map: a JSON object, or `KEY=VALUE` lines | — |
| **Bitwarden / Vaultwarden** | The vault item, by exact name or `id:<uuid>` | The map source: `fields` (the item's custom fields, default), or `notes` (its notes as a JSON object or `KEY=VALUE` lines) |

In **Path** mode each name is its own remote secret under `path`:

| Provider kind | `path` — where names are read | Each name reads | `field` |
|---|---|---|---|
| **Vault / OpenBao** | The KV v2 location, `mount/sub/path` (`sub/path` may be omitted to read names directly under the mount) | The KV secret at `path/{name}` | The key within each fetched secret holding the value. Default `value` |
| **Barbican** | *Optional.* A prefix prepended to each name, eg. `cicada/` | The payload of the secret named `{path}{name}` | — |
| **Bitwarden / Vaultwarden** | *Optional.* A folder or collection, by exact full name — prefixed `folder:` / `collection:` when both exist. Empty: the whole vault | The item named `{name}` inside it | The item attribute holding the value: `password` (default), `username`, `totp`, `notes`, `uri`, or `field:<custom field>` |

Because a Vault Path mode lookup builds a request path out of the placeholder name, the name is checked before anything is sent: every `/`-separated component must be non-empty and not `.` or `..`, and the name must not contain `%`, `?` or `#`. A name that fails never reaches the provider and simply resolves to nothing — the same as a secret that isn't there — with one warning per interpolation. Barbican names travel as a query parameter and Bitwarden names are matched inside the decrypted vault, so neither needs the check.

Bitwarden item, folder and collection names must match exactly, and an ambiguous name is an error — pick the item with `id:<uuid>`, the container with a `folder:` / `collection:` prefix. Items in the trash are ignored.

Creating a provider or a mapping verifies it against the remote store first, and the **Test Provider** / **Test Mapping** actions re-check any time:

| Provider kind | Provider test | Path mode mapping test |
|---|---|---|
| **Vault / OpenBao** | `auth/token/lookup-self` (after the AppRole login, when one is configured), which every token may call | Authentication only — a wrong `path` simply resolves no names |
| **Barbican** | A Keystone login, then a one-item secret listing | Authentication only — a wrong `path` simply resolves no names |
| **Bitwarden / Vaultwarden** | An API key login, no vault read | Lists the folder / collection's item names, so a mistyped container fails here |

Map mode mappings are tested the same way on every kind: the map is fetched and its names listed. A Bitwarden folder or collection that disappears *after* the mapping is created resolves as empty with a warning in the Core log, while a Map mode item that disappears is an error — like a missing Vault KV path versus a missing KV secret.

Fetched values are cached in Core memory with a per-mapping TTL (the provider's `cache_ttl_secs`, default 120 seconds), including misses in Path mode, so template reads don't hammer the remote store. Updating or deleting a mapping (or its provider) drops the cache immediately. Mappings are plain configuration: deleting one is immediate — the environment falls back to the remaining chain — while providers keep the usual archive-before-delete: archiving suspends its mappings' resolution (config kept), and permanent deletion removes them. Environments archive-before-delete too: an archived environment stops resolving entirely (its secrets stay put for restore), and purging it deletes its secrets and mappings.

Access control is unchanged: environments are the permission unit, so a policy granting an environment grants the mapping-backed values in it too.

### Credential permissions

What the credential must be allowed to do on the remote store depends on how its mappings are used. Reading values is the baseline. Two things ask for slightly more: **enumerating names** — environment file exports and mounts include mapping entries by default, so Path mode mappings must be listable — and **reading change metadata** — the fingerprint Core computes so periphery mounts only re-read contents when something actually changed. Metadata reads and listings return no secret values.

| Provider kind | Reading values | Enumerating names (Path mode) | Change metadata |
|---|---|---|---|
| **Vault / OpenBao** | `read` on the mapping's KV data path(s) | `list` on its KV metadata path | `read` / `list` on KV metadata — see below |
| **Barbican** | Listing secrets (`GET /v1/secrets`, which also backs the by-name lookup) and reading payloads (`GET /v1/secrets/{id}/payload`) | Nothing extra: the same listing | Nothing extra: the same listing |
| **Bitwarden / Vaultwarden** | Read access to the items — the account's own vault, plus any organization collections shared with it | Nothing extra: the same vault sync | Nothing extra: item revision dates from the same sync |

Only Vault splits these into distinct capabilities (per mapping, with `path` = `mount/sub/path`):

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

For Bitwarden, use a dedicated account whose vault holds only what Cicada needs, and share organization items with it through collections — read access is enough for secret providers (a [key provider](./encryption.md#bitwarden--vaultwarden-keys) creating items needs write access to its personal vault). API-key login bypasses two-factor and new-device verification, which is what lets a headless Core log in; the master password is stored alongside the API key because Core decrypts the vault client-side. Accounts on Bitwarden's new v2 encryption (COSE / XChaCha20) are not supported yet and fail with a clear error.

Missing capabilities degrade predictably:

- Interpolation and Map mode value reads work with the value capabilities alone.
- A Path mode mapping without `list` fails environment exports — and environment mounts, env file or secret directory — on its environment, with an error naming the mapping.
- Without the change-metadata capabilities, mounts still work but Core reports the environments' fingerprint as volatile: periphery falls back to re-reading contents every reconcile sync (each read audited as a content read), instead of only when something changed. Since the default reconcile interval is `300s`, environments with such unfingerprintable external secrets may want a shorter per-mount `sync=`.

## Environment files

An environment's secrets can be consumed as one `.env` file: exported over the API (`GetEnvironmentEnvFile`), edited in the UI env file editor, managed as code with the terraform `cicada_environment_env_file` resource, or kept written to a file on devices by [environment file mounts](./mounts.md#environment-file-mounts). The export merges the requested environments with interpolation's priority — later environments win, local secrets outrank the mapping chain — and **includes mapping-resolved entries by default**, each annotated with a `# via secret mapping '<name>'` comment. Flows that edit local secrets and import the result back (the UI editor, the terraform resource) request `local_only`, which leaves mapping entries out.

The import side is `UpdateEnvironmentEnvFile`: one environment plus the `.env` text. `#` comment lines directly above an entry become that secret's description, only secrets whose value or description actually changed are written, and secrets missing from the file are left alone unless `delete_unlisted` is set — which deletes them with the usual archive-before-delete semantics. The response lists the names each part of the edit touched (`created`, `updated`, `deleted`, `unchanged`). A single environment's `local_only` export round-trips through the import without changes.

Periphery only re-fetches secret contents when something changed: Core exposes a cheap fingerprint over an environment set's secret material (the `GetEnvironmentsFingerprint` read — an opaque hash to compare for equality, plus a `volatile` flag when some mapping's store could not be fingerprinted) — local secrets, mapping configuration, and the remote stores' change metadata — that mounts check instead of re-reading values on every sync. The same change detection drives the pushed change notifications, which is why stores that cannot be fingerprinted only update at the reconcile interval. See [Credential permissions](#credential-permissions) for what the provider credential needs to grant for that, and what happens when it can't.

## Rotation

Because values are resolved at delivery time, rotating a secret is a single update in Cicada. The change is pushed to every tmpfs and environment mount (env file or secret directory) interpolating that secret over the device websocket — the new value typically lands within a second — and FUSE mounts serve it on the very next read. Nothing needs to be redeployed or re-provisioned. The exception is a value rotated directly in an external store whose change metadata Cicada cannot fingerprint: that only lands at the mount's reconcile interval (`300s` by default, `sync=` per mount).

## History and deletion

Secrets support [checkpoints](./checkpoints.md) for version history, and deleting a secret archives it rather than destroying it — the encrypted value remains recoverable until the archive entry is purged.
