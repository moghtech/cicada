# Secrets and Environments

A **Secret** is a named value stored encrypted in Cicada Core — a database password, an API token, a private key. Secrets are referenced by name from [template files](./templates.md) and resolved at delivery time, so the actual values never live in your config files, images, or repos.

## Environments

Every secret belongs to an **environment** — a named container like `base`, `dev`, `staging`, or `prod`. The environment is to secrets what a filesystem is to files: it holds the environment-wide [encryption key](./encryption.md) every secret in it encrypts under, and the [secret mappings](#secret-providers) its unresolved names fall back to. Secret names are unique *within* an environment, so the same name can exist in many environments with different values:

| Environment | `DB_PASSWORD` | `STRIPE_KEY` |
|---|---|---|
| `base` | — | `sk_test_...` |
| `staging` | `staging-pw` | — |
| `prod` | `prod-pw` | `sk_live_...` |

Environments are also the unit of access control for secrets: [policies](./access-control.md) grant groups the ability to interpolate secrets from specific environments, and optionally to manage them (`secret_write`). Creating, configuring, and deleting environments themselves is admin-only — an environment carries its encryption key, so environment config is key management.

Mounts, interpolation requests, and the [Vault compatible API](./ecosystem/vault-api.md) address environments by name, so renaming an environment changes those paths.

## Layering

Which environments a template resolves against is decided per [mount](./mounts.md), with the `env=` parameter:

```toml
# staging device
filesystems = ["app|env=base,staging"]

# production device
filesystems = ["app|env=base,prod"]
```

Environments are applied in order, and when the same secret name exists in several, **the later environment wins**. Values shared across deployments live once in `base`; each deployment's environment overrides only what differs. The template file itself is identical everywhere.

A mount with no `env=` parameter has no secrets available at all — templates only ever resolve against environments you explicitly select (and that the device is granted by policy).

## Secret Providers

A **Secret Provider** is the connection to an external secret manager — HashiCorp Vault / OpenBao, an OpenStack Key Manager (Barbican), or a Bitwarden / Vaultwarden Password Manager vault: the store endpoint and one credential. Which remote locations serve which environments is configured per **Secret Mapping**, so one credential serves any number of paths on the same store.

A **Secret Mapping** is one resolution rule on a provider: a remote location (mode + path) serving one environment. An environment can hold any number of mappings, ordered by **position**: during interpolation a name resolves per environment in the usual order (later environments win), and within an environment local secrets resolve first, then the mapping chain in ascending position — the first mapping holding the name wins. Local secrets double as an override mechanism; fallbacks live in the environment, overrides in the request's environment order.

Mappings resolve names in one of two **modes**:

- **Map** — one remote secret holds every name as a key → value map (a Vault KV secret's data; a Barbican secret whose payload is a JSON object or `KEY=VALUE` lines; one Bitwarden item's custom fields — or, with `field` = `notes`, its notes as a JSON object or `KEY=VALUE` lines). One fetch per TTL serves all names.
- **Path** — each name is its own remote secret: Vault reads the KV secret at `path/{name}` (taking the configured `field`, default `value`); Barbican reads the payload of the secret named `{prefix}{name}`; Bitwarden reads the item named `{name}` inside the folder or collection `path` (its exact full name, prefixed `folder:` / `collection:` when both exist; empty for the whole vault), taking the attribute `field` — `password` (default), `username`, `totp`, `notes`, `uri` or `field:<custom field>`.

Because a Vault Path mode lookup builds a request path out of the placeholder name, the name is checked before anything is sent: every `/`-separated component must be non-empty and not `.` or `..`, and the name must not contain `%`, `?` or `#`. A name that fails never reaches the provider and simply resolves to nothing — the same as a secret that isn't there — with one warning per interpolation.

Fetched values are cached in Core memory with a per-mapping TTL (the provider's `cache_ttl_secs`, default 120 seconds), including misses in Path mode, so template reads don't hammer the remote store. Updating or deleting a mapping (or its provider) drops the cache immediately. Mappings are plain configuration: deleting one is immediate — the environment falls back to the remaining chain — while providers keep the usual archive-before-delete: archiving suspends its mappings' resolution (config kept), and permanent deletion removes them. Environments archive-before-delete too: an archived environment stops resolving entirely (its secrets stay put for restore), and purging it deletes its secrets and mappings.

A provider's endpoint is a plain base URL: one carrying credentials in the URL itself (`https://user:password@vault.example.com`) is refused with `400`, since the credential belongs in the credential field where it is encrypted and kept out of logs. Plain `http://` stays allowed — an in-cluster OpenBao is a common deployment. [Filesystem providers](./filesystems.md) and [key providers](./encryption.md#key-providers) hold their endpoints to the same rule.

The provider credential — a Vault token (or an AppRole secret id, with the role id on the provider), a Keystone application credential secret, or a Bitwarden API key client secret plus the account master password — is stored one of two ways:

- **Encrypted on the database** (the default): the credential is envelope encrypted under one of your encryption keys, just like secrets and file data, and managed entirely through the API / UI. It is write-only: reads never return it. Key providers (the KMS connections of remote encryption keys) are the root of trust: their credentials are encrypted only under local Disk / Memory bootstrap keys, or kept on the Core host (see [Encryption](./encryption.md#key-providers)).
- **A file on the Core host** (`token_path`): the credential is read from the file on use, so it can be rotated externally — for example by a Vault agent sidecar or a mounted Kubernetes secret — without touching the Cicada API.

A Bitwarden credential has two parts: `credential` is the API key client secret and `password` the master password (the vault is end-to-end encrypted, so the API key alone cannot read it). Inline, both are required together and stored encrypted as one; a `token_path` file holds both as JSON, `{"client_secret": "...", "password": "..."}`. Neither is ever returned by reads.

### Credential permissions

What the credential must be allowed to do on the remote store depends on how its mappings are used. Reading values is the baseline. Two things ask for slightly more: **enumerating names** — environment file exports and mounts include mapping entries by default, so Path mode mappings must be listable — and **reading change metadata** — the fingerprint Core computes so periphery mounts only re-read contents when something actually changed. Metadata reads and listings return no secret values.

**Vault / OpenBao** (per mapping, with `path` = `mount/sub/path`):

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

The connectivity probe (provider create, **Test Provider**) only calls `auth/token/lookup-self`, which every token may do.

**Barbican**: the Keystone application credential needs the standard secret read access its interpolation use already required — listing secrets (`GET /v1/secrets`, which also backs the by-name lookup) and reading payloads (`GET /v1/secrets/{id}/payload`). Name enumeration and change metadata reuse the listing, so Barbican needs nothing extra.

**Bitwarden / Vaultwarden**: use a dedicated Bitwarden account whose vault holds only what Cicada needs, and share organization items with it through collections — read access is enough for secret providers (a [key provider](./encryption.md#bitwarden--vaultwarden-keys) creating items needs write access to its personal vault). The API key comes from *Settings → Security → Keys* in the web vault (`client_id` + `client_secret`); the master password is stored alongside it because the vault is end-to-end encrypted, and Core decrypts items client-side after logging in (API-key login bypasses two-factor, so a headless Core can). Items in the trash are ignored. A Path mode folder / collection is verified when the mapping is created or tested (the test lists its item names); one that disappears afterwards resolves as empty with a warning in the Core log, while a Map mode item that disappears is an error — like a missing Vault KV path versus a missing KV secret. Item, folder and collection names must match exactly — an ambiguous name is an error, so pick the item with `id:<uuid>` (or the container with a `folder:` / `collection:` prefix). Name enumeration and change metadata come from the same vault sync, keyed off the account revision date plus per-item revision dates, so Bitwarden needs nothing extra. Accounts on Bitwarden's new v2 encryption (COSE / XChaCha20) are not supported yet and fail with a clear error.

Missing capabilities degrade predictably:

- Interpolation and Map mode value reads work with the value capabilities alone.
- A Path mode mapping without `list` fails environment exports — and environment mounts, env file or secret directory — on its environment, with an error naming the mapping.
- Without the change-metadata capabilities, mounts still work but Core reports the environments' fingerprint as volatile: periphery falls back to re-reading contents every reconcile sync (each read audited as a content read), instead of only when something changed. Since the default reconcile interval is `300s`, environments with such unfingerprintable external secrets may want a shorter per-mount `sync=`.

Creating a provider verifies the credentials against the remote store first, and the **Test Provider** action re-checks connectivity any time. Creating a mapping (and **Test Mapping**) verifies the remote location in Map mode by fetching the map and listing its names; in Path mode only authentication is verified — a wrong `path` simply resolves no names.

Access control is unchanged: environments are the permission unit, so a policy granting an environment grants the mapping-backed values in it too.

## Environment files

An environment's secrets can be consumed as one `.env` file: exported over the API (`GetEnvironmentEnvFile`), edited in the UI env file editor, managed as code with the terraform `cicada_environment_env_file` resource, or kept written to a file on devices by [environment file mounts](./mounts.md#environment-file-mounts). The export merges the requested environments with interpolation's priority — later environments win, local secrets outrank the mapping chain — and **includes mapping-resolved entries by default**, each annotated with a `# via secret mapping '<name>'` comment. Flows that edit local secrets and import the result back (the UI editor, the terraform resource) request `local_only`, which leaves mapping entries out.

The import side is `UpdateEnvironmentEnvFile`: one environment plus the `.env` text. `#` comment lines directly above an entry become that secret's description, only secrets whose value or description actually changed are written, and secrets missing from the file are left alone unless `delete_unlisted` is set — which deletes them with the usual archive-before-delete semantics. The response lists the names each part of the edit touched (`created`, `updated`, `deleted`, `unchanged`). A single environment's `local_only` export round-trips through the import without changes.

Periphery only re-fetches secret contents when something changed: Core exposes a cheap fingerprint over an environment set's secret material (the `GetEnvironmentsFingerprint` read — an opaque hash to compare for equality, plus a `volatile` flag when some mapping's store could not be fingerprinted) — local secrets, mapping configuration, and the remote stores' change metadata — that mounts check instead of re-reading values on every sync. The same change detection drives the pushed change notifications, which is why stores that cannot be fingerprinted only update at the reconcile interval. See [Credential permissions](#credential-permissions) for what the provider credential needs to grant for that, and what happens when it can't.

## Rotation

Because values are resolved at delivery time, rotating a secret is a single update in Cicada. The change is pushed to every tmpfs and environment mount (env file or secret directory) interpolating that secret over the device websocket — the new value typically lands within a second — and FUSE mounts serve it on the very next read. Nothing needs to be redeployed or re-provisioned. The exception is a value rotated directly in an external store whose change metadata Cicada cannot fingerprint: that only lands at the mount's reconcile interval (`300s` by default, `sync=` per mount).

## History and deletion

Secrets support [checkpoints](./checkpoints.md) for version history, and deleting a secret archives it rather than destroying it — the encrypted value remains recoverable until the archive entry is purged.
