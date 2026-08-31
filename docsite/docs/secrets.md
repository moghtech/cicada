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

A **Secret Provider** is the connection to an external secret manager — HashiCorp Vault / OpenBao or an OpenStack Key Manager (Barbican): the store endpoint and one credential. Which remote locations serve which environments is configured per **Secret Mapping**, so one credential serves any number of paths on the same store.

A **Secret Mapping** is one resolution rule on a provider: a remote location (mode + path) serving one environment. An environment can hold any number of mappings, ordered by **position**: during interpolation a name resolves per environment in the usual order (later environments win), and within an environment local secrets resolve first, then the mapping chain in ascending position — the first mapping holding the name wins. Local secrets double as an override mechanism; fallbacks live in the environment, overrides in the request's environment order.

Mappings resolve names in one of two **modes**:

- **Map** — one remote secret holds every name as a key → value map (a Vault KV secret's data, or a Barbican secret whose payload is a JSON object or `KEY=VALUE` lines). One fetch per TTL serves all names.
- **Path** — each name is its own remote secret: Vault reads the KV secret at `path/{name}` (taking the configured `field`, default `value`); Barbican reads the payload of the secret named `{prefix}{name}`.

Fetched values are cached in Core memory with a per-mapping TTL (the provider's `cache_ttl_secs`, default 120 seconds), including misses in Path mode, so template reads don't hammer the remote store. Updating or deleting a mapping (or its provider) drops the cache immediately. Mappings are plain configuration: deleting one is immediate — the environment falls back to the remaining chain — while providers keep the usual archive-before-delete: archiving suspends its mappings' resolution (config kept), and permanent deletion removes them. Environments archive-before-delete too: an archived environment stops resolving entirely (its secrets stay put for restore), and purging it deletes its secrets and mappings.

The provider credential — a Vault token (or an AppRole secret id, with the role id on the provider), or a Keystone application credential secret — is stored one of two ways:

- **Encrypted on the database** (the default): the credential is envelope encrypted under one of your encryption keys, just like secrets and file data, and managed entirely through the API / UI. It is write-only: reads never return it. Key providers (the KMS connections of remote encryption keys) are the root of trust: their credentials are encrypted only under local Disk / Memory bootstrap keys, or kept on the Core host (see [Encryption](./encryption.md#key-providers)).
- **A file on the Core host** (`token_path`): the credential is read from the file on use, so it can be rotated externally — for example by a Vault agent sidecar or a mounted Kubernetes secret — without touching the Cicada API.

Creating a provider verifies the credentials against the remote store first, and the **Test Provider** action re-checks connectivity any time; creating a mapping verifies its remote location, and **Test Mapping** re-checks it (listing the map's names in Map mode).

Access control is unchanged: environments are the permission unit, so a policy granting an environment grants the mapping-backed values in it too.

## Rotation

Because values are resolved at delivery time, rotating a secret is a single update in Cicada. Every tmpfs mount interpolating that secret picks up the new value on its next sync (60 seconds by default), and FUSE mounts serve it on the very next read. Nothing needs to be redeployed or re-provisioned.

## History and deletion

Secrets support [checkpoints](./checkpoints.md) for version history, and deleting a secret archives it rather than destroying it — the encrypted value remains recoverable until the archive entry is purged.
