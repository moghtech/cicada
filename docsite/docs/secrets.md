# Secrets and Environments

A **Secret** is a named value stored encrypted in Cicada Core — a database password, an API token, a private key. Secrets are referenced by name from [template files](./templates.md) and resolved at delivery time, so the actual values never live in your config files, images, or repos.

## Environments

Every secret belongs to an **environment** — a named scope like `base`, `dev`, `staging`, or `prod`. Secret names are unique *within* an environment, so the same name can exist in many environments with different values:

| Environment | `DB_PASSWORD` | `STRIPE_KEY` |
|---|---|---|
| `base` | — | `sk_test_...` |
| `staging` | `staging-pw` | — |
| `prod` | `prod-pw` | `sk_live_...` |

Environments are also the unit of access control for secrets: [policies](./access-control.md) grant groups the ability to interpolate secrets from specific environments, and optionally to manage them (`secret_write`).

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

## Rotation

Because values are resolved at delivery time, rotating a secret is a single update in Cicada. Every tmpfs mount interpolating that secret picks up the new value on its next sync (60 seconds by default), and FUSE mounts serve it on the very next read. Nothing needs to be redeployed or re-provisioned.

## History and deletion

Secrets support [checkpoints](./checkpoints.md) for version history, and deleting a secret archives it rather than destroying it — the encrypted value remains recoverable until the archive entry is purged.
