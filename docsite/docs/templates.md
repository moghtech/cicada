# Templates

Any file in a [filesystem](./filesystems.md) can reference [secrets](./secrets.md) by name. When the file is delivered to a device, the references are **interpolated**, so Core resolves each one to the secret's value from the environments selected on the [mount](./mounts.md) as Periphery fetches the file. The stored file keeps only the reference, and the resolved value exists solely in memory on the device.

```yaml
database:
  url: postgres://app:[[DB_PASSWORD]]@db:5432/app
api:
  stripe_key: [[STRIPE_KEY]]
```

## Interpolation modes

The reference syntax is configurable per filesystem (as the default) and per file (as an override), so you can pick whichever style doesn't collide with the file's own syntax.

| Mode | Reference | Escaped literal |
|---|---|---|
| `Brackets` (default) | `[[SECRET_NAME]]` | `[[[SECRET_NAME]]]` (tripled) |
| `CurlyBrackets` | `{{SECRET_NAME}}` | `{{{SECRET_NAME}}}` (tripled) |
| `EnvVar` | `${SECRET_NAME}` | `$${SECRET_NAME}` |
| `Disabled` | None | None |

Files default to `Inherit`, taking the mode from their filesystem.

:::info
`EnvVar` mode matches only the `${SECRET_NAME}` form, and a bare `$SECRET_NAME` is never interpolated.
:::

Pick modes to avoid fighting the target format. A docker compose file already uses `${VAR}` for its own variable substitution, so keep compose files on `Brackets` mode. Conversely, a file format where `[[...]]` is meaningful (say, TOML section arrays) can use `CurlyBrackets` or `EnvVar` mode instead, or escape the literal occurrences.

Set a file's mode to `Disabled` when it should be delivered byte-for-byte as stored, no matter what it contains.

## Which secrets are available

Interpolation resolves against the secret environments selected on the mount with `env=`, in order, with later environments winning on name collisions.

```toml
filesystems = ["app|env=base,prod"]
```

Two things must both be true for a secret to resolve.

1. The environment is listed in the mount's `env=` parameter.
2. The device is granted that environment by a [policy](./access-control.md).

## Missing secrets

What happens when a referenced name doesn't exist in the selected environments is controlled per reference, with shell-style modifiers after the name.

| Reference | On missing secret |
|---|---|
| `[[DB_PASSWORD]]` | Interpolation fails with `Missing secret 'DB_PASSWORD'` |
| `[[DB_PASSWORD:-hunter2]]` | Falls back to the default value `hunter2` |
| `[[DB_PASSWORD:?set this in the prod environment]]` | Interpolation fails with your custom message |

By default delivery fails loudly rather than handing your service a config with a hole in it, and the error shows up in the Periphery logs. Use `:-` defaults for genuinely optional values.

## Interpolated vs raw delivery

By default mounts deliver the interpolated result. Two situations deliver the **raw template** instead.

- Mounts with `rw=true` are writable and sync local edits back into Cicada, so they operate on the raw source. Combining `rw=true` with `interpolated=true` is rejected outright, since syncing back an interpolated file would overwrite your template in Cicada with resolved secret values.
- Mounts explicitly setting `interpolated=false` are useful for editing workflows where you want the template itself on the device.

This enables a clean edit/deliver split. One admin workstation mounts the filesystem with `rw=true` and edits templates in place with normal tools, while every service device mounts the same filesystem read-only and interpolated.
