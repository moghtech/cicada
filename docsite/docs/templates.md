# Templates

Files in [filesystems](./filesystems.md) can reference [secrets](./environments.md) by name. On delivery, the references are **interpolated** with the environments selected on the [mount](./delivery/mounts.md).

```yaml
database:
  url: postgres://app:[[DB_PASSWORD]]@db:5432/app
api:
  stripe_key: [[STRIPE_KEY]]
```

Mounted with `env=app/prod`, where `app/prod` holds `DB_PASSWORD=hunter2` and `STRIPE_KEY=sk_live_..`, the device receives the resolved lines:

| Template line                                     | Delivered to the device                   |
| ------------------------------------------------- | ----------------------------------------- |
| `url: postgres://app:[[DB_PASSWORD]]@db:5432/app` | `url: postgres://app:hunter2@db:5432/app` |
| `stripe_key: [[STRIPE_KEY]]`                      | `stripe_key: sk_live_..`                  |

## Interpolation modes

The reference syntax is set per filesystem and overridden per file. Pick different modes to avoid collisions with anything else in the file. Docker compose already uses `${VAR}` for its own substitution, so keep compose files on `Brackets`. A format where `[[...]]` is meaningful, like TOML section arrays, can use `CurlyBrackets` or `EnvVar` instead, or escape the literal occurrences. Set `Disabled` when a file should be delivered byte-for-byte as stored. Files default to `Inherit`, which takes the mode from their filesystem.

| Mode                 | Reference         | Escaped literal               |
| -------------------- | ----------------- | ----------------------------- |
| `Brackets` (default) | `[[SECRET_NAME]]` | `[[[SECRET_NAME]]]` (tripled) |
| `CurlyBrackets`      | `{{SECRET_NAME}}` | `{{{SECRET_NAME}}}` (tripled) |
| `EnvVar`             | `${SECRET_NAME}`  | `$${SECRET_NAME}`             |
| `Disabled`           | None              | None                          |

:::info
`EnvVar` mode matches only the `${SECRET_NAME}` form. A bare `$SECRET_NAME` is not interpolated.
:::

## Select environments

[Filesystem mounts](./delivery/mounts.md#filesystem-mounts) select the secret environments to interpolate with `env=`. Each is first expanded to its ancestors (a child [inherits](./environments.md#environments) its parents), then they apply in order, with environments later in the list winning on name collisions. see [Combining environments](./environments.md#combining-environments).

```toml
filesystems = ["app|env=app/prod"]
```

- The device must also hold [`secret:read`](./access-control/roles-and-capabilities.md#secrets) on the listed environments. This can be through groups exactly matching the environment paths ([implied access](./access-control/index.md#implied-access)), or in more complex cases through a [policy](./access-control/index.md#policies).

## Missing secrets

Secret references can configure their missing behavior with shell-style default (`:-`) and custom error (`:?`) syntax. If a missing secret has no default value set, delivery will fail rather than handing your service a config with missing values.

| Reference                                           | On missing secret                                       |
| --------------------------------------------------- | ------------------------------------------------------- |
| `[[DB_PASSWORD]]`                                   | Interpolation fails with `Missing secret 'DB_PASSWORD'` |
| `[[DB_PASSWORD:-hunter2]]`                          | Falls back to the default value `hunter2`               |
| `[[DB_PASSWORD:?set this in the prod environment]]` | Interpolation fails with your custom message            |

:::info
Secrets cannot be interpolated if their [encryption key](./encryption.md#memory-keys) is not initialized, but they are not considered missing. So even if there is a default value in the template, delivery still fails, but in this case with a `409` naming the key.
:::

## Interpolated vs raw delivery

Mounts deliver the interpolated result by default. Two situations deliver the **raw template** instead.

- Mounts with `rw=true` sync local edits back into Cicada, so they operate on the raw source. Combining it with `interpolated=true` is rejected, since syncing back an interpolated file would overwrite the template with resolved values.
- Mounts setting `interpolated=false`, for workflows that want the template itself on the device.

That gives a clean edit/deliver split. An admin workstation mounts with `rw=true` and edits templates in place with normal tools, while every service device mounts the same filesystem read-only and interpolated.
