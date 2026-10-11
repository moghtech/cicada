# Templates

Any file in a [filesystem](./filesystems.md) can reference [secrets](./environments.md) by name. On delivery the references are **interpolated**, resolved by Core from the environments selected on the [mount](./mounts.md) as Periphery fetches the file. The stored file keeps only the reference, and the resolved value exists solely in device memory.

```yaml
database:
  url: postgres://app:[[DB_PASSWORD]]@db:5432/app
api:
  stripe_key: [[STRIPE_KEY]]
```

Mounted with `env=app/prod`, where `app/prod` holds `DB_PASSWORD=hunter2` and `STRIPE_KEY=sk_live_..`, the device receives the resolved lines.

| Template line | Delivered to the device |
|---|---|
| `url: postgres://app:[[DB_PASSWORD]]@db:5432/app` | `url: postgres://app:hunter2@db:5432/app` |
| `stripe_key: [[STRIPE_KEY]]` | `stripe_key: sk_live_..` |

## Interpolation modes

The reference syntax is set per filesystem and overridden per file, so you can pick whichever style doesn't collide with the file's own.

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

Pick modes to avoid fighting the target format. Docker compose already uses `${VAR}` for its own substitution, so keep compose files on `Brackets`. A format where `[[...]]` is meaningful, like TOML section arrays, can use `CurlyBrackets` or `EnvVar` instead, or escape the literal occurrences.

Set `Disabled` when a file should be delivered byte-for-byte as stored. Files [rendered by another Cicada Core](./filesystems.md#raw-or-rendered-contents) are set to it for that reason: they arrive already interpolated, their escapes consumed.

<details>
<summary>Delimiter edge cases, names a mode cannot reference, and the Inherit refusal</summary>

- A filesystem has nothing to inherit from, so setting one to `Inherit` is refused with `400`.
- A reference ends at the mode's closing delimiter and splits at its first `:` (see [missing secrets](#missing-secrets)), so Core refuses `:` in secret names.
- A closing delimiter right after a reference stays literal, so `{"port": {{PORT}}}` delivers `{"port": 5432}`. An opener right before one reads as an escape instead (`[[[PORT]]]` is the literal `[[PORT]]`), so separate them with a space (`[ [[PORT]] ]`).
- A name containing `]` cannot be referenced in `Brackets` mode, nor one containing `}` in `CurlyBrackets` or `EnvVar` mode, and a name containing the mode's opener (`[[`, `{{` or `${`) reads as a nested reference.
- Such names are allowed, since the other modes and the env file exports serve them, so pick the mode accordingly.

</details>

## Which secrets are available

Interpolation resolves against the secret environments selected on the mount with `env=`. Each is first expanded to its ancestors (a child [inherits](./environments.md#environments) its parents), then they apply in order, the later one winning on name collisions. So `env=app/prod` resolves `app/prod` over `app`, and a child wins over its ancestors even when one is listed after it (see [Layering several environments](./environments.md#layering-several-environments)).

```toml
filesystems = ["app|env=app/prod"]
```

Two things must both be true for a secret to resolve.

1. The environment is listed in the mount's `env=` parameter, or is an ancestor of one that is.
2. The device is granted the listed environment, by a [policy](./access-control.md#policies) or through a group named like its path ([implied access](./access-control.md#implied-access)). A grant on `app/prod` covers what it inherits from `app`.

## Missing secrets

What happens when a name doesn't exist in the selected environments is set per reference, with shell-style modifiers after the name.

| Reference | On missing secret |
|---|---|
| `[[DB_PASSWORD]]` | Interpolation fails with `Missing secret 'DB_PASSWORD'` |
| `[[DB_PASSWORD:-hunter2]]` | Falls back to the default value `hunter2` |
| `[[DB_PASSWORD:?set this in the prod environment]]` | Interpolation fails with your custom message |

Delivery fails loudly by default rather than handing your service a config with a hole in it, and the error shows up in the Periphery logs. Use `:-` defaults for optional values.

A secret whose [encryption key](./encryption.md#memory-keys) awaits initialization is not missing, only unreadable. A read that would use it fails with `409` naming the key, whatever the reference's modifier, until the key is initialized.

<details>
<summary>No fallback for an unreadable secret, and the reads it fails</summary>

- It is never replaced by the value an ancestor holds, by what a mapping of its environment resolves, or by the `:-` default, any of which would hand the device a different value than the one stored.
- A name a later environment wins is read from there as usual, since the unreadable secret would not be used.
- Every interpolated read behaves the same: mounts, `GetNode` and the other file reads, and files [rendered for another Cicada Core](./filesystems.md#raw-or-rendered-contents), which keep their previous content there until the read succeeds.

</details>

## Interpolated vs raw delivery

Mounts deliver the interpolated result by default. Two situations deliver the **raw template** instead.

- Mounts with `rw=true` sync local edits back into Cicada, so they operate on the raw source. Combining it with `interpolated=true` is rejected, since syncing back an interpolated file would overwrite the template with resolved values.
- Mounts setting `interpolated=false`, for editing workflows that want the template itself on the device.

That gives a clean edit/deliver split. An admin workstation mounts with `rw=true` and edits templates in place with normal tools, while every service device mounts the same filesystem read-only and interpolated.
