# Access Control

Cicada has a granular access control model to provide clients access only to intended data and capabilities. **Users** and **devices** are assigned **groups**, and **policies** grant groups access to [environments](./secrets.md) and [filesystems](./filesystems.md).

```
  users ─┐                     ┌─ environments / secrets
         ├─ groups ─ policies ─┤
devices ─┘                     └─ filesystems
```

## Users

User sign-on supports **username/password** and **OAuth (GitHub, Google, and generic OIDC)**, with optional passkey and TOTP two-factor, all covered in [Advanced Setup](./setup/advanced.mdx). Three flags govern what a user can do.

- **enabled** controls access entirely. Disabled users cannot log in and have no API access, and an open session stops working too, since their login token is refused with `401` including on `/auth/manage`, so no password change, key creation or 2FA edit outlives the flag. New sign-ups start disabled until an admin enables them, unless `enable_new_users` is set.
- **admin** grants full API access, and admins bypass policy checks entirely.
- **super admin** grants and revokes *other* users' admin and super admin flags, and is the only user who can edit or delete a super admin. Users cannot change their own flags, and the last super admin (enabled, with both flags) can never be demoted, disabled or deleted. Such a write is refused with `409 Conflict`, and a batch delete containing them is refused whole, so an installation always keeps someone who can grant the flags.

The first user to sign up becomes an enabled super admin. The bootstrap is serialized across Core instances, so two sign-ups racing on an empty installation cannot both claim it and the loser becomes a plain user. Admins can also create users directly (`CreateUser`, or the Users tab), optionally without a password, in which case the user can only log in through an external provider until they set one.

Machines can act as users too, without a stored credential. With [workload identity](./setup/advanced.mdx#workload-identity), a CI job or Kubernetes service account exchanges its platform's token for a short-lived Cicada token and acts as the user of the rule it matched. That user gets its groups and admin flag from the rule alone, holds no login of its own, is never a super admin, and does not count as the first user.

The UI keeps the login tokens of every account you sign in to on a browser, so the user menu can **switch accounts** without re-entering credentials, or log any of them out individually.

API keys let scripts and integrations act as a user. Each is a `key` / `secret` pair carrying the full permissions of its creator, and can be disabled, expired (the UI offers 90 days by default, plus 180 days, 1 year, or never), restricted to source IPs, or deleted. A key can also be exchanged for a [short-lived API token](./ecosystem/api.md#short-lived-api-tokens) (1 hour by default, 24 hours at most, revocable), so the durable credential never travels beyond the exchange.

Keys are self-service. A user manages **their own** from the profile page, and admins manage anyone's, so disabling a compromised key does not need the owner around. A non-admin acting on someone else's key is refused with `403`, and a multi-select delete skips the keys that are not theirs.

## Devices

A device is a machine running the Periphery agent, authenticated by its public keys: a request signed with any of them is that device, and a key belongs to one device. The list normally holds one key, and two while the Periphery [rotates its key pair](./setup/connect-devices.mdx#key-rotation) or an admin stages a replacement. A rotation ends with only the new key. An admin can give a device's keys a max age, after which each [expires](./setup/connect-devices.mdx#key-expiry) (the Periphery rotates before then), and can issue a single-use [recovery key](./setup/connect-devices.mdx#recovery-keys) for a device whose own key no longer works. Disabled devices cannot access any files. Devices get their groups and [source IP whitelist](#source-ip-whitelists) from an admin, or from the [onboarding key](./setup/connect-devices.mdx) that registered them.

## Source IP whitelists

Users, devices, API keys and onboarding keys each carry a `cidr_whitelist`, a list of CIDR ranges (`10.0.0.0/8`, `fd00::/8`) or bare IPs the credential is accepted from. An empty list (the default) allows every IP. The checks stack, so an API key request must satisfy both the key's list and the owning user's, and they apply everywhere the credential is presented. That covers every login flow (password, 2FA completion, OIDC / GitHub / Google callbacks), every API call, the [short-lived tokens](./ecosystem/api.md#short-lived-api-tokens) minted from a key (whitelist changes cut existing tokens off on their next request), the [Vault API](./ecosystem/vault-api.md), the device websocket, and device onboarding. The onboarding key's list restricts where it may be presented from, and a device registered through it inherits that list, like the key's groups, unless the Periphery declares its own with `device_cidr_whitelist` / `CICADA_DEVICE_CIDR_WHITELIST`, which must include the address it onboards from and which admins can change afterwards. A request from outside the list is refused with `403 Forbidden`, distinct from the `401` of bad credentials, and invalid entries are refused with `400` on write. Entries are trimmed and blanks dropped rather than rejected, so a trailing comma or an empty line is not an error.

The whitelist is only as trustworthy as the client IP Core sees, so behind a reverse proxy configure [`trusted_proxies`](./setup/advanced.mdx#client-ip-and-trusted-proxies).

## Groups

A group is just a name, with nothing to create. Assign the same name to users, devices, onboarding keys, and policies, and it connects them. The Groups page shows every group with what is attached to it, and a user's or device's page lists the policies reaching it through its groups, disabled ones flagged since only enabled policies grant anything.

## Policies

A **policy** grants its groups access to resources.

| Field | Grants |
|---|---|
| `filesystems` | Read access to these filesystems' contents |
| `all_filesystems` | Read access to *every* filesystem, current and future, bypassing the `filesystems` list |
| `filesystem_write` | Also create, edit, move, and delete files in them |
| `environments` | Read secrets in these environments (what they inherit included) and interpolate them into files |
| `all_environments` | Read secrets in *every* environment, current and future, bypassing the `environments` list |
| `secret_write` | Also create, update, and delete secrets in them |

The `all_*` toggles keep the list they bypass, so switching one off restores the previous selection, and `filesystem_write` / `secret_write` apply across an `all_*` grant as they do across a list.

Environments form a [tree](./secrets.md#environments), and grants flow *up* it, never down: granting `app/prod` grants what it inherits from `app`, granting `app` grants nothing below it. `all_environments` covers every environment at any depth.

Policy records read back `filesystem_names` and `environment_names` (the environments' paths) next to the id lists, index aligned and resolved at read time so they follow renames. They are informational, since grants are written by id and the name lists are ignored on write.

Access to secrets is scoped by environment on both axes. A group granted `environments: ["app/prod"]` without `secret_write` can read those secrets but never modify them, and no policy combination gives it so much as a listing of secrets, or of environments, outside its grants. `ListEnvironments`, `GetEnvironment`, `ListSecrets`, `GetSecretInfo`, `ListSecretMappings`, the archive listings, `GetCounts` and `Search` are narrowed to the granted environments for non-admins, exactly as filesystem listings are narrowed to granted filesystems.

Policies are additive, so effective access is the union of all enabled policies covering a client's groups. There are no deny rules, and disabling a policy instantly revokes what it granted.

Everything *not* covered by policies is admin-only, meaning users, devices, policies themselves, onboarding keys, [encryption keys](./encryption.md), and [checkpoints](./checkpoints.md).

Instance metadata (encryption keys, key providers, secret providers, filesystem providers) sits in a middle read tier. Any **user** can list it and resolve names, for a filesystem's key selector or a mapping's provider link, but non-admins see identity and status only. Connection config (endpoints, credential references, key file paths) comes back blank, and full records are admin-only. [Secret mappings](./secrets.md) follow their environment instead, so a user sees the mappings of environments their policies grant. Devices and onboarding keys read none of this. Periphery consumes rendered content (interpolated files, environment files, change fingerprints), never provider topology, secret inventories, usernames, or groups. Those are user-only, and `ListGroups` is admin-only like the users, devices and policies it joins. One deliberate exception is that a *granted* sourced filesystem's record carries its repo link (provider endpoint + repo path), metadata of an entity the client was explicitly granted, never a credential.

## Separating duties

```
policy "dev-team"
  groups:        ["developers"]
  filesystems:   [app]            filesystem_write: true
  environments:  ["app/dev"]      secret_write: true

policy "prod-servers"
  groups:        ["prod-servers"]
  filesystems:   [app]            filesystem_write: false
  environments:  ["app/prod"]     secret_write: false

policy "prod-operators"
  groups:        ["operators"]
  environments:  ["app/prod"]     secret_write: true
```

Developers edit templates and manage dev secrets (reading what `app/dev` inherits from `app` along the way) but can't touch `app/prod` values. Production devices, onboarded with a key carrying the `prod-servers` group, deliver fully-resolved config but can't modify anything. Operators rotate prod secrets without any filesystem access, and nobody outside `prod-servers`, `operators`, and admins can read a prod secret. Nobody is granted `app` itself, so its shared values are only ever read through the stages.
