# Access Control

Cicada's access model is built from four pieces. **Users** and **devices** are the actors, **groups** tie them together, and **policies** grant groups access to [filesystems](./filesystems.md) and [secret environments](./secrets.md).

```
users ─┐                ┌─ filesystems  (read, or read + write)
       ├─ groups ─ policies ─┤
devices ┘               └─ secret environments  (interpolate, or + manage)
```

## Users

User sign-on supports **username/password** and **OAuth (GitHub, Google, and generic OIDC)**, with optional passkey and TOTP two-factor, all covered in [Advanced Setup](./setup/advanced.mdx). Three flags govern what a user can do.

- **enabled** controls access entirely. Disabled users cannot log in and have no API access. A session that was already open stops working too, since a disabled user's login token is refused with `401`, including on the profile self-service surface (`/auth/manage`), so no password change, key creation or 2FA edit outlives the flag. New sign-ups start disabled until an admin enables them (unless `enable_new_users` is set).
- **admin** grants full API access, and admins bypass policy checks entirely.
- **super admin** can grant and revoke *other* users' admin and super admin flags (on creation or update), and is the only kind of user who can edit or delete a super admin. Users cannot change their own flags, and the last super admin (enabled, with both flags) can never be demoted, disabled or deleted. Such a write is refused with `409 Conflict`, and a batch delete containing them is refused whole, so an installation always keeps someone who can grant the flags.

The first user to sign up on a fresh installation automatically becomes an enabled super admin. The bootstrap is serialized across Core instances, so two sign-ups racing on an empty installation cannot both claim it, and the loser is created as a plain user. Admins can also create users directly (`CreateUser`, or the Users tab), optionally without a password. Such a user can only log in through an external provider until they set one from their profile page.

The UI keeps the login tokens of every account you sign in to on a browser, so the user menu can **switch accounts** without re-entering credentials, and log any of them out individually.

API keys let scripts and integrations act as a user. Each key is a `key` / `secret` pair carrying the full permissions of the user who created it, and can be individually disabled, expired (the UI offers 90 days as the default, plus 180 days, 1 year, or never), restricted to source IPs, or deleted. A key can also be exchanged for a [short-lived API token](./ecosystem/api.md#short-lived-api-tokens) (1 hour by default, 24 hours at most, revocable), so the durable credential itself never travels beyond the exchange.

Keys are self-service. A user creates, lists, edits and deletes **their own** keys from the profile page, and admins can do the same for anyone's, so an admin disabling a compromised key does not need the owner to be around. A non-admin acting on someone else's key is refused with `403`, and a multi-select delete simply skips the keys that are not the caller's.

## Devices

A device is a machine running the Periphery agent, authenticated by its public key. Disabled devices cannot access any files. Devices get their groups (and their [source IP whitelist](#source-ip-whitelists)) either from an admin, or automatically from the [onboarding key](./setup/connect-devices.mdx) that registered them.

## Source IP whitelists

Users, devices, API keys and onboarding keys each carry a `cidr_whitelist`, which is a list of CIDR ranges (`10.0.0.0/8`, `fd00::/8`) or bare IPs the credential is accepted from. An empty list (the default) allows every IP. The checks stack, so an API key request must satisfy both the key's and the owning user's list, and they apply everywhere the credential is presented. That covers every login flow (password, 2FA completion, OIDC / GitHub / Google callbacks), every API call, the [short-lived tokens](./ecosystem/api.md#short-lived-api-tokens) minted from a key (whitelist changes cut existing tokens off on their next request), the [Vault API](./ecosystem/vault-api.md), the device websocket, and device onboarding (the onboarding key's list restricts where the key may be presented from, and a device registered through it inherits that list, like the key's groups, unless the Periphery declares its own with `device_cidr_whitelist` / `CICADA_DEVICE_CIDR_WHITELIST`, which must include the address it onboards from, and which admins change on the device afterwards). A request from outside the list is refused with `403 Forbidden`, distinct from the `401` of bad credentials, and invalid entries are refused with `400` when the list is written. Entries are trimmed, and blank ones are dropped rather than rejected, so a trailing comma in `CICADA_DEVICE_CIDR_WHITELIST` or an empty line in the UI's list is not an error.

The whitelist is only as trustworthy as the client IP Core sees, so behind a reverse proxy, configure [`trusted_proxies`](./setup/advanced.mdx#client-ip-and-trusted-proxies).

## Groups

A group is just a name, and there is nothing to create. Assign the same group name to users, devices, onboarding keys, and policies, and it connects them. The Groups page in the UI shows every group with the users, devices, policies, and onboarding keys attached to it, and a user's or device's page lists the policies reaching it through its groups (disabled ones flagged, since only enabled policies grant anything).

## Policies

A **policy** grants its groups access to resources.

| Field | Grants |
|---|---|
| `filesystems` | Read access to these filesystems' contents |
| `all_filesystems` | Read access to *every* filesystem, current and future, bypassing the `filesystems` list |
| `filesystem_write` | Also create, edit, move, and delete files in them |
| `environments` | Read secrets in these environments and interpolate them into files |
| `all_environments` | Read secrets in *every* environment, current and future, bypassing the `environments` list |
| `secret_write` | Also create, update, and delete secrets in them |

The `all_*` toggles keep the list they bypass, so switching one off restores the previous selection. `filesystem_write` and `secret_write` apply across an `all_*` grant exactly as they do across a list.

Policy records are read back with `filesystem_names` and `environment_names` next to the id lists. These are the current names of the granted resources, index aligned, and resolved at read time so they follow renames. They are informational, since grants are written by id, and the name lists are ignored on write.

Access to secrets is scoped by environment on both axes. A group granted `environments: ["base", "prod"]` without `secret_write` can resolve and read those secrets but never modify them, and no policy combination gives it so much as a listing of secrets, or of the environments themselves, outside its grants. `ListEnvironments`, `GetEnvironment`, `ListSecrets`, `GetSecretInfo`, `ListSecretMappings`, the archive listings, `GetCounts` and `Search` are all narrowed to the granted environments for non-admins, exactly as the filesystem listings are narrowed to the granted filesystems.

Policies are additive, so a client's effective access is the union of all enabled policies covering its groups. There are no deny rules. Disabling a policy instantly revokes what it granted.

Everything *not* covered by policies is reserved for admins. That means managing users, devices, policies themselves, onboarding keys, [encryption keys](./encryption.md), and [checkpoints](./checkpoints.md).

Instance metadata, meaning encryption keys, key providers, secret providers, and filesystem providers, sits in a middle read tier. Any **user** can list them and resolve their names (a filesystem's key selector, a mapping's provider link), but non-admins see identity and status only. Connection config (endpoints, credential references, key file paths) comes back blank, and the full records are admin-only. [Secret mappings](./secrets.md) instead follow their environment, so a user sees exactly the mappings of environments their policies grant. Devices and onboarding keys can read none of this. Periphery consumes rendered content (interpolated files, environment files, change fingerprints), never provider topology, secret inventories (`ListSecrets`, `GetSecretInfo`), usernames, or groups. Those are user-only surfaces, and `ListGroups` is admin-only like the users, devices and policies it joins. There is one deliberate exception. A *granted* sourced filesystem's record carries its repo link (provider endpoint + repo path), which is metadata of an entity the client was explicitly granted, and never a credential.

## Separating duties

```
policy "dev-team"
  groups:        ["developers"]
  filesystems:   [app]            filesystem_write: true
  environments:  ["base", "dev"]  secret_write: true

policy "prod-servers"
  groups:        ["prod-servers"]
  filesystems:   [app]            filesystem_write: false
  environments:  ["base", "prod"] secret_write: false

policy "prod-operators"
  groups:        ["operators"]
  environments:  ["prod"]         secret_write: true
```

Developers edit templates and manage dev secrets, but can't touch `prod` values. Production devices (onboarded with a key carrying the `prod-servers` group) deliver fully-resolved config, but can't modify anything. Operators rotate prod secrets without needing filesystem access at all, and nobody outside `prod-servers`, `operators`, and admins can read a prod secret.
