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
- **admin** grants full API access, and admins bypass policy checks entirely. Some writes take a super admin instead, such as the flags below, the [app key](./encryption.md#app-secrets) and the keys and key providers the login providers' client secrets load through, [login providers and trusted issuers](./setup/advanced.mdx#stored-login-providers), a super admin's API keys and signing keys (beyond disabling or deleting one), and the fields naming [paths on the Core host](#paths-on-the-core-host).
- **super admin** grants and revokes *other* users' admin and super admin flags, and is the only user who can edit or delete a super admin. Users cannot change their own flags, and the last super admin (enabled, with both flags) can never be demoted, disabled or deleted. Such a write is refused with `409 Conflict`, and a batch delete containing them is refused whole, so an installation always keeps someone who can grant the flags.

The first user to sign up becomes an enabled super admin. The bootstrap is serialized across Core instances, so two sign-ups racing on an empty installation cannot both claim it and the loser becomes a plain user. Admins can also create users directly (`CreateUser`, or the Users page), optionally without a password, in which case the user can only log in through an external provider until they set one.

Machines can act as users too, without a stored credential. With [workload identity](./setup/advanced.mdx#workload-identity), a CI job or Kubernetes service account exchanges its platform's token for a short-lived Cicada token and acts as the user of the rule it matched. That user gets its groups, admin flag and enabled state from the rule and its issuer alone, so a workload is stopped by disabling its rule or issuer, not the user (for an issuer in the Core config, with a restart). It holds no login of its own, is never a super admin, and does not count as the first user.

The UI keeps the login tokens of every account you sign in to on a browser, so the user menu can **switch accounts** without re-entering credentials, or log any of them out individually. The browser's tabs share these tokens, each tab with its own current account. Logging an account out in one tab logs it out of every tab, and a tab showing that account goes to the login page at once, dropping what it had loaded, decrypted secrets included, as switching accounts does. A tab whose token Core refuses (expired, its user deleted, or outside the user's IP whitelist) goes to the login page without sending the token again, since every refused request counts against the [login rate limit](./setup/advanced.mdx#sessions) of its IP. A disabled user's tab instead shows *User Not Enabled*, since Core still lets a user read its own account, and keeps checking until the user is enabled again or logs out; everything else refuses the token.

API keys let scripts and integrations act as a user. Each is a `key` / `secret` pair carrying the full permissions of its creator, and can be disabled, expired (the UI offers 90 days by default, plus 180 days, 1 year, or never), restricted to source IPs, or deleted, by its owner or an admin. A super admin's key can manage login providers and trusted issuers, so only a super admin may re-enable, rename or re-restrict one; any admin may still disable or delete it. A key can also be exchanged for a [short-lived API token](./ecosystem/api.md#short-lived-api-tokens) (1 hour by default, 24 hours at most, revocable), so the durable credential never travels beyond the exchange.

[Signing keys](./ecosystem/api.md#signing-keys) let tools that sign their requests (the Terraform provider, the Rust client) act as a user as well. Each is an Ed25519 key pair: Core keeps only the public key, which verifies signatures and can make none, and every request is signed with the private key, which is never sent. A captured request can therefore not be altered or used at another Core, and Core refuses it when it is sent again. Signing keys follow the API key rules. One can expire (90 days by default in the UI), be restricted to source IPs, and be disabled or deleted by its owner or an admin, while only a super admin may re-enable, rename or re-restrict a super admin's. A disabled user's keys are refused, and a workload user holds none. Creating one takes a login session with a recent login, so neither an API key nor a signing key can mint another. A public key belongs to one credential only, so one already held by a signing key, device, onboarding key or recovery key is refused with `409`.

Keys are self-service. A user manages **their own** from the profile page, and admins manage anyone's, so disabling a compromised key does not need the owner around. A non-admin acting on someone else's key is refused with `403`, and a multi-select delete skips the keys that are not theirs.

### Paths on the Core host

Some fields point Core at its own disk.

- A Disk [encryption key](./encryption.md#disk-keys)'s `path`, the key file Core reads (and writes, when creating the key finds none there).
- The credential files of [secret providers](./secrets.md#secret-providers), [key providers](./encryption.md#key-providers) and [filesystem providers](./filesystems.md#filesystem-providers): `token_path`, and an OVH KMS provider's `certificate_path` / `certificate_key_path`.
- A git filesystem provider endpoint that is not an `https://` URL, such as a local path or a `file://` URL, which git clones straight off the Core host.

Setting or changing one of these takes a **super admin**, on create and update alike, and an admin gets `403`. Clearing a path needs no super admin, since Core then reads nothing, and neither does sending the stored value back unchanged, which is no change. Admins keep every other field of these resources. Since a Disk key requires its path, only a super admin can create one.

The reason is what Core does with the file. A provider sends its credential file's contents to the endpoint the provider names, as the Vault token header, in the Barbican authentication request, as the git password, or, for a [Cicada provider](#remote-cicada-identities) with an API key, as the API secret to the remote Core's `CreateApiToken`. A Cicada provider with a signing key only signs with the file's key and never sends it, and Core checks a Cicada credential file against the provider's auth mode before using it (an API secret has to look like `S_…_S`), so it never sends a private key as a secret. Whoever sets both the path and the endpoint can therefore make Core read any file its process can read and send it to a server of their choice. That includes the JWT secret, which is enough to forge a super admin's session, as well as the database password and Disk key files. The rule keeps that power with super admins, who hold every privilege anyway. The [Terraform provider](./ecosystem/terraform.md) needs a super admin's API key for these fields.

### Changing a provider's endpoint

The endpoint is the other half of that pair. A provider sends its stored credential to its endpoint, so an admin allowed to edit a provider could otherwise point it at a server of their own and collect a credential they were never given. Core therefore never sends a stored credential to a new endpoint. An update that changes the `endpoint` of a [secret](./secrets.md#secret-providers), [key](./encryption.md#key-providers) or [filesystem](./filesystems.md#filesystem-providers) provider, or a Barbican provider's `auth_endpoint` (secret and key providers alike, since the application credential secret is sent to Keystone there), is refused with `400` unless the same request supplies the credential again, or on a git filesystem provider drops it. There are three ways to do that.

- **Inline**, which any admin may send: a non-empty `credential`, or for an OVH KMS provider a complete credential on its own, the token (`credential`) or a certificate with its private key. On an OVH KMS provider the parts sent replace the stored credential when the endpoint moves, so a token sent alone drops a stored certificate, and the other way round. Without an endpoint change, a partial update keeps the stored part instead.
- **As the credential file paths**, sent again even when unchanged. Only a super admin may send them, like any path on the Core host, and the request must cover every path the provider stores: `token_path`, and on an OVH KMS provider `certificate_path` and `certificate_key_path`, each sent again or cleared with an empty string. A stored path left out would still be read and sent to the new endpoint, so that update is refused too, and the `400` does not name the missing path. A plain admin may send a stored path back unchanged, but it does not count.
- **By dropping the credential**, on a git filesystem provider only: `clear_credential: true` leaves nothing stored to reach the new endpoint, so the provider moves without a token, as for public repositories.

A plain admin changing the endpoint of a provider that reads its credential from a file therefore enters the credential inline, which moves the provider to database storage. An endpoint equal to the stored one once normalized (surrounding whitespace, a filesystem provider's trailing `/`) is no change, so an update may send the stored endpoint back along with other fields and needs nothing more. A provider holding no credential, inline or on files, such as a filesystem provider for public repositories, changes its endpoint freely, and creating a provider is unaffected. The provider pages in the UI ask for the credential when the endpoint changes. The [Terraform provider](./ecosystem/terraform.md) sends the configured one along, or drops the stored one from a filesystem provider configured without a credential.

A [Cicada](./secrets.md#cicada-secrets) provider, secret, filesystem and [key provider](./encryption.md#cicada-keys) alike, always holds a credential, so its endpoint never moves without the credential sent again, and dropping it is refused. Its `credential_id`, the remote API key that also chooses the auth mode, follows the endpoint's rule. Changing it, to another key or to the other mode (setting it on a signing key provider, clearing it with `""` on an API key provider), is refused with `400` unless the same request supplies the credential again, inline or as a super admin's `token_path`, since the stored credential belongs to the old key or mode. Sending the stored value back is no change. A Cicada provider whose endpoint, credential or `credential_id` changes is verified against the remote before the update is stored. An update storing a new credential is refused with `409` when another update changed the `credential_id` meanwhile, since the credential was checked against the previous one.

### Remote Cicada identities

A [Cicada secret provider](./secrets.md#cicada-secrets), [filesystem provider](./filesystems.md#cicada-filesystems) or [key provider](./encryption.md#cicada-keys) acts on the remote Core as one of that Core's users, with exactly that user's grants there. Give it a user of its own, able to read what this Core sources and nothing else.

1. **On the remote**, create a dedicated user without admin. Admins bypass policies, so a provider acting as one could read everything on the remote, and Core logs a warning when it finds one. Put the user in a group of its own, and give that group a policy granting read only (no `secret_write` or `filesystem_write`) on
   - the environments mapped from here, keeping in mind that a grant covers what they inherit, so their ancestors' values come along,
   - the filesystems sourced from here,
   - and for a [rendered](./filesystems.md#raw-or-rendered-contents) source, the environments it lists.

   A user serving a [key provider](./encryption.md#cicada-keys) needs no policy at all: the remote key's [`kms` flag](./encryption.md#serving-as-a-kms) is itself the grant.
2. Set the user's [source IP whitelist](#source-ip-whitelists) to this Core's egress IPs, and give the key below the same list.
3. **Sign in to the remote as that user** (it needs a password, or a login provider, for this) and open **Profile**. Create one key per provider, so each can be rotated or revoked on its own.
   - **API Keys**: create an API key. Its key `K_…_K` is the provider's `credential_id`, and its secret `S_…_S` the provider's credential.
   - **Signing Keys**: create a signing key, and leave the provider's `credential_id` empty. Either paste the private key the remote shows once into the provider's credential, or, better, generate the pair on this Core's host and register only its public key on the remote, so the private key never crosses the network.

     ```bash
     openssl genpkey -algorithm ed25519 -out /etc/cicada/remote.key  # stays on this Core's host
     openssl pkey -in /etc/cicada/remote.key -pubout                 # the public key to register
     ```

     Then point the provider's `token_path` at the file (as a super admin, see [Paths on the Core host](#paths-on-the-core-host)), readable by the Core process.

An API key does not depend on clocks, but its secret travels to the remote about once an hour to mint a token, and the token with every request. A signing key sends nothing reusable, but needs the remote configured with the provider's address (its `host`, or one of its `extra_hosts`), both Cores' clocks within the remote's tolerance, and no proxy rewriting paths or retrying requests (see [Cicada secrets](./secrets.md#cicada-secrets)).

Keys expire (the profile page offers 90 days by default), so rotate before they do. Create the new key, update the provider's `credential_id` and credential in one request, then delete the old key on the remote, which also cuts off the tokens minted from it.

## Devices

A device is a machine running the Periphery agent, authenticated by its public keys: a request signed with any of them is that device, and a key belongs to one device (and to no other credential, such as a user's signing key). The list normally holds one key, and two while the Periphery [rotates its key pair](./setup/connect-devices.mdx#key-rotation) or an admin stages a replacement. A rotation ends with only the new key. An admin can give a device's keys a max age, after which each [expires](./setup/connect-devices.mdx#key-expiry) (the Periphery rotates before then), and can issue a single-use [recovery key](./setup/connect-devices.mdx#recovery-keys) for a device whose own key no longer works. Disabled devices cannot access any files. Devices get their groups and [source IP whitelist](#source-ip-whitelists) from an admin, or from the [onboarding key](./setup/connect-devices.mdx) that registered them.

## Source IP whitelists

Users, devices, API keys, signing keys and onboarding keys each carry a `cidr_whitelist`, a list of CIDR ranges (`10.0.0.0/8`, `fd00::/8`) or bare IPs the credential is accepted from. An empty list (the default) allows every IP. The checks stack, so a request with an API key or signing key must satisfy both the key's list and the owning user's, and they apply everywhere the credential is presented. That covers every login flow (password, 2FA completion, OIDC / GitHub / Google callbacks), every API call, the [short-lived tokens](./ecosystem/api.md#short-lived-api-tokens) minted from a key (whitelist changes cut existing tokens off on their next request), the [Vault API](./ecosystem/vault-api.md), the device websocket, and device onboarding. The onboarding key's list restricts where it may be presented from, and a device registered through it inherits that list, like the key's groups, unless the Periphery declares its own with `device_cidr_whitelist` / `CICADA_DEVICE_CIDR_WHITELIST`, which must include the address it onboards from and which admins can change afterwards. A request from outside the list is refused with `403 Forbidden`, distinct from the `401` of bad credentials, and invalid entries are refused with `400` on write. The password step of a login is the exception: a correct password from outside the user's list is answered like a wrong one (`401 Invalid login credentials`, the reason in Core's log), so the answer never confirms the password to whoever tries it from elsewhere. Entries are trimmed and blanks dropped rather than rejected, so a trailing comma or an empty line is not an error.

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
| `environments` | Read secrets in these environments, values included, and what they inherit through the env file exports, Vault API reads and interpolation into files |
| `all_environments` | Read secrets, values included, in *every* environment, current and future, bypassing the `environments` list |
| `secret_write` | Also create, update, and delete secrets in them |

A read grant on an environment is a grant of its **plaintext values**, not only of interpolation. A granted client reads the environment's own secrets through `GetSecret` and `FindSecret` (and their info through `GetSecretInfo`). What the environment inherits from its ancestors comes through the merged reads: the env file exports, [Vault API](./ecosystem/vault-api.md) reads and interpolation into files, where the environment's own secret wins over an ancestor's of the same name. The secret reads stay with the environment itself, so a grant of `app/prod` alone gets a `403` for `GetSecret` on a secret stored in `app`, and a `404` from `FindSecret` on `app/prod` for a name it only inherits. An ancestor's secret that the child overrides is out of that grant's reach entirely. Grant an environment only to groups that may see its values. A filesystem [rendered by another Cicada Core](./filesystems.md#raw-or-rendered-contents) holds that Core's secret values in its files, so a read grant on it grants those values too.

The `all_*` toggles keep the list they bypass, so switching one off restores the previous selection, and `filesystem_write` / `secret_write` apply across an `all_*` grant as they do across a list.

Environments form a [tree](./secrets.md#environments), and grants flow *up* it, never down: granting `app/prod` grants what it inherits from `app` through the merged reads above, granting `app` grants nothing below it. `all_environments` covers every environment at any depth.

Policy records read back `filesystem_names` and `environment_names` (the environments' paths) next to the id lists, index aligned and resolved at read time so they follow renames. They are informational, since grants are written by id and the name lists are ignored on write. An id listed twice in a grant list is stored once.

Access to secrets is scoped by environment on both axes. A group granted `environments: ["app/prod"]` without `secret_write` can read those secrets but never modify them, and no policy combination gives it so much as a listing of secrets, or of environments, outside its grants. `ListEnvironments`, `GetEnvironment`, `ListSecrets`, `GetSecretInfo`, `ListSecretMappings`, the archive listings, `GetCounts` and `Search` are narrowed to the granted environments for non-admins, exactly as filesystem listings are narrowed to granted filesystems.

Policies are additive, so effective access is the union of all enabled policies covering a client's groups. There are no deny rules, and disabling a policy instantly revokes what it granted.

Everything *not* covered by policies is admin-only, meaning users, devices, policies themselves, onboarding keys, [encryption keys](./encryption.md), and [checkpoints](./checkpoints.md).

Instance metadata (encryption keys, key providers, secret providers, filesystem providers) sits in a middle read tier. Any **user** can list it and resolve names, for a filesystem's key selector or a mapping's provider link, but non-admins see identity and status only. Connection config (endpoints, credential references, key file paths) comes back blank, and full records are admin-only. [Secret mappings](./secrets.md) follow their environment instead, so a user sees the mappings of environments their policies grant. Devices and onboarding keys read none of this. Periphery consumes rendered content (interpolated files, environment files, change fingerprints), never provider topology, secret inventories, usernames, or groups. Those are user-only, and `ListGroups` is admin-only like the users, devices and policies it joins. One deliberate exception is that a *granted* sourced filesystem's record carries its repo link (provider endpoint + repo path, or the remote Cicada filesystem's page), metadata of an entity the client was explicitly granted, never a credential.

One ability sits outside the tiers. An encryption key a super admin flags [`kms`](./encryption.md#serving-as-a-kms) serves the key-wrapping reads `WrapKey` / `UnwrapKey` to **any enabled user** (devices and onboarding keys still get a `403`): the flag is the whole grant, no policy takes part or is needed, and every user or device call, refused ones included, lands in the [audit trail](./audit-logs.md) against the key. Setting and unsetting the flag is super admin only, and giving each consuming Core its own [remote identity](#remote-cicada-identities) keeps the trail saying which Core wrapped what.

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
