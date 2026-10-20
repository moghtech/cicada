# Access Control

Cicada has a granular access control model, giving clients access only to the intended data and capabilities. **Users** and **devices** are assigned **groups**. For basic permissioning, group members implicitly can read the environment and filesystem with exactly the same name ([implied access](#implied-access)). **Policies** cover more complex rules. They grant groups read / write access on any number of [environments](./environments.md) and [filesystems](./filesystems.md).

```mermaid
flowchart LR
  U[Users] -->|groups| G[Groups]
  D[Devices] -->|groups| G
  G --> P[Policies]
  P -->|"read / write"| F[Filesystems]
  P -->|"read / write"| E[Environments / Secrets]
  G -.->|"same name, read only"| F
  G -.->|"same name, read only"| E
```

## Users

User sign-on supports **username/password** and **OAuth (GitHub, Google, and generic OIDC)**, with optional passkey and TOTP two-factor. All of this is covered in [Authentication](./setup/authentication.mdx). Three flags govern what a user can do.

### User flags

| Flag          | Grants                                                                                                                                                                            | Who sets it                                                                                      | Guard                                                                                                                                                 |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`     | Basic access. A disabled user cannot log in, has no API access, and an open session stops working. The login token and every API key is refused with `403` _User is not enabled_. | An admin. New users start disabled until an admin enables them, unless `enable_new_users` is set | A user cannot disable themself. `enabled` in their own `UpdateUser` is ignored, and the rest applies. The last super admin cannot be disabled (`409`) |
| `admin`       | Full access to environments and filesystems. Manage non-admin users, devices, groups, and policies. Admins bypass policy checks entirely.                                         | A super admin (another user)                                                                     | Users cannot change their own flags, the API ignores these calls. Revoking it from the last super admin is refused (`409`)                            |
| `super_admin` | Grants and revokes _other_ users' `admin` and `super_admin` flags. The only user who can edit or delete a super admin                                                             | A super admin (another user)                                                                     | The last super admin can never be demoted, disabled or deleted. A batch delete containing all super admins is refused                                 |

The last-super-admin guard keeps someone around who can grant the flags. Some writes take a super admin instead of an admin:

- The flags above, on `UpdateUser` and on `CreateUser`.
- The [app key](./encryption.md#app-secrets), and the keys and key providers the login providers' client secrets load through.
- Moving an encryption key to another key provider, and changing the connection or credential of a [key provider](./encryption.md#verifying-updating-and-deleting-a-provider) any key lives on.
- [Login providers and trusted issuers](./setup/authentication.mdx#external-login).
- A super admin's API keys and signing keys, beyond disabling or deleting one.
- The fields naming [paths on the Core host](#paths-on-the-core-host).

### The first user and `CreateUser`

- The first user to sign up becomes an enabled super admin. Core can also create that user from the config. [`init_admin_username`](./setup/authentication.mdx#registration) names a user Core creates with the same flags, on a start that finds no user.
- Admins create users directly with `CreateUser` or the Users page, with a password the user then logs in with. A user created without a password cannot log in at all. People who log in through a provider sign up themselves (see [Registration](./setup/authentication.mdx#registration)), and an admin grants their access afterwards.

```hcl
resource "cicada_user" "deployer" {
  username = "deployer"
  password = var.deployer_password # create only; without one the user cannot log in
  groups   = ["deployers"]
  # admin / super_admin need a super admin's key
}
```

<details>
<summary>Racing first sign-ups, and why a user created without a password stays locked out</summary>

- The bootstrap is serialized in the database. Two sign-ups racing on an empty installation cannot both claim it, and the loser becomes a plain user. The init admin takes the same lock, and is not created at all when a sign-up gets there first.
- No request sets another user's password. An external login reaches only a user it is linked to, and only the logged in user can link it. A person signing in through a provider under the same name gets a new user of their own, with the name suffixed when it is taken. That user has none of the created user's groups or flags.

</details>

### Workload users

Machines can act as users too, without a stored credential. With [workload identity](./setup/authentication.mdx#trusted-issuers), a CI job or Kubernetes service account exchanges its platform's token for a short-lived Cicada token. It then acts as the user of the rule it matched.

- The user gets its groups, admin flag and enabled state from the rule and its issuer alone. A workload is stopped by disabling its rule or issuer, not the user. `UpdateUser` refuses `enabled`, `groups`, `admin` and `super_admin` on it with `400`.
- The user holds no login of its own, is never a super admin, and does not count as the first user.
- The user creates no credential either, whatever its rule grants. An admin rule's user is refused (`403`) onboarding keys or a new public key of one, recovery keys, devices or new public keys of one, and users with a password. Any of these would outlive the rule.
- A rule can admit **devices** another way. An [onboarding key bound to it](./setup/connect-devices.mdx#onboard-with-a-platform-token) onboards the pods and jobs presenting its tokens, with the key's groups. The rule's user is not involved.
- Admins pick that rule from a listing of the issuers' rules by id and name (`ListTrustedIssuerRules`). The listing says nothing of what a rule accepts. The issuers' configuration stays with super admins.

<details>
<summary>Switching accounts in the UI</summary>

- The UI keeps the login tokens of every account you sign in to on a browser. The user menu can **switch accounts** without re-entering credentials, or log any of them out individually.
- The browser's tabs share these tokens, each tab with its own current account.
- Logging an account out in one tab logs it out of every tab. A tab showing that account goes to the login page at once, dropping what it had loaded, decrypted secrets included. Switching accounts drops it too.
- A tab whose token Core refuses (expired, ended, its user deleted, or outside the user's IP whitelist) goes to the login page without sending the token again. Every refused request except an expired or ended session's counts against the [login rate limit](./setup/authentication.mdx#rate-limiting) of its IP.
- A disabled user's tab instead shows _User Not Enabled_, since Core still lets a user read its own account. It keeps checking until the user is enabled again or logs out. Everything else refuses the token.

</details>

<details>
<summary>Ending sessions</summary>

- Changing how a user logs in ends every other login session of the user. This covers the password, enrolling or removing TOTP or a passkey, and unlinking a login. Their tokens are refused with `401` _The session has ended_, without counting against the IP's login attempts. The session which made the change stays, so the UI isn't logged out while it shows, say, the new recovery codes.
- `EndUserSessions` ends all of a user's login sessions, the one making the request included (log out everywhere). Users end their own, and admins anyone's. A super admin's sessions take a super admin.
- Login sessions are the tokens Core issues at a login: the UI's, a Vault client's JWT, a workload's exchanged token. API keys, signing keys and API tokens are separate credentials, and none of this ends them. Disable or delete them instead.

</details>

### API keys and signing keys

API keys let scripts and integrations act as a user. [Signing keys](./ecosystem/api.md#signing-keys) let tools that sign their requests (the Terraform provider, the Rust client) do the same. Both carry the full permissions of their user and follow the same management rules.

|                                                                           | API key                                                                                                                                                                                                                                | Signing key                                                                                                                                            |
| ------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| What it is                                                                | A `key` / `secret` pair                                                                                                                                                                                                                | An Ed25519 key pair. Core keeps only the public key, which verifies signatures and can make none                                                       |
| What travels on the wire                                                  | The secret, with every request                                                                                                                                                                                                         | A signature made with the private key, which is never sent                                                                                             |
| Replay                                                                    | A captured secret works until the key is disabled or deleted                                                                                                                                                                           | A captured request cannot be altered or used at another Core. Core refuses it when it is sent again                                                    |
| Expiry and whitelist                                                      | Optional expiry (the UI offers 90 days by default, plus 180 days, 1 year, or never) and a [source IP whitelist](#source-ip-whitelists)                                                                                                 | The same (90 days by default in the UI)                                                                                                                |
| Who creates it                                                            | Its user, from the profile page, with a login session that has a recent login                                                                                                                                                          | The same. A public key belongs to one credential only. One already held by a signing key, device, onboarding key or recovery key is refused with `409` |
| Who manages it                                                            | Its owner or an admin: disable, delete, rename, restrict. A super admin's key can manage login providers and trusted issuers, so only a super admin may re-enable, rename or re-restrict one. Any admin may still disable or delete it | The same                                                                                                                                               |
| Mints [short-lived API tokens](./ecosystem/api.md#short-lived-api-tokens) | Yes. 1 hour by default, 24 hours at most, revocable, so the durable credential never travels beyond the exchange                                                                                                                       | No                                                                                                                                                     |
| Disabled or workload user                                                 | A disabled user's keys are refused. A workload user holds none                                                                                                                                                                         | The same                                                                                                                                               |

- Keys are self-service. A user manages **their own** from the profile page, and admins manage anyone's, so disabling a compromised key does not need the owner around.
- A non-admin acting on someone else's key is refused with `403`, and a multi-select delete skips the keys that are not theirs.
- Creating either takes a login session with a recent login, so neither an API key nor a signing key can mint another.

### Paths on the Core host

Some fields point Core at its own disk. Setting or changing one takes a **super admin**, on create and update alike. An admin gets `403`.

| Field                                                                    | On which resource                                                                                                                                                                                                 | What Core does with the file                                                                                                                                                                                                                                         |
| ------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `path`, when absolute                                                    | A Disk [encryption key](./encryption.md#disk-keys)                                                                                                                                                                | Reads the key file, and writes it when creating the key finds none there. A relative path, or none, names a file inside Core's key directory, which any admin may set                                                                                                |
| `token_path`                                                             | [Secret providers](./environments.md#external-secret-providers), [key providers](./encryption.md#external-keys), [filesystem providers](./filesystems.md#filesystem-providers)                                    | Sends its contents to the provider's endpoint, as the Vault token header, in the Barbican authentication request, as the git password, or as the API secret to the remote Core's `CreateApiToken` for a [Cicada provider](#remote-cicada-identities) with an API key |
| `token_path`                                                             | A Cicada provider with a signing key                                                                                                                                                                              | Signs with the file's key and never sends it. Core checks the file against the provider's auth mode first (an API secret has to look like `S_…_S`), so it never sends a private key as a secret                                                                      |
| `certificate_path` / `certificate_key_path`                              | An OVH KMS [key provider](./encryption.md#external-keys)                                                                                                                                                          | Presents them as the mTLS client certificate and key to the KMS                                                                                                                                                                                                      |
| `jwt_path`                                                               | Vault, Barbican and Cicada [key providers](./encryption.md#external-keys) and [secret providers](./environments.md#external-secret-providers), Cicada [filesystem providers](./filesystems.md#cicada-filesystems) | Reads the workload identity token and presents it to the endpoint's login: a Vault JWT login, Keystone's federated login, or the remote Core's token exchange. The token lives an hour, but it is a live identity for that hour                                      |
| `endpoint` that is not an `https://` URL (a local path, a `file://` URL) | A git filesystem provider                                                                                                                                                                                         | Git clones straight off the Core host                                                                                                                                                                                                                                |

```hcl
resource "cicada_secret_provider" "vault" {
  name       = "vault"
  kind       = "Vault"
  endpoint   = "https://vault.example.com"
  token_path = "/var/lib/cicada/vault-token" # a file on the Core host: super admin only
}
```

The reason is what Core does with the file. Whoever sets both the path and the endpoint can make Core read any file its process can read and send it to a server of their choice. That includes the JWT secret, which is enough to forge a super admin's session, as well as the database password and Disk key files. The rule keeps that power with super admins, who hold every privilege anyway. The [Terraform provider](./ecosystem/terraform.md) therefore needs a super admin's API key for these fields.

<details>
<summary>Clearing or re-sending a path, and key providers with keys on them</summary>

Clearing a path needs no super admin, since Core then reads nothing. Neither does sending the stored value back unchanged, which is no change. Admins keep every other field of these resources. A key provider an encryption key lives on is the exception. Changing its connection or credential, a cleared path included, takes a super admin ([Verifying, updating and deleting a provider](./encryption.md#verifying-updating-and-deleting-a-provider)).

</details>

### Changing a provider's endpoint

A provider sends its stored credential to its endpoint. An admin allowed to edit a provider could otherwise point it at a server of their own and collect a credential they were never given. Core therefore never sends a stored credential to a new endpoint. An update changing the `endpoint` of a [secret](./environments.md#external-secret-providers), [key](./encryption.md#external-keys) or [filesystem](./filesystems.md#filesystem-providers) provider is refused with `400` unless the same request supplies the credential again, or drops it. The same goes for a Barbican provider's `auth_endpoint`, on secret and key providers alike, since the application credential secret is sent to Keystone there.

| Way                                    | Who may use it                                                                | What the request carries                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| -------------------------------------- | ----------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Inline**                             | Any admin                                                                     | A non-empty `credential`. For an OVH KMS provider a complete credential on its own, the token (`credential`) or a certificate with its private key                                                                                                                                                                                                                                                                                                                                     |
| **The credential file paths, re-sent** | A super admin only, like any [path on the Core host](#paths-on-the-core-host) | Every path the provider stores, each sent again (even unchanged) or cleared with an empty string: `token_path`, and on an OVH KMS provider `certificate_path` and `certificate_key_path`. A stored path left out would still be read and sent to the new endpoint, so that update is refused too, and the `400` does not name the missing path. A plain admin may send a stored path back unchanged, but it does not count A workload identity counts the same: send `jwt_path` again. |
| **`clear_credential: true`**           | Any admin, on a git filesystem provider only                                  | Nothing. The provider moves without a token, as for public repositories, since nothing stored can reach the new endpoint                                                                                                                                                                                                                                                                                                                                                               |

- A plain admin changing the endpoint of a provider that reads its credential from a file enters the credential inline. This moves the provider to database storage.
- A provider holding no credential, inline or on files, changes its endpoint freely. One example is a filesystem provider for public repositories. Creating a provider is unaffected.
- The provider pages in the UI ask for the credential when the endpoint changes. The [Terraform provider](./ecosystem/terraform.md) sends the configured one along, or drops the stored one from a filesystem provider configured without a credential.

<details>
<summary>Normalized endpoints, OVH KMS parts and Cicada credential_id</summary>

- An endpoint equal to the stored one once normalized (surrounding whitespace, a filesystem provider's trailing `/`) is no change. An update may send the stored endpoint back along with other fields and needs nothing more.
- On an OVH KMS provider the parts sent replace the stored credential when the endpoint moves. A token sent alone drops a stored certificate, and the other way round. Without an endpoint change, a partial update keeps the stored part instead.
- A [Cicada](./environments.md#cicada-secrets) provider always holds a credential or a workload identity, whether a secret, filesystem or [key provider](./encryption.md#cicada-keys). Its endpoint never moves without the credential sent again, and dropping the credential is refused.
- Its `credential_id` is the remote API key, which also chooses the auth mode. It follows the endpoint's rule. Changing it to another key or to the other mode (setting it on a signing key provider, clearing it with `""` on an API key provider) is refused with `400` unless the same request supplies the credential again, inline or as a super admin's `token_path`. The stored credential belongs to the old key or mode. Sending the stored value back is no change.
- A Cicada provider whose endpoint, credential or `credential_id` changes is verified against the remote before the update is stored.
- An update storing a new credential is refused with `409` when another update changed the `credential_id` meanwhile, since the credential was checked against the previous one.

</details>

### Remote Cicada identities

A [Cicada secret provider](./environments.md#cicada-secrets), [filesystem provider](./filesystems.md#cicada-filesystems) or [key provider](./encryption.md#cicada-keys) acts on the remote Core as one of that Core's users, with exactly that user's grants there. Give it a user of its own, able to read what this Core sources and nothing else.

1. **On the remote, create a dedicated user without admin**, in a group of its own. Give it a policy granting read only (no `secret_write` or `filesystem_write`) on the environments mapped from here, the filesystems sourced from here, for a [rendered](./filesystems.md#raw-or-rendered-contents) source the environments it lists, and for a [key provider](./encryption.md#cicada-keys) the encryption key it wraps under (`encryption_keys`, or a group named like the key). A grant covers what the environments inherit, so their ancestors' values come along. A user needing only one environment, say `app/prod`, can be in the group `app/prod` instead, which reads it with no policy ([implied access](#implied-access)). Admins bypass policies, so a provider acting as one could read everything on the remote. Core logs a warning when it finds one.
2. **Pin both to this Core's egress IPs.** Set the user's [source IP whitelist](#source-ip-whitelists), and give the key below the same list.
3. **Sign in to the remote as that user** (it needs a password, or a login provider, for this), open **Profile**, and create one key per provider, so each can be rotated or revoked on its own. An **API key**'s `K_…_K` is the provider's `credential_id` and its `S_…_S` the provider's credential. For a **signing key**, leave `credential_id` empty. Either paste the private key the remote shows once into the provider's credential, or, better, generate the pair on this Core's host and register only its public key on the remote. The private key then never crosses the network.

```hcl title="On the remote Core"
resource "cicada_user" "downstream" {
  username       = "downstream-core"
  password       = var.downstream_password # for the profile-page sign-in in step 3
  groups         = ["downstream-core"]     # a group of its own; admin stays false
  cidr_whitelist = ["203.0.113.10/32"]     # this Core's egress IPs
}

resource "cicada_policy" "downstream" {
  name         = "downstream-core"
  groups       = ["downstream-core"]
  environments = [cicada_environment.prod.id] # exactly the environments mapped from here
  filesystems  = [cicada_filesystem.app.id]   # exactly the filesystems sourced from here
  # no secret_write, no filesystem_write
}
```

```bash
openssl genpkey -algorithm ed25519 -out /etc/cicada/remote.key  # stays on this Core's host
openssl pkey -in /etc/cicada/remote.key -pubout                 # the public key to register
```

Then point the provider's `token_path` at the file, readable by the Core process. This takes a super admin, see [Paths on the Core host](#paths-on-the-core-host).

```hcl title="On this Core"
resource "cicada_secret_provider" "upstream" {
  name       = "upstream"
  kind       = "Cicada"
  endpoint   = "https://cicada.upstream.example.com"
  token_path = "/etc/cicada/remote.key" # signing key auth: no credential_id; super admin only
}
```

| Auth        | Depends on                                                                                                                                                                                                                                                                                         |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| API key     | No clocks. Its secret travels to the remote about once an hour to mint a token, and the token with every request                                                                                                                                                                                   |
| Signing key | Nothing reusable travels. The remote must be configured with the provider's address (its `host`, or one of its `extra_hosts`), both Cores' clocks must be within the remote's tolerance, and no proxy may rewrite paths or retry requests (see [Cicada secrets](./environments.md#cicada-secrets)) |

Keys expire (the profile page offers 90 days by default), so rotate before they do. Create the new key, update the provider's `credential_id` and credential in one request, then delete the old key on the remote. Deleting the old key also cuts off the tokens minted from it.

## Devices

A device is a machine running the Periphery agent, authenticated by its public keys. A request signed with any of them is that device. A key belongs to one device, and to no other credential such as a user's signing key.

- The list normally holds one key. It holds two while the Periphery [rotates its key pair](./setup/connect-devices.mdx#key-rotation) or an admin stages a replacement. A rotation ends with only the new key.
- An admin can give a device's keys a max age, after which each [expires](./setup/connect-devices.mdx#key-expiry). The Periphery rotates before then. An admin can also issue a single-use [recovery key](./setup/connect-devices.mdx#recovery-keys) for a device whose own key no longer works.
- Disabled devices cannot access any files. Devices get their groups and [source IP whitelist](#source-ip-whitelists) from an admin, or from the [onboarding key](./setup/connect-devices.mdx) that registered them.

```hcl
resource "cicada_device" "manual" {
  name             = "manual-device"
  public_keys      = [var.device_public_key] # base64 SPKI, the device's own key pair
  groups           = ["app-servers"]
  key_max_age_secs = 30 * 24 * 60 * 60
  # A Periphery rotating its key changes the list on the server.
  lifecycle { ignore_changes = [public_keys] }
}
```

## Source IP whitelists

Users, devices, API keys, signing keys and onboarding keys each carry a `cidr_whitelist`. It lists the CIDR ranges (`10.0.0.0/8`, `fd00::/8`) or bare IPs the credential is accepted from. An empty list (the default) allows every IP. The checks stack. A request with an API key or signing key must satisfy both the key's list and the owning user's. They apply everywhere the credential is presented.

| Credential                                                     | The list applies to                                                                                                                                                                                                                                                                                                        |
| -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| User                                                           | Every login flow (password, 2FA completion, OIDC / GitHub / Google callbacks) and every API call made as the user, by session, API key, signing key or token, the [Vault API](./ecosystem/vault-api.md) included                                                                                                           |
| Device                                                         | The device websocket and its signed HTTP requests                                                                                                                                                                                                                                                                          |
| API key                                                        | Every call with the key, on top of its user's list                                                                                                                                                                                                                                                                         |
| Signing key                                                    | Every request signed with it, on top of its user's list                                                                                                                                                                                                                                                                    |
| Onboarding key                                                 | Device onboarding, meaning where the key may be presented from. A device registered through it inherits the list, like the key's groups. The Periphery can declare its own with `device_cidr_whitelist` / `CICADA_DEVICE_CIDR_WHITELIST`, which must include the address it onboards from. Admins can change it afterwards |
| [Short-lived token](./ecosystem/api.md#short-lived-api-tokens) | Every request with the token, against the minting key's and user's lists. A whitelist change cuts existing tokens off on their next request, and minting is refused from outside                                                                                                                                           |

```hcl
resource "cicada_user" "deployer" {
  username       = "deployer"
  password       = var.deployer_password
  groups         = ["deployers"]
  cidr_whitelist = ["10.0.0.0/8", "fd00::/8"]
}

resource "cicada_onboarding_key" "app" {
  name           = "app-servers"
  groups         = ["app-servers"]
  cidr_whitelist = ["192.0.2.0/24"] # where a Periphery may onboard from; onboarded devices inherit it
}
```

<details>
<summary>Refusal codes and the password exception</summary>

- A request from outside the list is refused with `403 Forbidden`, distinct from the `401` of bad credentials.
- Invalid entries are refused with `400` on write. Entries are trimmed and blanks dropped rather than rejected, so a trailing comma or an empty line is not an error.
- The password step of a login is the exception. A correct password from outside the user's list is answered like a wrong one (`401 Invalid login credentials`, with the reason in Core's log). The answer never confirms the password to whoever tries it from elsewhere.

</details>

:::info
The whitelist is only as trustworthy as the client IP Core sees. Behind a reverse proxy, configure [`trusted_proxies`](./setup/advanced.mdx#client-ip-and-trusted-proxies).
:::

## Groups

A group is just a name, with nothing to create. Assign the same name to users, devices, onboarding keys, and policies, and it connects them. A group also reads the environment and the filesystem named like it, and uses the encryption key named like it through the [KMS API](./encryption.md#cicada-as-a-kms), with no policy ([implied access](#implied-access)).

- Names match exactly. Each group is stored trimmed, and empty or repeated groups are dropped.
- The **Access** section of a user's or device's page lists the environment and filesystem each of its groups reads by name, the encryption key it uses by name, and the policies reaching it through them. Disabled policies are flagged, since only enabled policies grant anything.
- `ListGroups` (admins) returns every group in use with its users, devices, policies and onboarding keys, and the `environment` / `filesystem` it reads by name and the `encryption_key` it uses by name.

### Implied access

A group reads the environment whose path is the group's name, and the filesystem of the group's name, without any policy. Users and devices in the group `app1` read the environment `app1` and the filesystem `app1`. Its users also use the encryption key named `app1` through the [KMS API](./encryption.md#cicada-as-a-kms), once a super admin flags it. An application whose group, environment and filesystem share one name therefore needs no policy to read them. The match is exact and case sensitive, and covers active environments, filesystems and encryption keys only.

```hcl
resource "cicada_environment" "app1" {
  name = "app1"
}

resource "cicada_filesystem" "app1" {
  name = "app1"
}

# No cicada_policy: the devices this key onboards read both.
resource "cicada_onboarding_key" "app1" {
  name   = "app1"
  groups = ["app1"]
}
```

| Group                                         | Reads the environment                                    | Reads the filesystem                       | Uses the encryption key               |
| --------------------------------------------- | -------------------------------------------------------- | ------------------------------------------ | ------------------------------------- |
| `app1`                                        | `app1` alone, nothing below it such as `app1/prod`       | `app1`                                     | `app1`, while it holds the `kms` flag |
| `app1/prod`                                   | `app1/prod`, and through it what it inherits from `app1` | None, since a filesystem name holds no `/` | `app1/prod`, a key name may hold `/`  |
| `App1`                                        | Not `app1`. The match is case sensitive                  | Not `app1`                                 | Not `app1`                            |
| `/app1/`, or the id of `app1` (`env_01m0...`) | Not `app1`. A group is never resolved like a reference   | Not `app1`                                 | Not `app1`                            |

- **Read only.** It is the read grant a policy's `environments` and `filesystems` lists give, [plaintext values](#a-read-grant-is-a-grant-of-plaintext-values) included. That covers secret reads, env file exports, Vault API reads and interpolation into files, and the filesystem's files. Writing takes a policy with `secret_write` / `filesystem_write`.
- **The KMS API.** A group also uses the encryption key named like it through `WrapKey` / `UnwrapKey`, the grant a policy's `encryption_keys` list gives, while the key holds the [`kms` flag](./encryption.md#cicada-as-a-kms). Users only, since devices never call those reads.
- **On top of policies.** A client holds the union of both. Admins hold everything anyway, and an `all_environments` / `all_filesystems` policy grants every one either way.
- **Every client.** Users however they authenticate (sessions, API keys and tokens, the Vault API, workload and OIDC users alike), and devices, with the groups an onboarding key gave them.
- **Pushed to devices.** An environment or filesystem create, rename, reparent or restore that moves a group's implied access re-resolves what each connected device is served. It sends the catch-all [change event](./mounts.md#when-hooks-run) to the devices it changes, as a policy write does.
- **Redundant policies.** A policy that only repeats it (group `app1`, environment `app1`, filesystem `app1`, no write flag) adds nothing and can be deleted.
- **In the API.** `ListGroups` entries carry the group's `environment` / `filesystem` / `encryption_key` ids, `null` when nothing is named like it. `GetCoreInfo` says who reads them, with `user_implied_group_access` and `device_implied_group_access`, and `implied_group_access` true when either is.

Setting `disable_implied_group_access` in the Core config takes every grant from policies instead. `disable_user_implied_group_access` / `disable_device_implied_group_access` decide for users or devices alone, overriding it (see [Advanced Setup](./setup/advanced.mdx#implied-group-access)). While it is on for one kind, `ListGroups` keeps listing the targets, and the per kind fields of `GetCoreInfo` say whether a user or a device reads them. With it off for both, `ListGroups` returns `environment` / `filesystem` / `encryption_key` as `null`, and `GetCoreInfo` answers `implied_group_access: false`.

```toml title="core.config.toml"
disable_implied_group_access = false        # CICADA_DISABLE_IMPLIED_GROUP_ACCESS, false by default
disable_user_implied_group_access = true    # users: policies only. Devices keep reading by group name
```

<details>
<summary>Group names from an OIDC provider</summary>

- [OIDC group mapping](./setup/authentication.mdx#oidc-group-mapping) copies every group the provider reports onto the user as it is named there, not only the `allowed_groups`. A provider group named like an environment's path or a filesystem reads it. Whoever creates or names groups at the provider then decides what Cicada grants.
- Set `disable_user_implied_group_access` when the provider's group names are not fully under your control. It reaches users alone. Devices get their groups from an onboarding key or an admin, so they keep reading by group name. `disable_implied_group_access` turns it off for both.
- The groups of a [workload identity](./setup/authentication.mdx#trusted-issuers) rule are set by a super admin. They reach an environment or filesystem by name only the way any group an admin sets does.

</details>

<details>
<summary>Renames, restores and archived environments or filesystems</summary>

- Policies grant by id, so a renamed environment keeps its policies. Implied access follows the name instead. Renaming or reparenting an environment (which moves the paths of its whole subtree), renaming a filesystem or an encryption key, or a restore that adds the ` (restored)` suffix changes which group reads or uses it.
- Creating an environment, filesystem or encryption key named like a group grants that group at once.
- Only admins create environments and filesystems, rename them or move an environment. Only admins edit groups, apart from an OIDC provider's group mapping (above).
- Archived environments and filesystems are not covered. Archiving one ends the access, and a restore brings it back under the name it is restored with. Meanwhile a client reading it only through its group treats it like any environment or filesystem it is not granted. That means `403` by id, where a policy grant answers the `404` of a missing one, and absence from that client's [Archive page](./checkpoints.md#the-archive-page).

</details>

## Policies

A **policy** grants its groups access to resources. Policies are additive. Effective access is the union of a client's [implied access](#implied-access) and all enabled policies covering its groups. There are no deny rules, and disabling a policy instantly revokes what it granted. A read-only policy granting a group just the environment and the filesystem named like it repeats implied access, so it is not needed.

| Field                 | Grants                                                                                                                                                                                                                                                                                                           |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `filesystems`         | Read access to these filesystems' contents                                                                                                                                                                                                                                                                       |
| `all_filesystems`     | Read access to _every_ filesystem, current and future, bypassing the `filesystems` list                                                                                                                                                                                                                          |
| `filesystem_write`    | Also create, edit, move, and delete (archive and restore) files in them, change the filesystems' modes, and archive and restore the filesystems themselves. Renaming a filesystem takes an admin, since devices mount it by name. So does deleting for good, the second delete of an archived file or filesystem |
| `environments`        | Read secrets in these environments, values included, and what they inherit through the env file exports, Vault API reads and interpolation into files                                                                                                                                                            |
| `all_environments`    | Read secrets, values included, in _every_ environment, current and future, bypassing the `environments` list                                                                                                                                                                                                     |
| `secret_write`        | Also create, update, and delete (archive and restore) secrets in them. Deleting an archived secret for good takes an admin, as does destroying versions through the [Vault API](./ecosystem/vault-api.md#versions-delete-undelete-destroy)                                                                       |
| `encryption_keys`     | Use these encryption keys through `WrapKey` / `UnwrapKey` ([Cicada as a KMS](./encryption.md#cicada-as-a-kms)), while the key holds the `kms` flag. A grant on an unflagged key waits for the flag                                                                                                               |
| `all_encryption_keys` | Use _every_ flagged encryption key, current and future, bypassing the `encryption_keys` list                                                                                                                                                                                                                     |

```hcl
resource "cicada_policy" "app_servers" {
  name         = "app-servers"
  groups       = ["app-servers"]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_environment.prod.id]
  # filesystem_write = true  # also create, edit, move and delete files
  # secret_write     = true  # also create, update and delete secrets
  # encryption_keys  = [cicada_encryption_key.kek.id] # the WrapKey / UnwrapKey api of a kms key
}
```

The `all_*` toggles keep the list they bypass, so switching one off restores the previous selection. `filesystem_write` / `secret_write` apply across an `all_*` grant as they do across a list. Neither grants the permanent delete. The key grant has no write side: wrapping and unwrapping are both reads, and a consuming Core needs both.

<details>
<summary>A policy writer's delete of something already archived</summary>

A policy writer's second delete of an archived filesystem, file or secret is a `403`. Its batch deletes leave archived ids out.

</details>

### A read grant is a grant of plaintext values

- A read grant on an environment is a grant of its **plaintext values**, not only of interpolation. A granted client reads the environment's own secrets through `GetSecret` and `FindSecret`, and their info through `GetSecretInfo`. Grant an environment, by policy or by naming a group after its path, only to groups that may see its values.
- What the environment inherits from its ancestors comes through the merged reads. These are the env file exports, [Vault API](./ecosystem/vault-api.md) reads and interpolation into files. The environment's own secret wins over an ancestor's of the same name.
- The secret reads stay with the environment itself. A grant of `app/prod` alone gets a `403` for `GetSecret` on a secret stored in `app`, and a `404` from `FindSecret` on `app/prod` for a name it only inherits. An ancestor's secret that the child overrides is out of that grant's reach entirely.
- A filesystem [rendered by another Cicada Core](./filesystems.md#raw-or-rendered-contents) holds that Core's secret values in its files. A read grant on it grants those values too.

### Grants and the environment tree

Environments form a [tree](./environments.md#environments). Grants, implied ones included, flow _up_ it and never down. `all_environments` covers every environment at any depth.

| Grant      | Sees                                                                                      |
| ---------- | ----------------------------------------------------------------------------------------- |
| `app/prod` | `app/prod`'s own secrets, plus what it inherits from `app` through the merged reads above |
| `app`      | `app` only. Nothing in `app/prod` or any other environment below it                       |

<details>
<summary>Policy records and narrowed listings</summary>

- Policy records read back `filesystem_names`, `environment_names` (the environments' paths) and `encryption_key_names` next to the id lists. They are index aligned and resolved at read time, so they follow renames. They are informational, since grants are written by id and the name lists are ignored on write.
- An id listed twice in a grant list is stored once.
- Access to secrets is scoped by environment on both axes. A group granted `environments: ["app/prod"]` without `secret_write` can read those secrets but never modify them. No policy combination gives it so much as a listing of secrets, or of environments, outside its grants.
- `ListEnvironments`, `GetEnvironment`, `ListSecrets`, `GetSecretInfo`, `ListSecretMappings`, the archive listings, `GetCounts` and `Search` are narrowed to the granted environments for non-admins. Filesystem listings are narrowed to granted filesystems the same way.

</details>

### What policies do not cover

Everything _not_ covered by policies is admin-only. That means users, devices, policies themselves, onboarding keys, [encryption keys](./encryption.md), and managing [checkpoints](./checkpoints.md). Instance metadata sits in a middle read tier, and checkpoint history follows the read grant on its file or secret.

| Tier                                                                                       | Who                                                                 | Sees                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Admin-only kinds                                                                           | Admins                                                              | Users, devices, policies, onboarding keys, groups (`ListGroups`, like the users, devices and policies it joins), encryption keys, the checkpoint writes, and the full records of instance metadata                                                                                                                                                                                                                                                                                    |
| [Checkpoint history](./checkpoints.md#reading-checkpoints)                                 | **Users** granted the file's filesystem or the secret's environment | `ListCheckpoints`, `GetCheckpointInfo` and `GetCheckpoint` on that file or secret. Devices get a `403`, even on a grant                                                                                                                                                                                                                                                                                                                                                               |
| [Archived resources](./checkpoints.md#archive) by id                                       | Admins                                                              | Archived files, secrets, providers and encryption keys, the files of an archived filesystem, the secrets and secret mappings of an archived environment, and their checkpoints. Also a soft-deleted secret's versions and metadata over the [Vault API](./ecosystem/vault-api.md#versions-delete-undelete-destroy). Everyone else gets the `404` of a missing resource, granted or not, while the [Archive page](./checkpoints.md#the-archive-page) still lists what they are granted |
| Instance metadata (encryption keys, key providers, secret providers, filesystem providers) | Any **user**                                                        | Identity and status only, enough to list it and resolve names for a filesystem's key selector or a mapping's provider link. Connection config (endpoints, credential references, key file paths) comes back blank                                                                                                                                                                                                                                                                     |
| [Secret mappings](./environments.md)                                                       | Users granted the environment                                       | Mappings follow their environment. A user sees the mappings of the environments they are granted. Those of an archived environment are listed to admins only                                                                                                                                                                                                                                                                                                                          |
| Rendered content                                                                           | Devices (Periphery)                                                 | Interpolated files, environment files, change fingerprints. Never provider topology, secret inventories, checkpoint history, usernames or groups, which are user-only. Devices and onboarding keys read no instance metadata at all                                                                                                                                                                                                                                                   |
| A _granted_ sourced filesystem's record                                                    | Anyone granted that filesystem                                      | Its repo link (provider endpoint + repo path, or the remote Cicada filesystem's page). This is metadata of an entity the client was explicitly granted, never a credential                                                                                                                                                                                                                                                                                                            |

One ability is granted per key like the others. An encryption key a super admin flags [`kms`](./encryption.md#cicada-as-a-kms) serves the key-wrapping reads `WrapKey` / `UnwrapKey` to the **users granted the key**: admins, the groups a policy lists it for (`encryption_keys` / `all_encryption_keys`), and the group named like it. Anyone else gets a `403`, the same as for a key that does not exist. Devices and onboarding keys get a `403` either way. Every call, refused ones included, lands in the [audit trail](./audit-logs.md) against the key. Setting and unsetting the flag is super admin only. Giving each consuming Core its own [remote identity](#remote-cicada-identities) keeps the trail saying which Core wrapped what.

## Separating duties

```hcl
# The tree: app/dev and app/prod inherit app's shared values.
resource "cicada_environment" "app" {
  name = "app"
}
resource "cicada_environment" "dev" {
  name   = "dev"
  parent = cicada_environment.app.id
}
resource "cicada_environment" "prod" {
  name   = "prod"
  parent = cicada_environment.app.id
}

resource "cicada_policy" "dev_team" {
  name             = "dev-team"
  groups           = ["developers"]
  filesystems      = [cicada_filesystem.app.id]
  filesystem_write = true
  environments     = [cicada_environment.dev.id]
  secret_write     = true
}

resource "cicada_policy" "prod_servers" {
  name         = "prod-servers"
  groups       = ["prod-servers"] # the group on the production onboarding key
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_environment.prod.id]
  # no filesystem_write, no secret_write: deliver, never modify
}

resource "cicada_policy" "prod_operators" {
  name         = "prod-operators"
  groups       = ["operators"]
  environments = [cicada_environment.prod.id]
  secret_write = true
}
```

Developers edit templates and manage dev secrets, reading what `app/dev` inherits from `app` along the way. They cannot touch `app/prod` values. Production devices, onboarded with a key carrying the `prod-servers` group, deliver fully resolved config but cannot modify anything. Operators rotate prod secrets without any filesystem access.

With no group named `app/prod`, nobody outside `prod-servers`, `operators`, and admins can read a prod secret. With none named `app`, nobody is granted `app` itself, so its shared values are only ever read through the stages. A group of either name would read that environment through [implied access](#implied-access), and one named `app` the `app` filesystem too. Keep those names out of the groups, or set `disable_implied_group_access`.
