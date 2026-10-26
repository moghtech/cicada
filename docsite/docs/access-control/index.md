# Access Control

Cicada has a granular access control model, enabling admins to scope client access only to intended data and capabilities. The core premise is that **groups** grant access when given to **users** and **devices**. For basic permissioning, group members implicitly can read the environment and filesystem with exactly the same name ([implied access](#implied-access)). [**Policies**](#policies) cover more complex rules. A policy grants its groups [capabilities](#capabilities), such as `secret:read` or `device:update`, over [scopes](#scopes). Scopes name [environments](../environments.md), [filesystems](../filesystems.md), encryption keys, providers, and the groups a policy manages. [Roles](#roles) bundle common sets of capabilities.

```mermaid
flowchart LR
  U[Users] -->|groups| G[Groups]
  D[Devices] -->|groups| G
  G --> P[Policies]
  R[Roles] -->|capabilities| P
  P -->|"secret:*"| E[Environments / Secrets]
  P -->|"file:*"| F[Filesystems]
  P -->|"encryption_key:wrap"| K[KMS keys]
  G -.->|"same name, read only"| F
  G -.->|"same name, read only"| E
```

### Terraform example

```hcl
# Example billing service's secrets and config files.
resource "cicada_environment" "billing" {
  name = "billing"
}

resource "cicada_filesystem" "billing" {
  name = "billing"
}

# Implied access: clients with the "billing" group may read
# the "billing" environment / filesystem, no policy needed.
resource "cicada_device" "billing_server" {
  name = "billing-server"
  # Grants "read" to resources named "billing" (case-sensitive)
  groups = ["billing"]
}

# Policy: use for more complex access, like granting writes
# and including multiple resources.
resource "cicada_policy" "billing_admin" {
  name   = "billing-admin"
  groups = ["billing-admin"]
  # Read, create, update, rename, move, archive and restore.
  roles = ["writer"]
  # The scopes the capabilities apply to.
  environments = [cicada_environment.billing.id]
  filesystems  = [cicada_filesystem.billing.id]
}

# Users are granted the policy through the "billing-admin" group.
resource "cicada_user" "alice" {
  username = "alice"
  password = var.alice_password
  # Grants the "billing-admin" policy
  groups = ["billing-admin"]
}
```

## Users

User sign-on supports **username/password** and **OAuth (GitHub, Google, and generic OIDC)**, with optional passkey and TOTP two-factor. All of this is covered in [Authentication](../setup/authentication.mdx).

### Admins

Two flags control user access, `enabled` and `admin`. Users can never change them on themselves.

| Flag      | Grants                                                                                                                                     | Who sets it                                                                                                                                          |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled` | Log in and API access. When a user is disabled, any open sessions stop working. Every API key is refused with `403` _User is not enabled_. | A client holding `user:update` over the user's groups, or an admin. New users start disabled until enabled, unless `enable_new_users = true` is set. |
| `admin`   | Every [capability](#capabilities) on all [scopes](#scopes), plus the admin-only capabilities below.                                        | Another admin. The [first user](#the-first-user) starts as one.                                                                                      |

#### Admin-only capabilities

- **Setting or clearing the `admin` flag** on another user.
- **Acting on another admin.** That covers any edit or delete, `enabled` included, plus ending the admin's sessions.
- **Managing [login providers and trusted issuers](../setup/authentication.mdx#external-login)**. That includes the `ListLoginProviders` and `ListTrustedIssuers` reads and `RotateLoginProviderEnvelopeKey`.
- **Managing the signing keys and API keys** of other admins. See [Managing keys](#managing-keys).
- **Choosing, unsetting, or archiving the [app key](../encryption.md#app-secrets)**.
- **Managing any part of the [app key](../encryption.md#app-secrets) loading chain**, if the app key is using an [external provider](../encryption.md#external-keys).
- **Setting and unsetting the [`kms` flag](../encryption.md#cicada-as-a-kms)** of an encryption key. Archiving or purging a key holding the flag is admin-only too.
- Any configuration naming [custom paths on the Core host](#paths-on-the-core-host).
- Managing the [supporter key](../ecosystem/api.md#supporter).

These rules protect admin capabilities:

- **Login providers and trusted issuers cannot create admins.** The groups they assign grant access like any other group. See [OIDC group mapping](../setup/authentication.mdx#oidc-group-mapping) and [Workload users](#workload-users).
- **Non-admins with identity capabilities cannot manage admins.** See [Identity scope](#identity-scope).

To delegate without the admin flag, grant the `manager` role through a policy. It holds every capability and no admin-only power. The policy's users manage all of Cicada but the admins and the admin-only powers.

```hcl
resource "cicada_policy" "managers" {
  name            = "managers"
  groups          = ["managers"]
  roles           = ["manager"] # every capability, no admin-only power
  environments    = ["*"]
  filesystems     = ["*"]
  encryption_keys = ["*"]
  providers       = ["*"]
  managed_groups  = ["*"] # every user without admin, device, onboarding key and policy
}
```

The role's identity capabilities and policy writes reach as far as `managed_groups`. With `["*"]` they reach every user without admin, every device and onboarding key, and every policy. See [Policy scope](#policy-scope).

### The first user

The first user to sign up becomes an enabled admin. Cicada can also [create that user from the config](../setup/index.mdx#first-login).

### Workload users

Machines can act as users too, without a stored credential. With [workload identity](../setup/authentication.mdx#trusted-issuers), a CI job or Kubernetes service account exchanges its platform's token for a short-lived Cicada token. It then acts as the user of the rule it matched. A workload user is never an admin. Its rule's groups grant its access. See [Trusted issuers](../setup/authentication.mdx#trusted-issuers).

### Signing keys and API keys

Signing keys and API keys let tools and scripts act as a user. Both carry the full permissions of their user.

- A user creates their own keys from the profile page. Creating one requires a recent login. A key cannot create another key.
- A key can be given an expiry and [source IP whitelist](#source-ip-whitelists). The UI sets an expiry of 90 days by default, and also offers 180 days, 1 year, or never.
- A disabled user's keys are refused.
- A workload user is not allowed to hold any keys.

#### Signing keys

A [signing key](../ecosystem/api.md#signing-keys) is an Ed25519 key pair. The Terraform provider and the Rust client use the private key to sign their requests.

- Each request carries only a signature made with the private key. The private key itself is never sent.
- Core keeps only the public key. The public key verifies the signature without direct knowledge of the private key.
- A captured request cannot be altered or used with another Core. Core refuses it when it is sent again.
- A public key may belong to one credential only. Registering one that a signing key, device, onboarding key, or recovery key already holds is refused with `409`.
- A signing key cannot mint short-lived API tokens.

#### API keys

An API key is a `key` / `secret` pair. Scripts and integrations send the secret with every request.

- A captured secret works until the key is disabled or deleted.
- An API key can mint [short-lived API tokens](../ecosystem/api.md#short-lived-api-tokens). A token lasts 1 hour by default and 24 hours at most, and can be revoked. The durable credential then never travels beyond the exchange.

#### Managing keys

Keys are self-service. A user manages **their own** from the profile page. A client holding `user:credential` also manages the keys of users without admin in its [managed groups](#identity-scope). Admins manage every key. Disabling a compromised key does not need its owner.

- Whoever manages a key can disable, re-enable, delete, rename, or restrict it.
- Only an admin manages another admin's keys. Anyone else is refused with `403`, even to disable one.
- Anyone else acting on someone else's key without `user:credential` over its owner is refused with `403`.
- A multi-select delete skips the keys the caller may not manage.

### Paths on the Core host

Some fields point Core at its own disk. Setting or changing one requires an **admin**, on create and update alike. Anyone else gets `403`.

| Field                                                                    | On which resource                                                    | What Core does with the file                                                                                                                                                                                                                                         |
| ------------------------------------------------------------------------ | -------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `path`, when absolute                                                    | A Disk [encryption key](../encryption.md#disk-keys)                  | Reads the key file, and writes it when creating the key finds none there. A relative path, or none, names a file inside Core's key directory, which `encryption_key:create` / `encryption_key:update` may set                                                        |
| `token_path`                                                             | A [provider](../providers.md#credentials)                            | Sends its contents to the provider's endpoint, as the Vault token header, in the Barbican authentication request, as the git password, or as the API secret to the remote Core's `CreateApiToken` for a [Cicada provider](#remote-cicada-identities) with an API key |
| `token_path`                                                             | A Cicada provider with a signing key                                 | Signs with the file's key and never sends it. Core checks the file against the provider's auth mode first (an API secret has to look like `S_…_S`), so it never sends a private key as a secret                                                                      |
| `certificate_path` / `certificate_key_path`                              | An [OVH KMS provider](../providers.md#ovh-kms)                       | Presents them as the mTLS client certificate and key to the KMS                                                                                                                                                                                                      |
| `jwt_path`                                                               | A Vault, Barbican, or Cicada [provider](../providers.md#credentials) | Reads the workload identity token and presents it to the endpoint's login: a Vault JWT login, Keystone's federated login, or the remote Core's token exchange. The token lives an hour, but it is a live identity for that hour                                      |
| `endpoint` that is not an `https://` URL (a local path, a `file://` URL) | A [git provider](../providers.md#git)                                | Git clones straight off the Core host                                                                                                                                                                                                                                |

```hcl
resource "cicada_provider" "vault" {
  name       = "vault"
  kind       = "Vault"
  endpoint   = "https://vault.example.com"
  token_path = "/var/lib/cicada/vault-token" # a file on the Core host: admin only
}
```

The reason is what Core does with the file. Whoever sets both the path and the endpoint can make Core read any file its process can read and send it to a server of their choice. That includes the JWT secret, which is enough to forge an admin's session, as well as the database password and Disk key files. The rule keeps that power with admins, who hold every privilege anyway. The [Terraform provider](../ecosystem/terraform.md) therefore needs an admin's API key for these fields.

<details>
<summary>Clearing or re-sending a path, and providers with keys on them</summary>

Clearing a path needs no admin, since Core then reads nothing. Neither does sending the stored value back unchanged, which is no change. Every other field of these resources follows its capability. A provider an encryption key lives on is the exception. Changing its connection or credential, a cleared path included, requires `encryption_key:custody`, see [Providers with keys on them](#providers-with-keys-on-them).

</details>

### Changing a provider's endpoint

A provider sends its stored credential to its endpoint. A client allowed to edit a provider could otherwise point it at a server of their own and collect a credential they were never given. Core therefore never sends a stored credential to a new endpoint. An update changing the `endpoint` of a [provider](../providers.md) is refused with `400` unless the same request supplies the credential again, or drops it. The same goes for a Barbican or OVH KMS provider's `auth_endpoint`, since the credential is sent there to log in.

| Way                                    | Who may use it                                                         | What the request carries                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| -------------------------------------- | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Inline**                             | `provider:connect`                                                     | A non-empty `credential`. For an OVH KMS provider a complete credential on its own, the token (`credential`) or a certificate with its private key                                                                                                                                                                                                                                                                                                                                    |
| **The credential file paths, re-sent** | Admins only, like any [path on the Core host](#paths-on-the-core-host) | Every path the provider stores, each sent again (even unchanged) or cleared with an empty string: `token_path`, and on an OVH KMS provider `certificate_path` and `certificate_key_path`. A stored path left out would still be read and sent to the new endpoint, so that update is refused too, and the `400` does not name the missing path. Anyone else may send a stored path back unchanged, but it does not count. A workload identity counts the same: send `jwt_path` again. |
| **`clear_credential: true`**           | `provider:connect`, on a git provider only                             | Nothing. The provider moves without a token, as for public repositories, since nothing stored can reach the new endpoint                                                                                                                                                                                                                                                                                                                                                              |

- Anyone but an admin changing the endpoint of a provider that reads its credential from a file enters the credential inline. This moves the provider to database storage.
- A provider holding no credential, inline or on files, changes its endpoint freely. One example is a git provider for public repositories. Creating a provider is unaffected.
- The provider pages in the UI ask for the credential when the endpoint changes. The [Terraform provider](../ecosystem/terraform.md) sends the configured one along, or drops the stored one from a git provider configured without a credential.

<details>
<summary>Normalized endpoints, OVH KMS parts, and Cicada credential_id</summary>

- An endpoint equal to the stored one once normalized (surrounding whitespace, a trailing `/`) is no change. An update may send the stored endpoint back along with other fields and needs nothing more.
- On an OVH KMS provider the parts sent replace the stored credential when the endpoint moves. A token sent alone drops a stored certificate, and the other way round. Without an endpoint change, a partial update keeps the stored part instead.
- A [Cicada](../providers.md#cicada) provider always holds a credential or a workload identity. Its endpoint never moves without the credential sent again, and dropping the credential is refused.
- Its `credential_id` is the remote API key, which also chooses the auth mode. It follows the endpoint's rule. Changing it to another key or to the other mode (setting it on a provider in signing key mode, clearing it with `""` on one in API key mode) is refused with `400` unless the same request supplies the credential again, inline or as an admin's `token_path`. The stored credential belongs to the old key or mode. Sending the stored value back is no change.
- A Cicada provider whose endpoint, credential, or `credential_id` changes is verified against the remote before the update is stored.
- An update storing a new credential is refused with `409` when another update changed the `credential_id` meanwhile, since the credential was checked against the previous one.

</details>

### Providers with keys on them

Every load of an External key goes through its provider. The provider's endpoint is handed the key's location on the KMS, or its wrapped material, so a provider pointed elsewhere could capture the key. Taking that risk is **key custody**, the `encryption_key:custody` capability on the key.

- **Changing the connection or credential** of a provider keys live on, archived keys included, requires `encryption_key:custody` on every key on it. `provider:connect` alone gets `403`.
- **The connection and credential** are the `endpoint`, the `auth_endpoint`, the `credential_id`, the inline credential and its certificate parts, the credential file paths, the workload identity (`jwt_path` and its companions), and a Vault provider's `namespace`, `kv_mount`, and `auth_mount`.
- **The rest follows `provider:update`.** That covers renaming the provider, its cache and poll settings, and moving its stored credential to another bootstrap key.
- **Moving a key to another provider** (`provider` on `UpdateEncryptionKey`) requires `encryption_key:custody` on the key for the same reason. It also requires `provider:attach` on the new provider. Sending the current provider is no move.
- **Custody stands alone.** A key move needs no `encryption_key:update`. The key's settings still require `encryption_key:update`.
- **Admins hold custody**, like every capability. A policy grants it to anyone else.
- **No built-in role but `manager` holds custody.** Grant it to few, since it decides who can capture a key.
- **A provider the app key loads through** requires an admin for every change but a rename or its cache and poll settings. So does a provider that another key [guarding login provider client secrets](../encryption.md#app-secrets) loads through.

### Remote Cicada identities

A [Cicada provider](../providers.md#cicada) acts on the remote Core as one of that Core's users, with exactly that user's grants there. Give it a user of its own, able to read what this Core sources and nothing else.

1. **On the remote, create a dedicated user without admin**, in a group of its own. Give it a policy with the `reader` role and nothing more. Scope it to the environments mapped from here, the filesystems sourced from here, and for a [rendered](../filesystems.md#raw-or-rendered-contents) source the environments it lists. For a [wrapped key](../encryption.md#cicada-keys), add the `kms-user` role on the remote encryption key it wraps under (`encryption_keys`, or a group named like the key). A grant covers what the environments inherit, so their ancestors' values come along. A user needing only one environment, say `app/prod`, can be in the group `app/prod` instead, which reads it with no policy ([implied access](#implied-access)). Admins bypass policies, so a provider acting as one could read everything on the remote. Core logs a warning when it finds one.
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
  roles        = ["reader"]                   # values and contents, no writes
  environments = [cicada_environment.prod.id] # exactly the environments mapped from here
  filesystems  = [cicada_filesystem.app.id]   # exactly the filesystems sourced from here
}
```

```bash
openssl genpkey -algorithm ed25519 -out /etc/cicada/remote.key  # stays on this Core's host
openssl pkey -in /etc/cicada/remote.key -pubout                 # the public key to register
```

Then point the provider's `token_path` at the file, readable by the Core process. This requires an admin, see [Paths on the Core host](#paths-on-the-core-host).

```hcl title="On this Core"
resource "cicada_provider" "upstream" {
  name       = "upstream"
  kind       = "Cicada"
  endpoint   = "https://cicada.upstream.example.com"
  token_path = "/etc/cicada/remote.key" # signing key auth: no credential_id; admin only
}
```

| Auth        | Depends on                                                                                                                                                                                                                                                                       |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| API key     | No clocks. Its secret travels to the remote about once an hour to mint a token, and the token with every request                                                                                                                                                                 |
| Signing key | Nothing reusable travels. The remote must be configured with the provider's address (its `host`, or one of its `extra_hosts`), both Cores' clocks must be within the remote's tolerance, and no proxy may rewrite paths or retry requests (see [Cicada](../providers.md#cicada)) |

Keys expire (the profile page offers 90 days by default), so rotate before they do. Create the new key, update the provider's `credential_id` and credential in one request, then delete the old key on the remote. Deleting the old key also cuts off the tokens minted from it.

## Devices

A device is a machine running the Periphery agent, authenticated by its public keys. A request signed with any of them is that device. A key belongs to one device, and to no other credential such as a user's signing key.

- The list normally holds one key. It holds two while the Periphery [rotates its key pair](../setup/connect-devices.mdx#key-rotation) or a manager stages a replacement (`device:credential`). A rotation ends with only the new key.
- A client holding `device:update` can give a device's keys a max age, after which each [expires](../setup/connect-devices.mdx#key-expiry). The Periphery rotates before then. A client holding `device:credential` can also issue a single-use [recovery key](../setup/connect-devices.mdx#recovery-keys) for a device whose own key no longer works.
- New keys and a recovery key take over everything the device's groups grant. Every one of those groups must grant nothing the caller lacks, see [Subset](#subset).
- Disabled devices cannot access any files. Devices get their groups and [source IP whitelist](#source-ip-whitelists) from a client holding `device:update`, or from the [onboarding key](../setup/connect-devices.mdx) that registered them.
- These device capabilities reach a device only within the caller's [managed groups](#identity-scope).
- A device holds the [`secret:`](./roles-and-capabilities.md#secrets) and [`file:`](./roles-and-capabilities.md#files) capabilities alone, whatever its groups grant. See [Devices and workload users](#devices-and-workload-users).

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

Users, devices, API keys, signing keys, and onboarding keys each carry a `cidr_whitelist`. It lists the CIDR ranges (`10.0.0.0/8`, `fd00::/8`) or bare IPs the credential is accepted from. An empty list (the default) allows every IP. The checks stack. A request with an API key or signing key must satisfy both the key's list and the owning user's. They apply everywhere the credential is presented.

| Credential                                                      | The list applies to                                                                                                                                                                                                                                                                                                                                  |
| --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| User                                                            | Every login flow (password, 2FA completion, OIDC / GitHub / Google callbacks) and every API call made as the user, by session, API key, signing key, or token, the [Vault API](../ecosystem/vault-api.md) included                                                                                                                                   |
| Device                                                          | The device websocket and its signed HTTP requests                                                                                                                                                                                                                                                                                                    |
| API key                                                         | Every call with the key, on top of its user's list                                                                                                                                                                                                                                                                                                   |
| Signing key                                                     | Every request signed with it, on top of its user's list                                                                                                                                                                                                                                                                                              |
| Onboarding key                                                  | Device onboarding, meaning where the key may be presented from. A device registered through it inherits the list, like the key's groups. The Periphery can declare its own with `device_cidr_whitelist` / `CICADA_DEVICE_CIDR_WHITELIST`, which must include the address it onboards from. A client holding `device:update` can change it afterwards |
| [Short-lived token](../ecosystem/api.md#short-lived-api-tokens) | Every request with the token, against the minting key's and user's lists. A whitelist change cuts existing tokens off on their next request, and minting is refused from outside                                                                                                                                                                     |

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
The whitelist is only as trustworthy as the client IP Core sees. Behind a reverse proxy, configure [`trusted_proxies`](../setup/advanced.mdx#client-ip-and-trusted-proxies).
:::

## Groups

A group is just a name, with nothing to create. Assign the same name to users, devices, onboarding keys, and policies, and it connects them. A group also reads the environment and the filesystem named like it, with no policy ([implied access](#implied-access)). Its users also use the encryption key named like it through the [KMS API](../encryption.md#cicada-as-a-kms).

- Names match exactly. Each group is stored trimmed, and empty or repeated groups are dropped.
- The **Access** section of a user's or device's page lists the policies reaching it through its groups, and the environment and filesystem each group reads by name. A user's page also lists the encryption key each group uses by name. Disabled policies are flagged, since only enabled policies grant anything.
- [Inspecting access](#inspecting-access) shows everything a user or device holds, and the grant behind each capability.
- `ListGroups` returns every group in use with its users, devices, policies, and onboarding keys, and the `environment` / `filesystem` it reads by name and the `encryption_key` its users use by name. It lists every group to a client holding `policy:read`. A client holding only identity capabilities or policy writes sees its [managed groups](#identity-scope) alone. `user:list` does not count for this.

### Implied access

A group reads the environment whose path is the group's name, and the filesystem of the group's name, without any policy. Users and devices in the group `app1` read the environment `app1` and the filesystem `app1`. Its users also use the encryption key named `app1` through the [KMS API](../encryption.md#cicada-as-a-kms), once an admin flags it. An application whose group, environment, and filesystem share one name therefore needs no policy to read them. The match is exact and case sensitive, and covers active environments, filesystems, and encryption keys only.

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

- **Read only.** It grants `secret:read` on the environment and `file:read` on the filesystem, the capabilities of the `reader` role. [Plaintext values](#a-read-grant-is-a-grant-of-plaintext-values) are included. That covers secret reads, env file exports, Vault API reads and interpolation into files, and the filesystem's files. Writing requires a policy.
- **The KMS API.** A group's users also hold `encryption_key:wrap` on the encryption key named like it. They use the key through `WrapKey` / `UnwrapKey` while it holds the [`kms` flag](../encryption.md#cicada-as-a-kms). A device never holds it. Those reads serve another Cicada Core. That Core connects as a user.
- **On top of policies.** A client holds the union of both. Admins hold everything anyway, and a policy scoped to every environment or filesystem (`["*"]`) grants every one either way.
- **Every client.** Users however they authenticate (sessions, API keys and tokens, the Vault API, workload and OIDC users alike), and devices, with the groups an onboarding key gave them.
- **Pushed to devices.** An environment or filesystem create, rename, reparent, or restore that moves a group's implied access re-resolves what each connected device is served. It sends the catch-all [change event](../mounts.md#when-hooks-run) to the devices it changes, as a policy write does.
- **Redundant policies.** A policy that only repeats it (group `app1`, role `reader`, environment `app1`, filesystem `app1`) adds nothing and can be deleted.
- **In the API.** `ListGroups` entries carry the group's `environment` / `filesystem` / `encryption_key` ids, `null` when nothing is named like it. `GetCoreInfo` says who reads them, with `user_implied_group_access` and `device_implied_group_access`, and `implied_group_access` true when either is.

Setting `disable_implied_group_access` in the Core config takes every grant from policies instead. `disable_user_implied_group_access` / `disable_device_implied_group_access` decide for users or devices alone, overriding it (see [Advanced Setup](../setup/advanced.mdx#implied-group-access)). While it is on for one kind, `ListGroups` keeps listing the targets, and the per kind fields of `GetCoreInfo` say whether a user or a device reads them. With it off for both, `ListGroups` returns `environment` / `filesystem` / `encryption_key` as `null`, and `GetCoreInfo` answers `implied_group_access: false`.

```toml title="core.config.toml"
disable_implied_group_access = false        # CICADA_DISABLE_IMPLIED_GROUP_ACCESS, false by default
disable_user_implied_group_access = true    # users: policies only. Devices keep reading by group name
```

<details>
<summary>Group names from an OIDC provider</summary>

- [OIDC group mapping](../setup/authentication.mdx#oidc-group-mapping) copies every group the provider reports onto the user as it is named there, not only the `allowed_groups`. A provider group named like an environment's path or a filesystem reads it. Whoever creates or names groups at the provider then decides what Cicada grants.
- Set `disable_user_implied_group_access` when the provider's group names are not fully under your control. It reaches users alone. Devices get their groups from an onboarding key or a device manager, so they keep reading by group name. `disable_implied_group_access` turns it off for both.
- The groups of a [workload identity](../setup/authentication.mdx#trusted-issuers) rule are set by an admin. They reach an environment or filesystem by name only the way any other group does.

</details>

<details>
<summary>Renames, restores, and archived environments or filesystems</summary>

- Policies grant by id, so a renamed environment keeps its policies. Implied access follows the name instead. Renaming or reparenting an environment (which moves the paths of its whole subtree), renaming a filesystem or an encryption key, or a restore that adds the ` (restored)` suffix changes which group reads or uses it.
- Creating an environment, filesystem, or encryption key named like a group grants that group at once.
- Creating, renaming, moving, or restoring these requires their capabilities. Renaming one requires its `:rename` capability. Moving an environment requires `environment:move`. See [Renames and moves](#renames-and-moves).
- While implied access is on, a rename or a restore also requires the capability the name grants. This holds for every name, whether or not a principal holds it as a group yet. A new environment under a parent requires `secret:read` on the parent instead. An environment move requires `secret:read` on what it moves, with implied access on or off. See [Naming](#naming).
- Groups are edited through `user:update`, `device:update`, and `onboarding_key:update`, within the caller's [managed groups](#identity-scope). An OIDC provider's group mapping (above) sets them too.
- Archived environments and filesystems are not covered. Archiving one ends the access, and a restore brings it back under the name it is restored with. Meanwhile a client reading it only through its group treats it like any environment or filesystem it is not granted. That means `403` by id, where a policy grant answers the `404` of a missing one, and absence from that client's [Archive page](../checkpoints.md#archive).

</details>

## Policies

A **policy** grants its groups capabilities over scopes. Policies are additive. [Effective access](#inspecting-access) is the union of a client's [implied access](#implied-access) and all enabled policies covering its groups. There are no deny rules, and disabling a policy instantly revokes what it granted. [Admins](#admins) bypass policies, since they hold every capability.

| Field             | Holds                                                                                                                                      |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `name`            | The policy's name, unique among policies                                                                                                   |
| `enabled`         | Whether the policy grants anything. Defaults to `true`                                                                                     |
| `groups`          | The groups the policy applies to. `["*"]` applies it to every user, never to a device                                                      |
| `roles`           | The [roles](#roles) to grant. A built-in role by its name, a custom role by its id                                                         |
| `capabilities`    | The [capabilities](#capabilities) to grant besides the roles'                                                                              |
| `environments`    | Environment ids and [subtree entries](#subtree-entries), or `["*"]`                                                                        |
| `filesystems`     | Filesystem ids and [path entries](#path-entries), or `["*"]`                                                                               |
| `encryption_keys` | Encryption key ids, or `["*"]`                                                                                                             |
| `providers`       | Provider ids, or `["*"]`                                                                                                                   |
| `managed_groups`  | Group names, or `["*"]`. The users, devices, and onboarding keys the identity capabilities reach, and the policies the policy writes reach |

```hcl
resource "cicada_policy" "app_servers" {
  name         = "app-servers"
  groups       = ["app-servers"]
  roles        = ["reader"]
  environments = [cicada_environment.prod.id]
  filesystems  = [cicada_filesystem.app.id]
}

resource "cicada_policy" "release_ci" {
  name   = "release-ci"
  groups = ["ci"]
  # Write without read: CI sets values it never reads back.
  capabilities = ["secret:create", "secret:update"]
  environments = ["*"] # every environment, current and future
}

resource "cicada_policy" "platform" {
  name           = "platform"
  groups         = ["platform"]
  roles          = ["maintainer", "device-manager"]
  environments   = ["*"]
  filesystems    = ["*"]
  managed_groups = ["app-servers"] # the devices and onboarding keys it manages
}
```

- Roles expand each time Core evaluates a policy. Their capabilities join the policy's own `capabilities`.
- Grants only add. A policy cannot subtract a capability, and capability names accept no wildcards.
- A policy with scopes but no roles or capabilities grants nothing.
- `groups = ["*"]` matches every user. It never matches a device, which a policy reaches through the device's own groups only.
- Writing a policy follows the [delegation rules](#delegation). A caller never grants more than it holds.

### Scopes

Each capability applies to the scope of its kind. A policy holds one scope of each kind.

| Scope             | Applies to                                                                                                                                                                                                                                                                                |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `environments`    | The [`secret:`](./roles-and-capabilities.md#secrets), [`environment:`](./roles-and-capabilities.md#environments), and [`mapping:`](./roles-and-capabilities.md#secret-mappings) capabilities                                                                                              |
| `filesystems`     | The [`file:`](./roles-and-capabilities.md#files) and [`filesystem:`](./roles-and-capabilities.md#filesystems) capabilities                                                                                                                                                                |
| `encryption_keys` | The [`encryption_key:`](./roles-and-capabilities.md#encryption-keys) capabilities                                                                                                                                                                                                         |
| `providers`       | The [`provider:`](./roles-and-capabilities.md#providers) capabilities                                                                                                                                                                                                                     |
| `managed_groups`  | The [`device:`](./roles-and-capabilities.md#devices), [`onboarding_key:`](./roles-and-capabilities.md#onboarding-keys), and [`user:`](./roles-and-capabilities.md#users) capabilities, and [`policy:create`, `policy:update`, and `policy:delete`](./roles-and-capabilities.md#policies) |
| None              | The global capabilities                                                                                                                                                                                                                                                                   |

- The global capabilities are [`policy:read`](./roles-and-capabilities.md#policies), those of [`role:`](./roles-and-capabilities.md#role-capabilities), and [`log:read`](./roles-and-capabilities.md#audit-log), [`search:read`, `count:read`, `health:read`, and `archive:list`](./roles-and-capabilities.md#search-dashboard-and-archive). They need no scope.
- The creates are global too. These are `environment:create`, `filesystem:create`, `encryption_key:create`, and `provider:create`. A new resource is in no scope, and its creator gets no grant on it.
- [`checkpoint:update` and `checkpoint:delete`](./roles-and-capabilities.md#checkpoints) apply to the checkpoint's container. That is the secret's environment or the file's filesystem.
- A checkpoint capability uses the `environments` scope for the secrets' checkpoints and the `filesystems` scope for the files'. Each scope applies on its own. A policy with `environments = ["*"]` and no `filesystems` gives a checkpoint capability on every environment and on no filesystem.
- A scope lists ids, or group names for `managed_groups`. `["*"]` alone covers everything of its kind, current and future.
- `environments` also accepts [subtree entries](#subtree-entries). The entry `"<id>/*"` covers every environment below that one, current and future.
- `filesystems` also accepts [path entries](#path-entries). The entry `"<filesystem id>/<path>"` covers the node at the path, and `"<filesystem id>/<path>/*"` everything below the folder at the path, current and future.
- `"*"` next to other entries is refused with `400`. An entry listed twice is stored once.
- An unknown id or role is refused with `400`. So is a malformed entry, such as an environment path. A subtree entry outside `environments` is refused too, and a path entry outside `filesystems`.
- A capability listed in `capabilities` needs a scope of its kind, unless it is global. Without one the policy is refused with `400`.
- A role may hold capabilities whose kind the policy does not scope. Those reach nothing. The `reader` role on a policy with `environments` alone grants `secret:read`, and no `file:read`.
- Different scopes for the same kind require a second policy. Writing in `app/dev` while reading `app/prod` is two policies, see [Separating duties](#separating-duties).

### Roles

A role is a named set of capabilities. A policy grants roles in its `roles` field. Their capabilities apply to the policy's scopes. Cicada ships built-in roles such as `reader`, `writer`, and `manager`. [Roles and Capabilities](./roles-and-capabilities.md#roles) lists each one with its capabilities. [Custom roles](#custom-roles) hold sets of your own. `ListRoles` returns every role with the policies granting it, and `GetRole` returns one. Both need `role:read`.

- The **Roles** page lists the built-in and custom roles, and the policies granting each.

#### Built-in roles

Policies grant a built-in role by its name, as in `roles = ["writer"]`. Core stores each built-in role like a custom role. It keeps the role at its [definition](./roles-and-capabilities.md#roles) while the role's `auto_update` is on. It resets the role to that definition at every start. An upgrade of Cicada therefore brings the new definition along.

| Event        | Role with `auto_update` on      | Role with `auto_update` off (modified)         |
| ------------ | ------------------------------- | ---------------------------------------------- |
| Core starts  | Reset to its definition         | Left as it is                                  |
| `UpdateRole` | Edited. `auto_update` turns off | Edited                                         |
| `ResetRole`  | No change                       | Back to its definition. `auto_update` turns on |

- An edit keeps the role as edited across upgrades. The **Roles** page marks the role **modified** and offers a reset.
- `UpdateRole` changes a built-in role's description and capabilities. A built-in role cannot be renamed or deleted. Either is refused with `400`.
- An edit changes that role alone. The roles including it keep their definitions. Editing `reader` leaves `editor` and `writer` as they are.
- `ResetRole` restores the role's description and capabilities.
- The Terraform provider's [`cicada_builtin_role`](../ecosystem/terraform.md#roles) keeps an edit in code. Destroying it resets the role.

#### Custom roles

A custom role is a set of capabilities you choose. `CreateRole` accepts its `name`, `description`, and `capabilities`. Policies grant it by its id, which starts with `role_`.

```hcl
resource "cicada_role" "release_manager" {
  name        = "release-manager"
  description = "Refreshes sources, manages checkpoints and syncs devices."
  capabilities = [
    "filesystem:source",
    "checkpoint:update",
    "device:read",
    "device:command",
  ]
}

resource "cicada_policy" "release" {
  name           = "release"
  groups         = ["release-managers"]
  roles          = ["writer", cicada_role.release_manager.id] # built-in by name, custom by id
  environments   = [cicada_environment.prod.id]
  filesystems    = [cicada_filesystem.app.id]
  managed_groups = ["prod-servers"] # the devices device:command reaches
}
```

- Role names are unique. A built-in role's name is refused with `400`. Another taken name is refused with `409`.
- A custom role holds capabilities alone. It cannot include other roles.
- A policy grants a custom role by its id, and a built-in role by its name. A built-in role's id is refused with `400`.
- A policy reads its `roles` back as written, in the order given. `role_names` holds their names, index aligned.
- Creating a role grants nothing, so it requires `role:create` alone. A policy granting the role is checked by the [subset rule](#subset) when it is written.
- `UpdateRole` renames a custom role and changes its description and capabilities. `DeleteRole` and `BatchDeleteRoles` permanently delete custom roles.

#### Editing and deleting roles

An edit of a role reaches every policy granting it at once. Core therefore checks it like a policy edit.

- `UpdateRole` and `ResetRole` require `role:update`. The caller must also hold what the change adds to each policy granting the role, on that policy's scopes. Otherwise the change is refused with `403`, naming the policy. See [Subset](#subset).
- The edit also needs `policy:update` reaching each policy granting the role. Every group of each such policy falls within the caller's managed groups, see [Policy scope](#policy-scope). This holds for an edit that only narrows the role too.
- A role granted across teams therefore stays with whoever reaches every team.
- Adding `secret:purge` to the `release-manager` role above requires `secret:purge` on the environments of the `release` policy.
- A capability whose kind a policy holds no scope for reaches nothing on that policy. It adds nothing there either.
- A role edit re-resolves what connected devices are served, as a policy write does. The devices it changes get the catch-all [change event](../mounts.md#when-hooks-run).
- Deleting a role requires `role:delete`. A role a policy still grants cannot be deleted. The refusal is a `409` naming the policies.
- `BatchDeleteRoles` deletes in one transaction. A built-in role or a role still granted refuses the whole batch. Unknown ids are skipped.
- Every role write is recorded in the [audit trail](../audit-logs.md), with the target kind `Role`.

<details>
<summary>Role records, references, and new built-in roles</summary>

- A role record holds its `name` and `description`, the `builtin` and `auto_update` flags, its `capabilities` in catalog order, and the ids of the `policies` granting it.
- `includes` names the roles a built-in role includes while Core keeps it at its definition. It is empty on an edited built-in role and on a custom role.
- `GetRole`, `UpdateRole`, and `ResetRole` accept a role by its id, or a built-in role by its name. A custom role is addressed by its id alone.
- `ListRoles` lists the built-in roles first, in the order of the [roles table](./roles-and-capabilities.md#roles). The custom roles follow by name.
- A later release may add a built-in role whose name a custom role already holds. The custom role keeps the name. The built-in role is missing until the custom role is renamed and Core restarts. Core logs a warning at each start until then.

</details>

### Capabilities

A capability names one action on one kind of entity, as `area:verb`. The **data plane** is the secrets, the files, and the KMS use of keys. Everything else is the **control plane**, which manages Cicada itself. Policies grant both. [Roles and Capabilities](./roles-and-capabilities.md#capabilities) lists every capability by resource, with its scope and plane.

#### List and read

- `:list` shows names and metadata. `:read` shows the values, the contents, or the full record.
- Any capability on an entity implies its `:list`, and its container's `:list`. `secret:update` on an environment implies `secret:list` and `environment:list` there.
- `secret:read` also implies `mapping:list` for a user, since an environment's values resolve through its mappings. A device never holds `mapping:list`.
- An entity is listed when any capability covers it. Full encryption key and provider records require `encryption_key:read` / `provider:read`. Everyone else gets their names and status.
- Devices and onboarding keys have no `:list`. Any capability of the area shows their full records, within the [identity scope](#identity-scope). A device's recovery keys come along. These records hold nothing secret, and acting on one requires seeing it.
- Otherwise capabilities are independent. A write does not imply a read.

#### Write-only grants

A policy can grant writes without reads. The `release-ci` policy above holds `secret:create` and `secret:update` alone. CI sets values it can never read back. It still sees the secrets' names through the implied `secret:list`.

- A write's answer carries no value when the client lacks the read.
- A secret write answers `data: null` without `secret:read` in the environment.
- A file write answers `data: null` without `file:read` on the node.
- The writes comparing against the current values open with the read. `UpdateEnvironmentEnvFile` and `SyncFilesystemFiles` are refused with `403` without it, see [Requests needing several capabilities](#requests-needing-several-capabilities).

#### Renames and moves

A name or a parent is an address. Mounts, the loader, interpolation, the Vault API, and `WrapKey` find things by it. Changing one breaks what depends on it. Renames and moves therefore require capabilities of their own.

| Verb      | Changes                 | Exists on                                                      |
| --------- | ----------------------- | -------------------------------------------------------------- |
| `:rename` | A name, in place        | Environments, filesystems, secrets, files, and encryption keys |
| `:move`   | A parent or a container | Environments, secrets, files, and secret mappings              |
| `:update` | The remaining fields    | Every entity                                                   |

- A label is no address. Providers, secret mappings, checkpoints, policies, roles, users, devices, and onboarding keys are renamed through their `:update`.
- A request setting several parts needs the capability of each. `UpdateSecret` with a new `name` and `description` requires `secret:rename` and `secret:update`.
- A request that only renames needs no `:update`.
- A name or a parent sent unchanged is no rename or move, and needs nothing more.
- An environment's path changes with its name or its parent. The paths of its descendants change with it. A rename or a move therefore requires `environment:rename` or `environment:move` on each of them.
- A move also requires `secret:read` on each of them. It can hand them to the holders of a [subtree entry](#subtree-entries).
- A file's path changes with its name or its parent. The paths of everything below a folder change with it. A rename or a move therefore requires `file:rename` or `file:move` on the node and on everything below it.
- A rename or a move of a node also requires `file:read` on the node and everything below it, and `file:create` covering the path it lands at. The node lands at a new path, which hands it to that path's readers through a [path entry](#path-entries). The rule holds for every holder, so it tells nothing of where path entries exist.
- The [naming rule](#naming) applies on top while implied access is on.

#### Requests needing several capabilities

Some requests touch two scopes or several verbs. Each part needs its own capability.

An update request may set several parts at once. A part with a capability of its own requires that capability alone, without the area's `:update`. The settings still require `:update`.

| Part of an update                                                                                          | Requires                                                                             |
| ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| A new name                                                                                                 | Its `:rename` capability, see [Renames and moves](#renames-and-moves)                |
| A new parent or container                                                                                  | Its `:move` capability                                                               |
| An existing filesystem's source fields                                                                     | `filesystem:source`, and `provider:attach` on the source's provider                  |
| Clearing a filesystem's source (`clear_source`)                                                            | `filesystem:source`                                                                  |
| An External key's `provider`                                                                               | `encryption_key:custody`, and `provider:attach` on the new provider                  |
| A provider's endpoints, credential, certificate, Vault namespace and mounts, role, federation, and project | `provider:connect`, and `encryption_key:custody` on every key living on the provider |
| A device's `public_keys`                                                                                   | `device:credential`                                                                  |
| Every other field                                                                                          | The area's `:update`                                                                 |

- An update request needs one of its parts' capabilities. Without any of them it is refused with `403`.
- A request setting several parts requires the capability of each.

Some writes also need a read.

- `UpdateEnvironmentEnvFile` needs `secret:read` on the environment. It compares the file with the current values and reports the names left unchanged. Without the read, that report would confirm a guessed value.
- `SyncFilesystemFiles` needs `file:read` covering the target folder and everything below it, for the same reason.
- Both then need `create`, `update`, and `delete` for what they change, as the table shows.
- Moving a secret to another environment needs the read of the old one. The move hands the values to the new environment's readers.
- Renaming, moving, or copying a file or folder needs `file:read` on it, a folder's subtree included, and `file:create` covering the path it lands at. A rename or a move hands the node to the new path's readers, and a copy hands its contents to the copy's readers. See [Path entries](#path-entries).

| Request                                                           | Needs                                                                                                                                                                                                                                         |
| ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `UpdateSecret` moving a secret to another `environment`           | `secret:move` and `secret:read` on the old environment, and `secret:create` on the new one                                                                                                                                                    |
| `MoveNode`, within a filesystem or into another                   | `file:move` and `file:read` on the node, a folder's subtree included, and `file:create` covering the destination                                                                                                                              |
| `UpdateNode` renaming or moving within a filesystem               | `file:rename` for a new `name` and `file:move` for a new `parent`. Each also requires `file:read` on the node, a folder's subtree included, and `file:create` covering the new path. Changing other fields as well requires `file:update` too |
| `CopyNode`                                                        | `file:read` on the source, a folder's subtree included, and `file:create` covering the copy's path                                                                                                                                            |
| `DeleteNode` with `move_children`                                 | `file:delete` on the folder. Each child moves first, with `file:move` and `file:read` on it, a child folder's subtree included, and `file:create` covering the folder it moves to                                                             |
| `UpdateEnvironment` renaming or moving an environment             | `environment:rename` or `environment:move` on the environment and each descendant. A move also requires `secret:read` on each of them. A new `parent` also requires `environment:attach` and `secret:read` on it                              |
| `UpdateSecretMapping` moving a mapping to another `environment`   | `mapping:move` on the old environment and `mapping:create` on the new one. The mapping's provider requires `provider:attach`                                                                                                                  |
| `UpdateSecretMapping` changing its provider, mode, path, or field | `mapping:update`, and `provider:attach` on the provider. Switching to another provider requires `provider:attach` on that one                                                                                                                 |
| `TestSecretMapping`                                               | `mapping:update`, and `provider:attach` on the mapping's provider. The test answers the names the provider serves                                                                                                                             |
| `UpdateEnvironmentEnvFile`                                        | `secret:read`. Then `secret:create` for the names it adds and `secret:update` for those it changes. `delete_unlisted` requires `secret:delete`                                                                                                |
| `SyncFilesystemFiles`                                             | `file:read` covering the target folder and everything below it. Then `file:create` for the files it adds and `file:update` for those it changes. `delete_unlisted` requires `file:delete`                                                     |
| Interpolation (interpolated reads, device mounts)                 | `secret:read` on each environment named, on top of `file:read`                                                                                                                                                                                |

#### Archiving and purging

Secrets, files, environments, filesystems, encryption keys, and providers are archived on delete. Each of them has a `:purge` capability next to its `:delete` and `:restore`.

| Request                                                | Requires                                                                                                    |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| Deleting an active one, which archives it              | Its `:delete` capability                                                                                    |
| Deleting an archived one, which removes it permanently | Its `:purge` capability alone                                                                               |
| Restoring an archived one                              | Its `:restore` capability. While implied access is on, also the read its name grants, see [Naming](#naming) |

- A single delete without the capability it needs is refused with `403`.
- A batch delete is refused with `403` when the caller holds neither `:delete` nor `:purge` anywhere. It then skips the ids the caller lacks the needed capability on.
- Purging is scoped like every other capability. Of the built-in roles, only `manager` purges.
- Archiving the app key requires an admin. So do archiving and purging a key holding the `kms` flag. `BatchDeleteEncryptionKeys` refuses the whole batch for one of them.
- The Vault API's destroy of secret versions requires `secret:purge`.
- The other entities have no archive. Their `:delete` removes them permanently, as for secret mappings, checkpoints, and devices.

Every batch request follows the single requests. It is refused with `403` when the caller holds the capability it needs nowhere. Otherwise it skips the ids the caller lacks the capability on. That covers the batches of secrets and files as well as those of environments, filesystems, encryption keys, and providers. See [Batch requests](../ecosystem/api.md#batch-requests).

#### The KMS use of keys

An encryption key an admin flags [`kms`](../encryption.md#cicada-as-a-kms) serves the key-wrapping reads `WrapKey` / `UnwrapKey` to the **users holding [`encryption_key:wrap`](./roles-and-capabilities.md#encryption-keys) on it**. These are admins, the users in the groups of a policy granting it on the key, and the users in the group named like the key. A policy grants it through the `kms-user` role and its `encryption_keys` scope.

- Anyone else gets a `403`, the same as for a key that does not exist.
- These reads serve another Cicada Core. That Core connects as one of this Core's users, with an API key, a signing key, or a workload identity. See [Remote Cicada identities](#remote-cicada-identities).
- A device never holds `encryption_key:wrap`, from a policy or from implied access. Devices and onboarding keys get a `403`.
- A grant on an unflagged key waits for the flag. Setting and unsetting the flag is admin only.
- The capability has no write side. Wrapping and unwrapping both require it, and a consuming Core needs both.
- Every call, refused ones included, lands in the [audit trail](../audit-logs.md) against the key. Giving each consuming Core its own [remote identity](#remote-cicada-identities) keeps the trail saying which Core wrapped what.

### A read grant is a grant of plaintext values

- `secret:read` on an environment is a grant of its **plaintext values**, not only of interpolation. A client holding it reads the environment's own secrets through `GetSecret` and `FindSecret`. Grant it, by policy or by naming a group after the environment's path, only to groups that may see the values.
- No capability covers interpolation alone. Interpolating a file needs `secret:read` on each environment named.
- `secret:list` shows names and metadata without values. Granted alone, it gives an overview of what an environment holds.
- What the environment inherits from its ancestors comes through the merged reads. These are the env file exports, [Vault API](../ecosystem/vault-api.md) reads, and interpolation into files. The environment's own secret wins over an ancestor's of the same name.
- The secret reads stay with the environment itself. A grant of `app/prod` alone gets a `403` for `GetSecret` on a secret stored in `app`, and a `404` from `FindSecret` on `app/prod` for a name it only inherits. An ancestor's secret that the child overrides is out of that grant's reach entirely.
- A filesystem [rendered by another Cicada Core](../filesystems.md#raw-or-rendered-contents) holds that Core's secret values in its files. `file:read` on it grants those values too.

### Grants and the environment tree

Environments form a [tree](../environments.md#environments). A grant on an environment covers that environment alone. What the environment inherits from its ancestors comes through its merged reads, the env file exports, Vault API reads, and interpolation, never through direct reads of the ancestors. An id grants nothing below its environment, and neither does implied access. A [subtree entry](#subtree-entries) is a different mechanism. It applies the policy's grants, writes included, to every environment below the one it names. `environments = ["*"]` covers every environment at any depth.

| Grant      | Sees                                                                                      |
| ---------- | ----------------------------------------------------------------------------------------- |
| `app/prod` | `app/prod`'s own secrets, plus what it inherits from `app` through the merged reads above |
| `app`      | `app` only. Nothing in `app/prod` or any other environment below it                       |
| `app/*`    | Every environment below `app`, at any depth, now and later. Not `app` itself              |

Writes stay with the granted environment. `secret:update` on `app/prod` never changes a secret stored in `app`. A subtree entry carries every capability of its policy, so `secret:update` over `app/*` writes in every environment below `app`.

Nesting an environment under `app` requires `environment:attach` on `app`. The child serves `app`'s secrets to its own readers. A move under `app` therefore also requires `secret:read` on `app`, and so does a create while implied access is on. Every move also requires `secret:read` on the environments it moves. A move can place them below a [subtree entry](#subtree-entries). See [Attach](#attach).

<details>
<summary>Policy records and narrowed listings</summary>

- Policy records read back `role_names` (index aligned with `roles`) and `effective_capabilities`. The effective capabilities are the roles' joined with the explicit ones, each once, in catalog order. Those the policy holds no scope for are left out.
- Policy records also read back `environment_names` (the environments' paths), `filesystem_names`, `encryption_key_names`, and `provider_names` next to the id lists. They are index aligned and resolved at read time, so they follow renames. A `"*"` scope reads back `"*"`. The name lists are informational, since grants are written by id and the name lists are ignored on write.
- A subtree entry reads back as written. Its name is its environment's path followed by `/*`, as in `app/*`.
- A path entry reads back as written. Its name is the filesystem's name followed by the path, as in `tls/certs/*` for a folder entry.
- Access to secrets is scoped by environment on both axes. A group holding `secret:read` on `app/prod` reads those secrets but never modifies them. No policy combination shows it a secret, or an environment, outside its grants.
- Every listing is narrowed to what the client's capabilities cover, `GetCounts`, `GetHealth`, `Search`, and the archive listings included.

</details>

#### Subtree entries

A subtree entry is an environment id followed by `/*`. It applies every capability the policy grants, writes included, to every environment below that environment, at any depth. An environment created there later is covered at once. The entry does not cover the environment itself. List its id as well to cover both.

| `environments`   | Covers                                |
| ---------------- | ------------------------------------- |
| `[app]`          | `app` alone                           |
| `["app/*"]`      | Everything below `app`, now and later |
| `[app, "app/*"]` | `app` and everything below it         |
| `["*"]`          | Every environment                     |

Here `app` stands for the id of `app`.

```hcl
resource "cicada_policy" "app_team" {
  name   = "app-team"
  groups = ["app-team"]
  roles  = ["writer"]
  # app and every environment below it, current and future
  environments = [cicada_environment.app.id, "${cicada_environment.app.id}/*"]
}
```

- **Every environment capability.** The entry applies to the `secret:`, `environment:`, and `mapping:` capabilities. The checkpoint capabilities reach the checkpoints of the secrets below it.
- **Anchored by id.** The entry follows its environment through renames and moves.
- **Moves.** An environment moved below the entry is covered from then on. One moved out is not. Every move therefore requires `secret:read` on the environments it moves, see [Naming](#naming).
- **Archives.** The entry covers the archived environments below it too. A restore shows one to the entry's holders again and requires nothing more.
- **The entry's own environment.** Archiving it keeps the entry. Purging it drops the entry.
- **Implied access stays exact.** A group named `app` reads `app` alone.
- **Pushed to devices.** Creating, moving, or restoring an environment below the entry re-resolves what the connected devices holding it are served. The devices it changes get the catch-all [change event](../mounts.md#when-hooks-run).
- **Delegation.** Granting a subtree entry requires holding it, see [Subset](#subset).

#### Path entries

A path entry is a filesystem id, a `/`, and a path inside the filesystem. It grants a folder or a file alone, where an id grants the whole filesystem. The entry `"<id>/<path>"` covers the node at the path. With `/*` appended it covers everything below the folder at the path, at any depth. A file added there later is covered at once. The folder entry does not cover the folder itself. List both to cover the folder and its contents.

| `filesystems`                  | Covers                                                                                                                                         |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `[tls]`                        | The whole filesystem                                                                                                                           |
| `["tls/certs/*"]`              | Everything below the folder `certs`, now and later                                                                                             |
| `["tls/certs"]`                | The folder `certs` itself. Its modes and settings, not its contents. Its name changes everything below it, so a rename requires a folder entry |
| `["tls/certs", "tls/certs/*"]` | The folder and everything below it                                                                                                             |
| `["tls/certs/ca.pem"]`         | That file                                                                                                                                      |
| `["*"]`                        | Every filesystem                                                                                                                               |

Here `tls` stands for the id of the filesystem `tls`.

```hcl
# certs/ holds the certificates, synced from a local folder.
resource "cicada_filesystem_folder" "certs" {
  filesystem = cicada_filesystem.tls.id
  path       = "certs"
  files = {
    for f in fileset("${path.module}/certs", "**") :
    f => file("${path.module}/certs/${f}")
  }
}

resource "cicada_policy" "cert_readers" {
  name         = "cert-readers"
  groups       = ["cert-readers"]
  capabilities = ["file:read"]
  # certs and everything below it, current and future
  filesystems = ["${cicada_filesystem.tls.id}/certs/*"]
}
```

- **Every file capability.** The entry applies to the `file:` capabilities, and to the checkpoint capabilities on the files it covers. The `filesystem:` capabilities stay per whole filesystem.
- **The way down.** A holder lists the filesystem and sees the folders on the way down to the entry. `ListNodes` on an ancestor shows the folder leading to the entry and nothing else there. A folder nothing is held at or below is refused with `403`. `GetFilesystemFiles` returns the covered files alone. Search, the counts, and the archive listings show the covered nodes.
- **Held by path.** The filesystem is held by id and the path by its text. The path need not exist when the policy is written. A folder a later sync creates at the path is covered at once. A folder renamed or moved away leaves the entry, and a folder placed at the path takes it. A filesystem rename changes nothing.
- **Archives.** A folder entry covers the archived nodes below it. A restore shows one to the entry's holders again. It requires `file:restore` on the node by the path it comes back to.
- **Renames, moves, and copies.** A node landing at a covered path is handed to the entry's holders. Every rename, move, and copy therefore requires `file:read` on what it changes and `file:create` covering where it lands, see [Renames and moves](#renames-and-moves). Taking a path someone holds hands them only what the taker puts there.
- **Grammar.** `"*"` still stands alone. `"<id>/*"` is refused, write the id. A trailing slash, an empty, `.`, `..`, or `*` component, a path on another scope, and an unknown filesystem id are refused with `400`. `*` is only the trailing "everything below" and never a wildcard elsewhere, so `tls/a*/b` names the folder `a*`. No file or folder may be named `*`.
- **Implied access stays by filesystem.** A group named `tls` reads the whole filesystem `tls`.
- **Devices.** A device holding a folder mounts the whole filesystem and sees the way down and the folder's contents, nothing else. It can also mount the folder directly with `remote=`, see [Single writer, many readers](#single-writer-many-readers). Events stay per filesystem.
- **Delegation.** Granting a path entry requires holding the capability on the filesystem, on the same entry, or on a folder entry above it, see [Subset](#subset).

### Delegation

Policies let a client manage part of Cicada for others. Core keeps that delegation safe with the rules below. It checks them on the request, and again on the locked rows as it writes. A refusal is a `403` naming what is missing.

#### Subset

A policy or role write never grants more than the caller holds.

- Creating a policy checks the whole policy.
- Updating a policy checks what the update adds.
- Adding groups to a policy, or enabling it, checks the whole policy. The new members receive all of it.
- Assigning groups to a user, device, or onboarding key checks what the added groups grant, implied access included. Grants on archived resources count too, since a restore brings them back.
- Handing over a principal's credential checks what all of its groups grant, not only the added ones. The new holder acts with everything the groups grant. These requests are new `public_keys` on a device (`UpdateDevice`), a recovery key (`CreateRecoveryKey`), and a new `public_key` or rule binding of an onboarding key (`UpdateOnboardingKey`).
- Updating or resetting a role checks what the change adds to each policy granting the role, on that policy's scopes. It also needs `policy:update` reaching each of those policies, see [Editing and deleting roles](#editing-and-deleting-roles).
- Creating a role checks nothing, since no policy grants a new role yet.

A [subtree entry](#subtree-entries) counts as a grant of its own.

- Granting `app/*` requires holding the capability over `app/*`, over a subtree entry above it, or over every environment.
- Grants on every current child of `app` do not cover `app/*`. The entry also grants the children created later.
- A held `app/*` covers a grant on any environment below `app`, archived ones included. That goes for an id and for a subtree entry.
- Policy updates, role edits, and group assignments follow the same coverage. An update checks a subtree entry it adds. Removing one adds nothing.

A [path entry](#path-entries) counts as a grant of its own too.

- Granting `tls/certs/web/*` or `tls/certs/web` requires holding the capability on the filesystem `tls`, on the same entry, or on a folder entry above it, such as `tls/certs/*`.
- Explicit entries on every current child of a folder do not cover the folder's entry. The folder entry also grants the nodes created later.
- A held folder entry covers a grant on any node below its folder, archived ones included. That goes for a node entry and for a folder entry.
- Policy updates, role edits, and group assignments follow the same coverage.

#### Identity scope

The [`device:`](./roles-and-capabilities.md#devices), [`onboarding_key:`](./roles-and-capabilities.md#onboarding-keys), and [`user:`](./roles-and-capabilities.md#users) capabilities reach a principal only inside the caller's `managed_groups`.

- A principal is inside when all of its groups fall within the managed groups. This must hold before and after the change.
- A principal without groups is inside only `managed_groups = ["*"]`. Managing some groups never reaches the principals outside every group.
- Admin users are never reached. Acting on an admin is an [admin-only power](#admins).
- Creating a user, device, or onboarding key needs its groups within the managed groups. Creating one without groups needs `["*"]`.
- `user:list` only shows names and avatars. Reading a user's record requires `user:read` on it.
- No user, device, or onboarding key is given the group `*`, which gets `400`. On a policy, `*` stands for every user.

| Caller's `managed_groups` | Target's groups               | Reached |
| ------------------------- | ----------------------------- | ------- |
| `["prod-servers"]`        | `["prod-servers"]`            | Yes     |
| `["prod-servers"]`        | `[]`                          | No      |
| `["prod-servers"]`        | `["prod-servers", "billing"]` | No      |
| `["*"]`                   | Any, unless the user is admin | Yes     |

#### Policy scope

`policy:create`, `policy:update`, and `policy:delete` apply to the `managed_groups` scope, like the identity capabilities. A policy write reaches a policy whose `groups` all fall within the caller's managed groups. A team lead managing `payments` writes the policies for `payments` alone. See [Team leads](#team-leads).

- An update checks the policy's groups before and after the change.
- A policy for every user (`groups = ["*"]`) or without groups is reached only by `managed_groups = ["*"]`.
- The [subset rule](#subset) applies on top. The writer grants nothing it lacks.
- A write on a policy out of reach is refused with `403`. A lead cannot edit, disable, or delete another team's policy.
- `BatchDeletePolicies` skips the policies out of reach. It answers `403` when the caller holds `policy:delete` nowhere.
- `policy:read` is global. Every policy shows to a reader.
- The role capabilities are global too. A role is shared by every policy granting it, so editing one is a job for those managing access across every team.
- A role edit also needs `policy:update` reaching every policy granting the role. A lead edits a role only while every policy granting it is the lead's team's.

| Caller's `managed_groups` | Policy's `groups`         | Reached |
| ------------------------- | ------------------------- | ------- |
| `["payments"]`            | `["payments"]`            | Yes     |
| `["payments"]`            | `["payments", "billing"]` | No      |
| `["payments"]`            | `["*"]`, or none          | No      |
| `["*"]`                   | Any                       | Yes     |

A policy granting the policy writes needs a `managed_groups` scope for them.

- A policy listing one in `capabilities` without a `managed_groups` scope is refused with `400`, like any capability without its scope.
- The `manager` role holds all three. Its policy needs `managed_groups = ["*"]` to write every policy. Without a `managed_groups` scope, the role's policy writes reach nothing.

#### Attach

Referencing an entity from another one requires the `attach` capability on it.

- Referencing an encryption key requires `encryption_key:attach` on it. That covers the key of an environment, a filesystem, a checkpoint, or a provider credential, and a rotation's target.
- Referencing a provider requires `provider:attach` on it. That covers a secret mapping, a filesystem source, and an External key's provider.
- A mapping update that changes what the mapping fetches, or where it serves it, references the provider again. Changing its provider, mode, path, field, or environment requires `provider:attach` on the provider. A rename or a new position does not.
- A filesystem created with a source requires `filesystem:create` and `provider:attach` on the provider. The first source comes with the create. Changing the source later requires `filesystem:source` on that filesystem, and `provider:attach` on the provider. Clearing or refreshing it requires `filesystem:source` alone.
- Nesting an environment under another requires `environment:attach` on the parent. That covers creating a child under it and moving one under it.

A child serves its parent's secrets to the child's readers. That is why nesting may also require `secret:read` on the parent.

- A move always requires it. The moved environments' readers start reading the parent's secrets.
- A move also requires `secret:read` on the environments it moves, see [Naming](#naming).
- A create requires it while implied access is on. A group named like the new path reads the child.
- `environment:attach` does not imply `secret:read`. The built-in `maintainer` role holds both.

A provider serves its content to whoever reads what it is attached to. A secret mapping serves the provider's secrets to the environment's readers. A source serves the provider's files to the filesystem's readers.

- A resource named after a group is readable to the group's members through [implied access](#implied-access).
- A client in that group, or running a device in it, then reads what the provider serves through the resource. Core does not check the groups behind a name.
- This requires `provider:attach` on the provider, with `mapping:create` or `mapping:update` on the environment, or `filesystem:source` on the filesystem. A new sourced filesystem requires `filesystem:create` and `provider:attach` alone.
- Grant `provider:attach` only where the provider's content may be read.

#### Naming

While [implied access](#implied-access) is on, a name can grant access. Any name may match a group, now or later. Core therefore checks a name wherever it could grant something the caller lacks.

- Creating a root environment or a filesystem needs only its create capability. The new resource holds nothing a name could grant. A new filesystem with a source serves the provider's files. That reach comes with `provider:attach`, see [Attach](#attach).
- Creating an environment under a parent needs `environment:attach` on the parent, see [Attach](#attach). While implied access is on, it also needs `secret:read` on the parent. A group named like the new path reads the child, and the child serves the parent's secrets.

:::warning Names taken ahead of a group

A create needs nothing for its name, since the caller gains nothing by it. A group can gain, though. A creator can give a root environment or a filesystem the name a group will want later. Once principals hold that group, they read what the creator put there. Core does not check this.

- Agree on naming conventions that keep the names of groups and resources apart, such as a prefix per team.
- Grant `environment:create` and `filesystem:create` only to clients trusted to choose names.
- Grant access to names outside the conventions through policies. `disable_implied_group_access` turns the reads by name off.
- An admin renames a resource that took a name meant for a group.

:::

A rename or a move always requires its own capability, see [Renames and moves](#renames-and-moves). A move always requires `secret:read` too. While implied access is on, the naming rule adds the capability the new name grants.

| Request                    | Always                                                                       | While implied access is on                                |
| -------------------------- | ---------------------------------------------------------------------------- | --------------------------------------------------------- |
| Renaming an environment    | `environment:rename` on every environment whose path changes                 | `secret:read` on every environment whose path changes     |
| Moving an environment      | `environment:move` and `secret:read` on every environment whose path changes | Nothing more                                              |
| Renaming a filesystem      | `filesystem:rename` on it                                                    | `file:read` on it                                         |
| Renaming an encryption key | `encryption_key:rename` on it                                                | `encryption_key:wrap` on it, when it holds the `kms` flag |

- The environments whose path changes are the environment and its descendants.
- A move requires `secret:read` on the environments it moves, with implied access on or off. It can place them below a [subtree entry](#subtree-entries). The entry's holders then read them. Every move requires the read, so the rule reveals nothing about where subtree entries exist.
- A move also requires `environment:attach` and `secret:read` on the new parent, with implied access on or off. See [Attach](#attach).
- The key's check applies while implied access is on for users. A key without the flag grants nothing by its name, and only an admin sets the flag.

A restore gives a name back. A group could have taken that name while the resource was archived. A restore therefore follows the same rule.

- Restoring an environment needs `secret:read` on it.
- Restoring a filesystem needs `file:read` on it.
- Restoring an encryption key holding the `kms` flag needs `encryption_key:wrap` on it. This rule applies while implied access is on for users.
- A single restore refused this way answers `403`. A batch restore skips those ids, like the ids without the restore capability.
- A restore also shows an environment to the holders of the [subtree entries](#subtree-entries) above it again. That requires nothing more. The entries cover archived environments too.

#### Devices and workload users

- A device holds the `secret:` and `file:` capabilities alone, with the lists they imply. It sees the environments and filesystems of what it reads, but never their secret mappings.
- A device never holds a control-plane capability. A policy granting one to a device's groups reaches the users in them alone.
- A device never holds `encryption_key:wrap`, from a policy or from implied access. `WrapKey` and `UnwrapKey` serve another Cicada Core. That Core connects as a user, with an API key, a signing key, or a workload identity.
- Workload users hold capabilities through their rule's groups, like any user. They are never admins, so they never hold an admin-only power.

### The base policy

A new install gets a policy named `base` when Core first starts, with no policy and no user yet. It gives every user what they need to find their way.

| Field             | Value      |
| ----------------- | ---------- |
| `groups`          | `["*"]`    |
| `roles`           | `["base"]` |
| `providers`       | `["*"]`    |
| `encryption_keys` | `["*"]`    |
| `managed_groups`  | `["*"]`    |

- Every user lists the names and status of providers and encryption keys, and other users' names.
- `GetUsername` answers the caller's own username without any capability. Another user's requires `user:list` on its groups, which the base policy grants over every group.
- Every user searches. Every user sees the dashboard's counts and health, and the archive overview. These show only what the user's other capabilities reach.
- It is a regular policy afterwards. Edit it to narrow what users see, or delete it.
- The `base` role is a [built-in role](#built-in-roles), listed in [Roles and Capabilities](./roles-and-capabilities.md#roles). Editing the role changes what the policy grants as well.
- Once deleted, it stays deleted. Core creates it on a new install alone.
- `skip_base_policy_creation = true` skips it, see [Advanced Setup](../setup/advanced.mdx#base-policy).
- Without a base policy, a user without other grants cannot search, and cannot list providers, keys, or usernames.

### What policies do not cover

Policies grant every capability, the control plane included. A few tiers sit outside them or refine them.

| Tier                                                        | Who                                                                                                | Sees                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Admin-only powers](#admins)                                | Admins                                                                                             | Acting on other admins and the admin flag, login providers and trusted issuers, paths on the Core host, the app key and its load chain, the `kms` flag, and the supporter key. No capability grants them                                                                                                                                                                                                                                                                        |
| [Archived resources](../checkpoints.md#archive) by id       | Admins                                                                                             | Archived secrets, files, providers, and encryption keys, the secrets and secret mappings of an archived environment, the files of an archived filesystem, and their checkpoints. Also a soft-deleted secret's versions and metadata over the [Vault API](../ecosystem/vault-api.md#versions-delete-undelete-destroy). Everyone else gets the `404` of a missing resource, granted or not, while the [Archive page](../checkpoints.md#archive) still lists what they are granted |
| [Checkpoint history](../checkpoints.md#reading-checkpoints) | **Users** holding `secret:list` on the secret's environment / `file:list` on the file's filesystem | `ListCheckpoints` and `GetCheckpointInfo` on that secret or file. `GetCheckpoint` returns the contents and requires `secret:read` / `file:read` there. Devices get a `403`, even on a grant                                                                                                                                                                                                                                                                                     |
| Rendered content                                            | Devices (Periphery)                                                                                | Interpolated files, environment files, change fingerprints. Never provider topology, secret inventories, checkpoint history, usernames, or groups, which are user-only. Devices and onboarding keys read no instance metadata at all                                                                                                                                                                                                                                            |
| A _granted_ sourced filesystem's record                     | Anyone holding a capability on that filesystem                                                     | Its repo link (provider endpoint + repo path, or the remote Cicada filesystem's page). This is metadata of an entity the client was explicitly granted, never a credential                                                                                                                                                                                                                                                                                                      |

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
  name         = "dev-team"
  groups       = ["developers"]
  roles        = ["writer"]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_environment.dev.id]
}

resource "cicada_policy" "prod_servers" {
  name         = "prod-servers"
  groups       = ["prod-servers"] # the group on the production onboarding key
  roles        = ["reader"]       # deliver, never modify
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_environment.prod.id]
}

resource "cicada_policy" "prod_operators" {
  name         = "prod-operators"
  groups       = ["operators"]
  roles        = ["editor"] # file:update reaches nothing without filesystems
  environments = [cicada_environment.prod.id]
}

resource "cicada_policy" "prod_fleet" {
  name           = "prod-fleet"
  groups         = ["operators"]
  roles          = ["device-manager", "reader"] # reader: all that prod-servers grants
  filesystems    = [cicada_filesystem.app.id]
  environments   = [cicada_environment.prod.id]
  managed_groups = ["prod-servers"]
}

resource "cicada_policy" "prod_release" {
  name         = "prod-release"
  groups       = ["release-ci"]
  capabilities = ["secret:create", "secret:update"] # write only
  environments = [cicada_environment.prod.id]
}
```

Developers edit templates and manage dev secrets, reading what `app/dev` inherits from `app` along the way. They cannot touch `app/prod` values. Production devices, onboarded with a key carrying the `prod-servers` group, deliver fully resolved config but cannot modify anything. Operators rotate existing prod secrets. They also run the production fleet, managing only the devices and onboarding keys within `prod-servers`. Handing out that group passes the [subset rule](#subset), since they read everything it grants. They read the templates but cannot edit them. The release pipeline adds and updates prod secrets but never reads a value.

With no group named `app/prod`, nobody outside `prod-servers`, `operators`, and admins can read a prod secret. With none named `app`, nobody is granted `app` itself, so its shared values are only ever read through the stages. A group of either name would read that environment through [implied access](#implied-access), and one named `app` the `app` filesystem too. Keep those names out of the groups, or set `disable_implied_group_access`.

### Team leads

A team lead can manage their own team's access. Give the lead a policy naming the team in `managed_groups`, with the policy writes. The lead then adds members to the team and writes the team's policies. A [subtree entry](#subtree-entries) hands the team the environments the lead creates.

```hcl
resource "cicada_policy" "payments_lead" {
  name   = "payments-lead"
  groups = ["payments-leads"]
  roles  = ["writer", "user-manager"]
  capabilities = [
    "environment:create",
    "environment:attach", # create environments below payments
    "policy:read",
    "policy:create",
    "policy:update",
    "policy:delete",
  ]
  # payments and every environment below it, current and future
  environments = [
    cicada_environment.payments.id,
    "${cicada_environment.payments.id}/*",
  ]
  filesystems    = [cicada_filesystem.payments.id]
  managed_groups = ["payments"] # the users and policies the lead manages
}

# Written by the lead, for the team.
resource "cicada_policy" "payments_team" {
  name   = "payments-team"
  groups = ["payments"]
  roles  = ["editor"]
  environments = [
    cicada_environment.payments.id,
    "${cicada_environment.payments.id}/*",
  ]
}
```

- The lead writes policies whose `groups` all fall within `payments`. See [Policy scope](#policy-scope).
- Each policy grants a subset of the lead's own access, by the [subset rule](#subset). `editor` on `payments` and `payments/*` passes, since the lead holds `writer` there.
- `environment:create` and `environment:attach` let the lead create environments below `payments`, such as `payments/staging`. The team's subtree entry covers each new one at once. No policy needs an edit.
- `user-manager` lets the lead create users in `payments`, and manage the users whose groups all fall within it. See [Identity scope](#identity-scope).
- The lead's own policy names `payments-leads`, which is out of the lead's reach. So are other teams' policies. The lead cannot edit, disable, or delete them.
- `policy:read` shows the lead every policy. Only the writes stay within `payments`.

### Single writer, many readers

One team writes a filesystem, and many devices read one folder of it. A [path entry](#path-entries) grants the folder alone. The devices mount the folder directly.

```hcl
resource "cicada_filesystem" "tls" {
  name = "tls"
}

# The writers hold the whole filesystem, certs/ and creds/ alike.
resource "cicada_policy" "tls_writers" {
  name        = "tls-writers"
  groups      = ["tls-writers"]
  roles       = ["writer"]
  filesystems = [cicada_filesystem.tls.id]
}

# The devices read certs/ and everything below it, nothing else of tls.
resource "cicada_policy" "tls_readers" {
  name         = "tls-readers"
  groups       = ["tls-readers"]
  capabilities = ["file:read"]
  filesystems  = ["${cicada_filesystem.tls.id}/certs/*"]
}

resource "cicada_onboarding_key" "tls_readers" {
  name   = "tls-readers"
  groups = ["tls-readers"]
}
```

```toml title="periphery.config.toml"
filesystems = ["tls|remote=certs|local=certs"] # the certs folder alone, at /run/cicada/tls/certs
```

- A device in `tls-readers` sees `certs` and its files. It sees nothing of `creds`, and nothing else at the root.
- A whole mount of `tls` (`filesystems = ["tls"]`) works too. It holds the way down to `certs` and the folder's files, nothing else.
- A file the writers add below `certs` reaches the devices at once. A file added to `creds` never does.
- The writers rename, move, and copy within `tls`. Each requires `file:read` on what it changes and `file:create` where it lands. The `writer` role holds both on the whole filesystem.
- The folder need not exist when the policy is applied. A `cicada_filesystem_folder` syncing `certs/` later is covered as soon as it lands.

## Inspecting access

Two reads show what a user or device may do, and why. The user or device is the principal. Core resolves its grants for these reads as it does for the principal's own requests. What they show is what Core enforces.

| Read                 | Answers                                                                              |
| -------------------- | ------------------------------------------------------------------------------------ |
| `GetEffectiveAccess` | Every capability the principal holds, where it holds it, and the grants behind it    |
| `ExplainAccess`      | Whether the principal holds one capability on one target, and the grants deciding it |

- A user's or device's page shows its effective access. An explain tool there checks one capability on one target with `ExplainAccess`.
- A policy's page lists its members. These are the users and devices in the groups the policy names. A policy with `groups = ["*"]` lists every user and no device.
- `GetMyAccess` answers for the caller itself, without the grants behind each capability. It needs no capability.
- The [API docs](../ecosystem/api.md#inspecting-access) cover the requests and their refusals.

### Who may inspect access

Both reads need `policy:read`. They also need the read of the principal, within the caller's [managed groups](#identity-scope).

- A user requires `user:read` reaching it. The caller's own user needs none.
- A device requires `device:read` reaching it.
- An admin user is an admin's to inspect, as a principal or as a target. Anyone else gets a `403`.
- `ExplainAccess` also needs the target in sight. An environment, filesystem, encryption key, or provider requires its `:list` capability. A user, device, or onboarding key requires its `:read` capability. A policy requires nothing more, since `policy:read` shows every policy.
- The built-in `auditor` role holds all of these. Its policy needs `managed_groups` covering the principals, and the other scopes covering the targets.

### Effective access

`GetEffectiveAccess` lists every capability the principal holds, in catalog order. Each capability carries where it is held and its sources. A source is one grant of the capability.

| Source `kind` | The grant                                                                                                                          |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `Policy`      | A capability the policy names in its own `capabilities`. `policy` and `policy_name` name the policy                                |
| `Role`        | A role the policy grants. `role` is a built-in role's name or a custom role's id, as the policy writes it. `role_name` is its name |
| `Implied`     | [Implied access](#implied-access) through the name of one of the principal's groups                                                |

- `all` is `true` for a capability held on everything of its kind. Otherwise `ids` lists where it is held, and `names` gives their names in the same order. An environment's name is its path. An identity capability lists its managed groups in both.
- `subtrees` lists the environments of the [subtree entries](#subtree-entries) granting the capability, and `subtree_names` their paths. `ids` lists every environment those entries cover now.
- `paths` lists the [path entries](#path-entries) granting the capability, as the policies write them. `path_names` names each by the filesystem's name followed by the path, as in `tls/certs/*`. `ids` lists no filesystem through them.
- `all_kinds` names a container kind a checkpoint capability is held on whole, `Environment` or `Filesystem`, while `all` is `false`. Its `ids` then list the containers of the other kind.
- A global capability reads `all: true` when held.
- `via` names the capability a list comes with. `secret:update` on an environment gives `secret:list` and `environment:list` there. Their sources read `"via": "secret:update"`.
- An admin reads `admin: true`. It holds every capability on everything, and no capability is listed.
- A disabled principal is listed with what its grants give once it is enabled. Its `enabled` is `false`, and Core refuses its requests meanwhile.
- `groups` holds the principal's groups. `implied_access` says whether implied access applies to the principal's kind, by the Core config.
- A device lists the `secret:` and `file:` capabilities alone, with the lists they imply. See [Devices and workload users](#devices-and-workload-users).

### Explaining a capability

`ExplainAccess` decides one capability on one target, as Core decides it for the principal's requests. A file capability is explained on a filesystem, held whole, or on a file or folder by id, decided by its path. A path entry's holder is allowed on the nodes the entry covers. On the filesystem it gets `allowed: false`, with the entry under `elsewhere`. It answers `allowed`, with the grants giving the capability there (`matched`) and those giving it elsewhere (`elsewhere`). A refusal carries its `denial`.

Dana is a user in the `developers` group of [Separating duties](#separating-duties). She asks why `app/prod` stays out of reach.

```json title="ExplainAccess"
{
  "principal": { "type": "User", "id": "dana" },
  "capability": "secret:read",
  "target": { "type": "Environment", "id": "app/prod" }
}
```

```json title="The answer"
{
  "allowed": false,
  "denial": "NotGranted",
  "admin": false,
  "enabled": true,
  "matched": [],
  "elsewhere": [
    {
      "kind": "Role",
      "policy": "policy_...",
      "policy_name": "dev-team",
      "role": "writer",
      "role_name": "writer",
      "via": null,
      "all": false,
      "ids": ["env_..."],
      "names": ["app/dev"]
    }
  ],
  "outside_groups": []
}
```

| `denial`           | Why                                                                                                               |
| ------------------ | ----------------------------------------------------------------------------------------------------------------- |
| `DeviceCapability` | The principal is a device. A device holds the `secret:` and `file:` capabilities alone, with their lists          |
| `AdminTarget`      | The target is an admin user. The identity capabilities never reach one                                            |
| `NotGranted`       | No grant gives the capability on the target                                                                       |
| `Disabled`         | The grants give it, but the principal is disabled. Core refuses a disabled principal before any capability counts |

- The target is a resource of the capability's [scope](#scopes) kind. A checkpoint capability accepts an environment or a filesystem. A global capability accepts no target.
- A grant through a [subtree entry](#subtree-entries) names the entry. Its source lists the entry's environment in `subtrees`, and that environment's path in `subtree_names`.
- A grant through a [path entry](#path-entries) names the entry in `paths` and `path_names`. A filesystem target asks for the filesystem whole, so a path entry inside it shows under `elsewhere`. Explain the capability on the file or folder instead, with a `Node` target: the entry covering it shows under `matched`.
- An identity capability accepts the user, device, or onboarding key it would act on. `matched` holds the grants covering any of the target's groups. `outside_groups` names the target's groups that no grant's managed groups cover. The capability reaches the target only when none is outside. See [Identity scope](#identity-scope).
- A policy write accepts the policy it would act on, as `{ "type": "Policy", "id": "<id or name>" }`. Its groups count like a principal's. `outside_groups` names the policy's groups that no grant's managed groups cover. See [Policy scope](#policy-scope).
- An admin principal reads `admin: true`. It holds every capability on every target.
