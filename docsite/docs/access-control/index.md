# Access Control

Cicada has a granular access control model enabling client access to be limited only to the intended resources and capabilities. Under this model, administrative powers may safely be granted to non-admin users on a limited scope, allowing for secure management at scale through [delegation](#delegation) and [separation of duties](#separating-duties).

```mermaid
flowchart LR
  U[Users] -->|group member| G[Groups]
  D[Devices] -->|group member| G
  G --> P[Policies]
  R[Roles] -->|capabilities| P
  P -->|"secret:*"| E[Environments / Secrets]
  P -->|"file:*"| F[Filesystems]
  P -->|"encryption_key:wrap"| K[KMS keys]
  G -.->|"same name, read only"| F
  G -.->|"same name, read only"| E
```

**Groups** grant access when given to **users** and **devices**. For basic permissioning, a environment or filesystem name can be used directly as a group for read access. This is called [**implied access**](#implied-access). More complex cases are covered with [**policies**](#policies), which grant groups [capabilities](#capabilities), such as `secret:read` or `device:update`, over [scopes](#scopes). Scopes name [environments](../environments.md), [filesystems](../filesystems.md), [encryption keys](../encryption.md), [providers](../providers.md), and the [other groups a policy manages (`managed_groups`)](#identity-scope). [Roles](#roles) bundle common sets of capabilities, making policies less repetitive and easier to write.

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

## Implied access

With impled access enabled, group members may read the environment whose path is the group's name, and the filesystem of the group's name, without any policy. For example, devices in the group `app1` may read the environment `app1` and the filesystem `app1`. The match is exact and case sensitive.

```hcl
resource "cicada_environment" "app1" {
  name = "app1"
}

resource "cicada_filesystem" "app1" {
  name = "app1"
}

# The devices in `app1` group can read the above resources,
# no explicit cicada_policy required.
resource "cicada_onboarding_key" "app1" {
  name   = "app1"
  groups = ["app1"]
}
```

| Group       | Reads the environment                              | Reads the filesystem                          |
| ----------- | -------------------------------------------------- | --------------------------------------------- |
| `app1`      | `app1` alone, nothing below it such as `app1/prod` | `app1`                                        |
| `app1/prod` | `app1/prod`                                        | None, since a filesystem name cannot have `/` |
| `App1`      | Not `app1`. The match is case sensitive            | Not `app1`                                    |

- **Read only access.** It grants the `reader` role's capabilities on the environment and on the filesystem. That covers secret reads, env file exports, Vault API reads, and interpolation into files. Write access requires a policy.
- **Disable implied access** for users or devices in the config. See [Advanced Setup](../setup/advanced.mdx#implied-group-access).

## Policies

A **policy** grants its groups [capabilities](#capabilities) over [scopes](#scopes). It names the capabilities directly, or through [roles](#roles), which are named sets of them. Policies are additive. A client's effective access is the union of their [implied access](#implied-access) plus all enabled policies covering their groups. [Admins](#admins) bypass policies.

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
  roles          = ["data-manager", "device-manager"]
  environments   = ["*"]
  filesystems    = ["*"]
  managed_groups = ["app-servers"] # the devices and onboarding keys it manages
}
```

### Capabilities

A capability names one ability on one kind of resource, as `resource:ability`. They are granted independently. For example, `secret:update` on an environment allows updating its secrets, while listing them requires `secret:list`, reading their values `secret:read`, and reading the environment metadata `environment:list`.

Note that a policy can grant write without read. The `release-ci` policy above holds `secret:create` and `secret:update` alone, so the CI client may set values but not read any back, nor list the names.

See the [full capability list here](./roles-and-capabilities.md#capabilities).

#### Devices

- A device may only hold the `secret:` and `file:` capabilities, plus `filesystem:list`. Any other capabilities only apply to user clients.
- Mounting a filesystem requires `filesystem:list`, `file:list`, and `file:read` on it. Mounting an environment requires `secret:read`. The `reader` role and [implied access](#implied-access) grant all of these.

### Roles

A role is a named set of capabilities. Cicada ships built-in roles such as `reader`, `writer`, and `manager`. [Roles and Capabilities](./roles-and-capabilities.md#roles) lists each one with its capabilities. [Custom roles](#custom-roles) can also be created to hold specific sets of capabilities. Both built-in and custom roles can be managed in the UI or with Terraform, with clients requiring [`role:` capabilities](./roles-and-capabilities.md#role-capabilities).

#### Built-in roles

Policies grant a built-in role by its name, as in `roles = ["writer"]`. Built-in roles may be customized, but can also be kept locked at its upstream [definition](./roles-and-capabilities.md#roles) by keeping `auto_update` enabled. This option resets the role to the built-in definition at every start. With `auto_update` enabled, the built-in roles will be kept up to date with future version of Cicada. The Terraform provider's [`cicada_builtin_role`](../integrations/terraform.md#roles) allows for easy customization of the built-in roles. Destroying the resource resets the role with `auto_update` enabled.

#### Custom roles

A custom role is a set of capabilities you choose. These can be used alongside the built-ins for complex access policies.

```hcl
resource "cicada_role" "release_manager" {
  name        = "release-manager" # must be unique among roles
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
  roles          = ["writer", cicada_role.release_manager.id] # use built-ins by name, custom roles by id
  environments   = [cicada_environment.prod.id]
  filesystems    = [cicada_filesystem.app.id]
  managed_groups = ["prod-servers"] # the devices device:command reaches
}
```

### Scopes

Most capabilities require also configuring the target resources to which they apply. These target resources are known as the **scope**. For a concrete example, say a client needs to be able to read the secrets of 2 environments, `app1` and `app2`. In this case, the _capability_ is [`secret:read`](./roles-and-capabilities.md#secrets), while the _scope_ is the environments `app1` and `app2`.

Note that a role may hold capabilities whose kind the policy does not scope. Those capabilities grant nothing. The `reader` role on a policy with `environments` alone grants `secret:read`, but no `file:read`.

| Scope             | Required by                                                                                                                                                                                                                                                                                                      |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `environments`    | The [`secret:`](./roles-and-capabilities.md#secrets), [`environment:`](./roles-and-capabilities.md#environments), [`mapping:`](./roles-and-capabilities.md#secret-mappings), and [`checkpoint:`](./roles-and-capabilities.md#checkpoints) capabilities. Accepts [subtree entries](#environment-subtree-entries). |
| `filesystems`     | The [`file:`](./roles-and-capabilities.md#files), [`filesystem:`](./roles-and-capabilities.md#filesystems), and [`checkpoint:`](./roles-and-capabilities.md#checkpoints) capabilities. Accepts [path entries](#filesystem-path-entries).                                                                         |
| `encryption_keys` | The [`encryption_key:`](./roles-and-capabilities.md#encryption-keys) capabilities.                                                                                                                                                                                                                               |
| `providers`       | The [`provider:`](./roles-and-capabilities.md#providers) capabilities.                                                                                                                                                                                                                                           |
| `managed_groups`  | The [`device:`](./roles-and-capabilities.md#devices), [`onboarding_key:`](./roles-and-capabilities.md#onboarding-keys), [`user:`](./roles-and-capabilities.md#users), and [`policy:`](./roles-and-capabilities.md#policies) capabilities.                                                                        |

#### Global capabilities

A few capabilities don't have any scope, but rather grant access to a particular ability or API.

- The create capabilities: `environment:create`, `filesystem:create`, `encryption_key:create`, and `provider:create`.
- The [`role:`](./roles-and-capabilities.md#role-capabilities) capabilities

Additionally, some capabilities are global, but grant access which is still be bounded by other policies. Eg. `search:read` grants the search API, but it only returns results for resources which the client additionally has `:list` access to. These are:

- The dashboard and archive capabilities: [`search:read`, `count:read`, `health:read`, and `archive:list`](./roles-and-capabilities.md#search-dashboard-and-archive).
- Audit log access: [`log:read`](./roles-and-capabilities.md#audit-log)

#### Environment subtree entries

A subtree entry is an environment id followed by `/*`. It applies every capability the policy grants, writes included, to every environment below that environment, at any depth. The entry does not cover the environment itself, list its id as well to cover both.

```hcl
resource "cicada_policy" "app_team" {
  name   = "app-team"
  groups = ["app-team"]
  roles  = ["writer"]
  # app and every environment below it, current and future
  environments = [cicada_environment.app.id, "${cicada_environment.app.id}/*"]
}
```

Here `app` stands for the id of `app`:

| `environments`   | Covers                        |
| ---------------- | ----------------------------- |
| `[app]`          | `app` alone                   |
| `["app/*"]`      | Everything below `app`        |
| `[app, "app/*"]` | `app` and everything below it |

#### Filesystem path entries

A path entry is a filesystem id followed by a `/<path>` inside the filesystem. The policy then grants that folder or a file alone. With `/*` appended it covers everything below the folder at the path, at any depth. Like [subtree entries](#environment-subtree-entries), a `folder/*` entry does not scope the folder itself.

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
  # everything below certs, not the folder itself
  filesystems = ["${cicada_filesystem.tls.id}/certs/*"]
}
```

Here `tls` stands for the id of the filesystem `tls`:

| `filesystems`                  | Covers                                          |
| ------------------------------ | ----------------------------------------------- |
| `[tls]`                        | The whole filesystem                            |
| `["tls/certs/*"]`              | Everything below the folder `certs`             |
| `["tls/certs"]`                | The folder `certs` itself, but not its contents |
| `["tls/certs", "tls/certs/*"]` | The folder and everything below it              |
| `["tls/certs/ca.pem"]`         | A single file                                   |

#### Identity scope

The [`device:`](./roles-and-capabilities.md#devices), [`onboarding_key:`](./roles-and-capabilities.md#onboarding-keys), [`user:`](./roles-and-capabilities.md#users), and [`policy:`](./roles-and-capabilities.md#policies) capabilities are scoped by `managed_groups`. A user, device, onboarding key, or policy is in scope when all of its groups fall within the managed groups. The wildcard `managed_groups = ["*"]` can be used to put them all in scope, even ones with no groups. Admin users are never in scope, since acting on another admin is an [admin-only capability](#admin-only-capabilities). The one exception is `user:list` will give the usernames of admin users so auditors can identify them in the audit log.

| `managed_groups`              | Target's groups                          | In scope |
| ----------------------------- | ---------------------------------------- | -------- |
| `["prod-servers"]`            | `["prod-servers"]`                       | Yes      |
| `["prod-servers"]`            | `[]`                                     | No       |
| `["prod-servers"]`            | `["prod-servers", "billing"]`            | No       |
| `["prod-servers", "billing"]` | `["prod-servers", "billing"]`            | Yes      |
| `["prod-servers", "billing"]` | `["billing"]`                            | Yes      |
| `["prod-servers", "billing"]` | `["prod-servers", "ops"]`                | No       |
| `["*"]`                       | All targets, unless the user is an admin | Yes      |

#### Group prefix entries

A prefix entry is a group name followed by `/*`, such as `payments/*`. It puts every group named `payments/...` in scope, at any depth, current and future. Like a [subtree entry](#environment-subtree-entries), it does not cover the group `payments` itself. A team then gets a namespace of groups to go with its namespace of environments, and team leads can create more groups below it without an admin.

| `managed_groups`             | Target's groups               | In scope |
| ---------------------------- | ----------------------------- | -------- |
| `["payments/*"]`             | `["payments/editors"]`        | Yes      |
| `["payments/*"]`             | `["payments/eu/editors"]`     | Yes      |
| `["payments/*"]`             | `["payments"]`                | No       |
| `["payments/*"]`             | `["payments-leads"]`          | No       |
| `["payments", "payments/*"]` | `["payments", "payments/eu"]` | Yes      |

#### Assigning groups

`user:assign` is scoped a bit differently to enable [cross-team user management](#team-leads). When granted on a policy, the `managed_groups` instead are interpreted as **the groups a client may add and remove from _any_ non-admin user**. For example, a client granted `user:assign` with `managed_groups = ["billing"]` then controls which users are _in_ the `billing` group. Nothing else about users is in reach without other capabilities.

:::note
The client still cannot add a group which grants more access than that client holds, by the [subset rule](#delegation).
:::

### Attach

Referencing a resource from another one requires the `attach` capability. Clients must hold:

- `encryption_key:attach` on a particular key's scope to use it with other resources (environments, filesystems).
- `provider:attach` on a provider's scope to use it with secret mappings, filesystem sources, or with external keys.
- `environment:attach` on an environment's scope to create or move a child under it.

:::warning
Grant the `provider:attach` and `environment:attach` capabilities with care. A provider supplies its contents to any clients which can read the resource it is attached to. A child environment serves its parent's secret values to the child's readers. The `:attach` capability is usually comparable to direct access to the provider or environment itself.
:::

### Delegation

[`user:`](./roles-and-capabilities.md#users) and [`policy:`](./roles-and-capabilities.md#policies) capabilities let a team lead manage a subset of Cicada for other users. Cicada keeps that delegation safe by not allowing the team lead to grant more access than they themselves have. For instance, a client trying to assign groups to a user will check what those groups grant, and deny the assignment if that client does not hold the grants themselves. This is called the **subset rule**.

### Naming

While [implied access](#implied-access) is on, a name can grant access. Any name may match a group, including ones created later on. To prevent this from being exploited for unintended access, Cicada checks new names wherever they could grant something the caller lacks.

- Renaming an environment requires each capability that implied access gives (the `reader` role) on each environment that gets a new path. Likewise, renaming a filesystem requires the same capabilities on the filesystem.
- Moving an environment also requires the capabilities of the `reader` role. Additionally, moving an environment requires `secret:read` on the moved environments _and_ on the new parent whether implied access is on or off.
- Restoring an environment or a filesystem follows the same rule. A group could have taken the name while the resource was archived.

:::warning
A client with `:create` or `:rename` can name an environment or filesystem after a group that does not exist yet. Whoever holds that group later on may read the contents, which can lead to unintended access. Take these steps to prevent this from happening:

- Keep the names of groups and resources apart by convention, such as a prefix per team.
- Grant `:create` and `:rename` only to trusted clients.
- Consider [`disable_implied_group_access = true`](../setup/advanced.mdx#implied-group-access) to remove any risk in more complex permissioning situations. Implied access is solely for convenience and the same results can be accomplished more verbosely with policies.
  :::

### The base policy

New installs are initialized with a single policy named `base` with `roles = ["base"]` and `groups = ["*"]`, which grants every user the `base` role. This role includes the global dashboard capabilities [`search:read`, `count:read`, `health:read`, and `archive:list`](./roles-and-capabilities.md#search-dashboard-and-archive).

- All of these APIs are scoped by the user's resource grants, so users with the base policy and nothing else can _call_ the APIs, but they always return nothing. Once the user is granted more access, these APIs will return information scoped to the user's access grants.
- The `base` role is a [built-in role](#built-in-roles), listed in [Roles and Capabilities](./roles-and-capabilities.md#roles). Editing the `base` role changes what the `base` policy grants as well.
- If the policy is deleted, it stays deleted. Cicada only creates the base policy on new installs.
- `skip_base_policy_creation = true` skips creating the policy, see [Advanced Setup](../setup/advanced.mdx#base-policy).

:::info
Without a base policy, even users with other grants cannot search or read the dashboard, unless the dashboard capabilities are granted elsewhere.
:::

## Users

User sign-on supports **username/password** and **OAuth (GitHub, Google, and generic OIDC)**, with optional passkey and TOTP two-factor. All of this is covered in [Authentication](../setup/authentication.mdx).

### User flags

Two flags control user access, `enabled` and `admin`. Users are not allowed to change these flags on themselves.

| Flag      | Grants                                                                                                                                     | Who sets it                                                                                                                                          |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled` | Log in and API access. When a user is disabled, any open sessions stop working. Every API key is refused with `403` _User is not enabled_. | A client holding `user:update` over the user's groups, or an admin. New users start disabled until enabled, unless `enable_new_users = true` is set. |
| `admin`   | Every [capability](#capabilities) on all [scopes](#scopes), plus the [admin-only capabilities](#admin-only-capabilities).                  | Only another `admin`. The [first user](#the-first-user) is given admin when created.                                                                 |

### The first user

The first user to sign up becomes an enabled admin. Cicada can also [create that user from the config](../setup/index.mdx#first-login).

### Signing keys and API keys

Signing keys and API keys let tools and scripts act as a user. Both carry the full permissions of their user. A [signing key](../integrations/api.md#signing-keys) signs each request with a private key to authenticate, while the private key itself is never directly transmitted or exposed. An [API key](../integrations/api.md#authentication) sends its secret with every request, but can also mint [short-lived API tokens](../integrations/api.md#short-lived-api-tokens) to limit direct secret exposure. The [API docs](../integrations/api.md#signing-keys) compare the two.

- A user may only create their own keys from the profile page. Creating one requires a recent login.
- A key can be disabled, given an expiry, and restricted by [source IP whitelist](#source-ip-whitelists).
- A request authenticated with keys which asks to create another signing or API key will be rejected.
- A disabled user's keys are always refused.
- A workload user is not allowed to hold any keys.

#### Managing keys

Keys are self-service. A user may always manage **their own keys** from the profile page. Additionally, any client holding `user:credential` may also manage the keys of non-admin users in its [managed groups](#identity-scope). Admins can manage every key. Whoever manages a key can disable, re-enable, delete, rename, or restrict it. Only an admin can manage another admin's keys.

### Workload users

Platform workloads can act as users too, without a stored credential. With [workload identity](../setup/authentication.mdx#trusted-issuers), a CI job or Kubernetes service account exchanges an injected platform token for a short-lived Cicada token, and then may authenticate as the user of the matched rule. A workload user may never be an admin. See [Trusted issuers](../setup/authentication.mdx#trusted-issuers).

:::note
This is specifically to authenticate as a user through workload identity. While somewhat similar to Device authentication flows, workload users can be granted a higher level of access than devices, making this method suitable for Terraform in CI.
:::

## Source IP whitelists

Users, devices, API keys, signing keys, and onboarding keys each carry a `cidr_whitelist`. It lists the CIDR ranges (`10.0.0.0/8`, `fd00::/8`) or bare IPs where their associated requests are accepted from. An empty list (the default) allows every IP.

The checks are additive. A request with an API key or signing key must satisfy both the key's list and the owning user's.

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
  # Restrict IPs where devices may onboard from.
  # Onboarded devices will inherit this whitelist by default.
  cidr_whitelist = ["192.0.2.0/24"]
}
```

:::info
See [Client IP and trusted proxies](../setup/advanced.mdx#client-ip-and-trusted-proxies) to ensure IP whitelists cannot be bypassed.
:::

## Admins

An admin holds every capability on all scopes, as well as the admin-only capabilities below. The [first user to sign up](../setup/index.mdx#first-login) is made an admin.

### Admin-only capabilities

- **Setting or clearing the `admin` flag** on another user.
- **Acting on another admin.** That covers any edit or delete, `enabled` included, plus ending the admin's sessions.
- **Managing [login providers and trusted issuers](../setup/authentication.mdx#external-login)**.
- **Managing the signing keys and API keys** of other admins. See [Managing keys](#managing-keys).
- **Choosing, unsetting, or archiving the [app key](../encryption.md#app-secrets)**.
- **Managing any part of the [app key](../encryption.md#app-secrets) loading chain**, if the app key is using an [external provider](../encryption.md#external-keys).
- Any configuration naming [custom paths on the Cicada host](#paths-on-the-cicada-host).
- Managing the supporter key.

These rules protect admin capabilities:

- **Login providers and trusted issuers cannot create admins.** The groups they assign grant access like any other group. See [OIDC group mapping](../setup/authentication.mdx#oidc-group-mapping) and [Workload users](#workload-users).
- **Non-admins with identity capabilities still cannot manage admins.** See [Identity scope](#identity-scope).

### The `manager` role

To delegate admin-level access and capabilities on Cicada resources without the admin flag, grant the `manager` role through a policy. Users granted this example `managers` policy (shown below) manage everything in Cicada, including non-admin users and their policies, besides the [admin-only capabilities](#admin-only-capabilities). Note that the policy still needs to name scopes, in this case using `*` to cover everything.

```hcl
resource "cicada_policy" "managers" {
  name            = "managers"
  groups          = ["managers"]
  roles           = ["manager"] # every capability (besides admin-only ones)
  environments    = ["*"]
  filesystems     = ["*"]
  encryption_keys = ["*"]
  providers       = ["*"]
  managed_groups  = ["*"] # every user without admin, device, onboarding key and policy
}
```

:::info
The [identity capabilities](./roles-and-capabilities.md#users) on the `manager` role are scoped by `managed_groups`. With `["*"]` they reach every user without admin, every device and onboarding key, and every policy. See [Identity scope](#identity-scope).
:::

### Paths on the Cicada host

Some fields point Cicada Core to absolute paths on its own disk. Setting or changing one requires an **admin** for both creates and updates. The reason is that whoever sets both the path and the endpoint can make Cicada read any file on the host and send it to a server of their choice. That may include the JWT secret, which is enough to forge an admin's session and break out of the access control system. The admin path rule keeps this power only with admins, who hold every capability anyway. A [Terraform workspace](../integrations/terraform.md) managing these sensitive fields requires an admin credential and should be highly protected.

| Field                                                                    | Resource                                                             |
| ------------------------------------------------------------------------ | -------------------------------------------------------------------- |
| `path`, when absolute                                                    | A Disk [encryption key](../encryption.md#disk-keys)                  |
| `token_path`                                                             | A [provider](../providers.md#credentials)                            |
| `certificate_path` / `certificate_key_path`                              | An [OVH KMS provider](../providers.md#ovh-kms)                       |
| `jwt_path`                                                               | A Vault, Barbican, or Cicada [provider](../providers.md#credentials) |
| `endpoint` that is not an `https://` URL (a local path, a `file://` URL) | A [git provider](../providers.md#git)                                |

```hcl
resource "cicada_provider" "vault" {
  name       = "vault"
  kind       = "Vault"
  endpoint   = "https://vault.example.com"
  token_path = "/var/lib/cicada/vault-token" # Sets absolute path on the Cicada host. Admin only.
}
```

:::note
Non-admins holding `encryption_key:create` and `encryption_key:update` may set a relative path for `Disk` type encryption keys, which names a file strictly inside Cicada's key directory.
:::

## Separating duties

Say an organization runs staging and production environments for an application. Developers build in staging while operators run production, and only the production servers ever read production values in full. The environment tree and policies split those duties clearly.

```hcl
# Staging and prod inherit the shared config in the shop environment.
resource "cicada_environment" "shop" {
  name = "shop"
}
resource "cicada_environment" "shop_staging" {
  name   = "staging"
  parent = cicada_environment.shop.id
}
resource "cicada_environment" "shop_prod" {
  name   = "prod"
  parent = cicada_environment.shop.id
}

# Developers write staging. They hold nothing on prod.
resource "cicada_policy" "shop_developers" {
  name         = "shop-developers"
  groups       = ["shop-developers"]
  roles        = ["writer"]
  environments = [cicada_environment.shop_staging.id]
}

# Production servers read prod.
resource "cicada_policy" "shop_prod_servers" {
  name         = "shop-prod-servers"
  groups       = ["shop-prod-servers"]
  roles        = ["reader"]
  environments = [cicada_environment.shop_prod.id]
}
resource "cicada_onboarding_key" "shop_prod_servers" {
  name   = "shop-prod-servers"
  groups = ["shop-prod-servers"]
}

# Operators rotate prod secrets and manage the device fleet.
resource "cicada_policy" "shop_operators" {
  name           = "shop-operators"
  groups         = ["shop-operators"]
  roles          = ["reader", "device-manager"]
  capabilities   = ["secret:update"] # only rotate, never add or remove
  environments   = [cicada_environment.shop_prod.id]
  managed_groups = ["shop-prod-servers"]
}

# The release pipeline can create and set prod secrets without reading any.
resource "cicada_policy" "shop_release" {
  name         = "shop-release"
  groups       = ["shop-release"]
  capabilities = ["secret:create", "secret:update"]
  environments = [cicada_environment.shop_prod.id]
}

# Auditors see every name, grant, and audit record, but no secret values.
resource "cicada_policy" "auditors" {
  name            = "auditors"
  groups          = ["auditors"]
  roles           = ["auditor"]
  environments    = ["*"]
  filesystems     = ["*"]
  encryption_keys = ["*"]
  providers       = ["*"]
  managed_groups  = ["*"]
}
```

- Operators may hand out `shop-prod-servers` because they hold everything the group grants, by the [subset rule](#delegation). A developer could not, as prod is outside their scope.
- The release pipeline's grant is _write only_. It can set values but can never read any back.
- Auditors read the audit log narrowed by the policy scope. With these wildcard scopes, everything is included.
- A second application repeats the same pattern with its own tree and groups: `blog`, `blog/prod`, `blog-developers`, `blog-prod-servers`. The two share nothing but the auditors.

### Team leads

A team lead can manage their own team's access. Give the lead a policy naming the team's groups in `managed_groups` along with the [`policy:` capabilities](./roles-and-capabilities.md#policies). A [group prefix entry](#group-prefix-entries) hands the lead every group below `payments/` to manage, and likewise an [environment subtree entry](#environment-subtree-entries) grants every environment below `payments/`. The lead then creates environments, groups, and policies for the team, and adds members, all without requiring an admin to step in. The result is a scalable access control model capable of supporting arbitrarily many teams and users through delegation.

```hcl
# This policy is created by a `manager` or admin and granted to the team lead
resource "cicada_policy" "payments_lead" {
  name   = "payments-lead"
  groups = ["payments-leads"]
  roles  = ["writer"]
  capabilities = [
    "environment:create",
    "environment:attach", # create environments below payments
    "user:assign",        # add and remove the team's groups on any user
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
  # the group payments and every group below payments/, current and future
  managed_groups = ["payments", "payments/*"]
}

# The below policies are created / managed by the team lead themselves
resource "cicada_policy" "payments_readers" {
  name   = "payments-readers"
  groups = ["payments"]
  roles  = ["reader"]
  environments = [
    cicada_environment.payments.id,
    "${cicada_environment.payments.id}/*",
  ]
}
resource "cicada_policy" "payments_editors" {
  name   = "payments-editors"
  groups = ["payments/editors"]
  roles  = ["editor"]
  environments = [
    cicada_environment.payments.id,
    "${cicada_environment.payments.id}/*",
  ]
}
```

- Each policy grants a subset of the lead's own access, by the [subset rule](#delegation). Granting `editor` on `payments` and `payments/*` works because the lead holds `writer`, which is a superset of `editor`.
- `environment:create` and `environment:attach` let the team lead create new environments below `payments`, such as `payments/staging`, and team members gain access through the existing policy.
- `user:assign` lets the lead add `payments`, `payments/editors`, or any other `payments/*` group to any user. Users can freely be added to multiple team's groups for simple cross-team permissioning, where each of the team leads controls the user's access only on their own team's resources.
- The team lead's own group `payments-leads` sits outside `payments/`, since this policy is not managed by the team lead but rather by a higher level [`manager`](#the-manager-role) or [admin](#admins).

### Single writer, many readers

One client may write a filesystem while many devices read it. This example has a single writer loading TLS certificates via DNS-01 challenge, which storing both certificates and DNS account credentials in the filesystem. The credentials are only for the writers, so a [path entry](#filesystem-path-entries) is used to grant readers only the certificates under `certs/*`. Proxy devices mount this folder on tmpfs and use [change hooks](../delivery/change-hooks.md#container-restart-or-signal-containers) to reload the reverse proxy when certificates change.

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

# The devices can only list / read 'certs/' (and everything below it).
resource "cicada_policy" "tls_readers" {
  name         = "tls-readers"
  groups       = ["tls-readers"]
  capabilities = ["file:read", "file:list", "filesystem:list"]
  filesystems  = ["${cicada_filesystem.tls.id}/certs/*"]
}

resource "cicada_onboarding_key" "tls_readers" {
  name   = "tls-readers"
  groups = ["tls-readers"]
}
```

```sh title="Periphery Environment"
CICADA_FILESYSTEMS="tls|remote=certs|local=certs" # mount the certs at /run/cicada/tls/certs
CICADA_HOOKS="tls|container=nginx|signal=HUP"     # nginx reloads its certificates
```
