# Access Control

Cicada has a granular access control model enabling admins to scope client access only to intended data and capabilities. The core premise is that **groups** grant access when given to **users** and **devices**. For basic permissioning, a environment or filesystem name can be used directly as a group for read access. This is called [implied access](#implied-access). More complex cases are covered with [**Policies**](#policies), which grant groups [capabilities](#capabilities), such as `secret:read` or `device:update`, over [scopes](#scopes). Scopes name [environments](../environments.md), [filesystems](../filesystems.md), [encryption keys](../encryption.md), [providers](../providers.md), and the other groups a policy manages (`managed_groups`). [Roles](#roles) bundle common sets of capabilities, making policies less repetitive and easier to write.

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

A **policy** grants its groups [capabilities](#capabilities) over [scopes](#scopes). It names the capabilities directly, or through [roles](#roles), which are named sets of them. Policies are additive. A client's [effective access](#inspecting-access) is the union of their [implied access](#implied-access) plus all enabled policies covering their groups. [Admins](#admins) bypass policies.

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

Policies grant a built-in role by its name, as in `roles = ["writer"]`. Built-in roles may be customized, but can also be kept locked at its upstream [definition](./roles-and-capabilities.md#roles) by keeping `auto_update` enabled. This option resets the role to the built-in definition at every start. With `auto_update` enabled, the built-in roles will be kept up to date with future version of Cicada. The Terraform provider's [`cicada_builtin_role`](../ecosystem/terraform.md#roles) allows for easy customization of the built-in roles. Destroying the resource resets the role with `auto_update` enabled.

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

The [`device:`](./roles-and-capabilities.md#devices), [`onboarding_key:`](./roles-and-capabilities.md#onboarding-keys), [`user:`](./roles-and-capabilities.md#users), and [`policy:`](./roles-and-capabilities.md#policies) capabilities are scoped by `managed_groups`. A user, device, onboarding key, or policy is in scope when all of its groups fall within the managed groups. The wildcard `managed_groups = ["*"]` can be used to put them all in scope, even ones with no groups.

| `managed_groups`   | Target's groups                          | In scope |
| ------------------ | ---------------------------------------- | -------- |
| `["prod-servers"]` | `["prod-servers"]`                       | Yes      |
| `["prod-servers"]` | `[]`                                     | No       |
| `["prod-servers"]` | `["prod-servers", "billing"]`            | No       |
| `["*"]`            | All targets, unless the user is an admin | Yes      |

:::note
Admin users are never in scope, since acting on another admin is an [admin-only power](#admin-only-capabilities).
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

[`user:`](./roles-and-capabilities.md#users) and [`policy:`](./roles-and-capabilities.md#users) capabilities let a team lead manage a subset of Cicada for other users. Core keeps that delegation safe by not allowing the team lead to grant more access than they themselves have. For instance, a client trying to assign groups to a user will check what those groups grant, and deny the assignment if that client does not hold the grants themselves.

### Naming

While [implied access](#implied-access) is on, a name can grant access. Any name may match a group, including ones created later on. To prevent this from being exploited for unintended access, Cicada checks new names wherever they could grant something the caller lacks.

- Renaming an environment requires `secret:read` on every environment whose path changes. Renaming a filesystem requires `file:read`.
- Moving an environment requires `secret:read` on the moved environments and on the new parent, with implied access on or off.
- Restoring an environment or a filesystem follows the same rule. A group could have taken the name while the resource was archived.

:::warning
A client with `:create` or `:rename` can name an environment or filesystem after a group that does not exist yet. Whoever holds that group later on may read the contents, which can lead to unintented access. Take these steps to prevent this from happening:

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

Signing keys and API keys let tools and scripts act as a user. Both carry the full permissions of their user. A [signing key](../ecosystem/api.md#signing-keys) signs each request with a private key to authenticate, while the private key itself is never directly transmitted or exposed. An [API key](../ecosystem/api.md#authentication) sends its secret with every request, but can also mint [short-lived API tokens](../ecosystem/api.md#short-lived-api-tokens) to limit direct secret exposure. The [API docs](../ecosystem/api.md#signing-keys) compare the two.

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
- **Setting and unsetting the [`kms` flag](../encryption.md#cicada-as-a-kms)** of an encryption key. Archiving or purging a key holding the flag is admin-only too.
- Any configuration naming [custom paths on the Core host](#paths-on-the-core-host).
- Managing the [supporter key](../ecosystem/api.md#supporter).

These rules protect admin capabilities:

- **Login providers and trusted issuers cannot create admins.** The groups they assign grant access like any other group. See [OIDC group mapping](../setup/authentication.mdx#oidc-group-mapping) and [Workload users](#workload-users).
- **Non-admins with identity capabilities still cannot manage admins.** See [Identity scope](#identity-scope).

### The `manager` role

To delegate admin-level access and capabilities on Cicada resources without the admin flag, grant the `manager` role through a policy. Users granted this example `managers` policy (shown below) manage everything in Cicada, including non-admin users and their policies, besides the [admin-only capabilities](#admin-only-capabilities). Note that the policy still needs to name scopes, in this case using `*` to cover everything.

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

:::info
The [identity capabilities](./roles-and-capabilities.md#users) on the `manager` role are scoped by `managed_groups`. With `["*"]` they reach every user without admin, every device and onboarding key, and every policy. See [Identity scope](#identity-scope).
:::

### Paths on the Core host

Some fields point Cicada Core to absolute paths on its own disk. Setting or changing one requires an **admin** for both create and update alike. The reason is that whoever sets both the path and the endpoint can make Cicada read any file and send it to a server of their choice. That may include the JWT secret, which is enough to forge an admin's session and break out of the access control system. The rule keeps that power only with admins, who hold every privilege anyway. A [Terraform workspace](../ecosystem/terraform.md) managing these sensitive fields requires an admin credential and should be highly protected.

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
  token_path = "/var/lib/cicada/vault-token" # Sets absolute path on the Core host. Admin only.
}
```

:::note
Non-admins holding `encryption_key:create` and `encryption_key:update` may set a relative path for `Disk` type encryption keys, which names a file strictly inside Core's key directory.
:::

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

Developers edit templates and manage dev secrets, reading what `app/dev` inherits from `app` along the way. They cannot touch `app/prod` values. Production devices, onboarded with a key carrying the `prod-servers` group, deliver fully resolved config but cannot modify anything. Operators rotate existing prod secrets. They also run the production fleet, managing only the devices and onboarding keys within `prod-servers`. Handing out that group passes the [subset rule](#delegation), since they read everything it grants. They read the templates but cannot edit them. The release pipeline adds and updates prod secrets but never reads a value.

With no group named `app/prod`, nobody outside `prod-servers`, `operators`, and admins can read a prod secret. With none named `app`, nobody is granted `app` itself, so its shared values are only ever read through the stages. A group of either name would read that environment through [implied access](#implied-access), and one named `app` the `app` filesystem too. Keep those names out of the groups, or set `disable_implied_group_access`.

### Team leads

A team lead can manage their own team's access. Give the lead a policy naming the team in `managed_groups`, with the policy capabilities. The lead then adds members to the team and writes the team's policies. A [subtree entry](#environment-subtree-entries) hands the team the environments the lead creates.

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

- The lead writes policies whose `groups` all fall within `payments`. See [Identity scope](#identity-scope).
- Each policy grants a subset of the lead's own access, by the [subset rule](#delegation). `editor` on `payments` and `payments/*` passes, since the lead holds `writer` there.
- `environment:create` and `environment:attach` let the lead create environments below `payments`, such as `payments/staging`. The team's subtree entry covers each new one at once. No policy needs an edit.
- `user-manager` lets the lead create users in `payments`, and manage the users whose groups all fall within it. See [Identity scope](#identity-scope).
- The lead's own policy names `payments-leads`, which is out of the lead's reach. So are other teams' policies. The lead cannot edit, disable, or delete them.
- `policy:read` is scoped like the writes. The lead lists and reads the policies for `payments` alone.

### Single writer, many readers

One team writes a filesystem, and many devices read one folder of it. A [path entry](#filesystem-path-entries) grants the folder alone. The devices mount the folder directly.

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
- A policy's page lists its members. These are the users and devices in the groups the policy names. A policy with `groups = ["*"]` lists every user and every device.
- `GetMyAccess` answers for the caller itself, without the grants behind each capability. It needs no capability.
- The [API docs](../ecosystem/api.md#inspecting-access) cover the requests and their refusals.

### Who may inspect access

Both reads need `policy:read` and the read of the principal. Each must reach the principal, within the caller's [managed groups](#identity-scope).

- A user requires `user:read` reaching it. The caller's own user needs neither capability.
- A device requires `device:read` reaching it.
- An admin user is an admin's to inspect, as a principal or as a target. Anyone else gets a `403`.
- `ExplainAccess` also needs the target in sight. An environment, filesystem, encryption key, or provider requires its `:list` capability. A user, device, or onboarding key requires its `:read` capability. A policy requires `policy:read` reaching it.
- The built-in `auditor` role holds all of these. Its policy needs `managed_groups` covering the principals, and the other scopes covering the targets.

### Effective access

`GetEffectiveAccess` lists every capability the principal holds, in catalog order. Each capability carries where it is held and its sources. A source is one grant of the capability.

| Source `kind` | The grant                                                                                                                          |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `Policy`      | A capability the policy names in its own `capabilities`. `policy` and `policy_name` name the policy                                |
| `Role`        | A role the policy grants. `role` is a built-in role's name or a custom role's id, as the policy writes it. `role_name` is its name |
| `Implied`     | [Implied access](#implied-access) through the name of one of the principal's groups                                                |

- `all` is `true` for a capability held on everything of its kind. Otherwise `ids` lists where it is held, and `names` gives their names in the same order. An environment's name is its path. An identity capability lists its managed groups in both.
- `subtrees` lists the environments of the [subtree entries](#environment-subtree-entries) granting the capability, and `subtree_names` their paths. `ids` lists every environment those entries cover now.
- `paths` lists the [path entries](#filesystem-path-entries) granting the capability, as the policies write them. `path_names` names each by the filesystem's name followed by the path, as in `tls/certs/*`. `ids` lists no filesystem through them.
- `all_kinds` names a container kind a checkpoint capability is held on whole, `Environment` or `Filesystem`, while `all` is `false`. Its `ids` then list the containers of the other kind.
- A global capability reads `all: true` when held.
- An admin reads `admin: true`. It holds every capability on everything, and no capability is listed.
- A disabled principal is listed with what its grants give once it is enabled. Its `enabled` is `false`, and Core refuses its requests meanwhile.
- `groups` holds the principal's groups. `implied_access` says whether implied access applies to the principal's kind, by the Core config.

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
- A grant through a [subtree entry](#environment-subtree-entries) names the entry. Its source lists the entry's environment in `subtrees`, and that environment's path in `subtree_names`.
- A grant through a [path entry](#filesystem-path-entries) names the entry in `paths` and `path_names`. A filesystem target asks for the filesystem whole, so a path entry inside it shows under `elsewhere`. Explain the capability on the file or folder instead, with a `Node` target: the entry covering it shows under `matched`.
- An identity capability accepts the user, device, or onboarding key it would act on. `matched` holds the grants covering any of the target's groups. `outside_groups` names the target's groups that no grant's managed groups cover. The capability reaches the target only when none is outside. See [Identity scope](#identity-scope).
- A policy capability accepts the policy it would act on, as `{ "type": "Policy", "id": "<id or name>" }`. Its groups count like a principal's. `outside_groups` names the policy's groups that no grant's managed groups cover. See [Identity scope](#identity-scope).
- An admin principal reads `admin: true`. It holds every capability on every target.
