# Access Control

Cicada has a granular access control model, enabling admins to scope client access only to intended data and capabilities. The core premise is that **groups** grant access when given to **users** and **devices**. For basic permissioning, a environment or filesystem name can be used directly as a group for read access. This is called [implied access](#implied-access). More complex cases are covered with [**Policies**](#policies), which grant groups [capabilities](#capabilities), such as `secret:read` or `device:update`, over [scopes](#scopes). Scopes name [environments](../environments.md), [filesystems](../filesystems.md), [encryption keys](../encryption.md), [providers](../providers.md), and the other groups a policy manages (`managed_groups`). [Roles](#roles) bundle common sets of capabilities, making policies less repetitive and easier to write.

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

A capability names one action on one kind of resource, as `resource:verb`. They are granted independently. For example, `secret:update` on an environment allows updating its secrets, while listing them requires `secret:list`, reading their values `secret:read`, and reading the environment metadata `environment:list`.

Note that a policy can grant write without read. The `release-ci` policy above holds `secret:create` and `secret:update` alone, so the CI client may set values but not read any back, nor list the names.

See the [full capability list here](./roles-and-capabilities.md#capabilities).

#### Renames and moves

Renaming or moving some resources can break dependent devices, so access is gated behind specific `:rename` and `:move` capabilities.

| Verb      | Changes                         | Exists on                                                      |
| --------- | ------------------------------- | -------------------------------------------------------------- |
| `:rename` | The name                        | Environments, filesystems, secrets, files, and encryption keys |
| `:move`   | An attached parent or container | Environments, secrets, files, and secret mappings              |
| `:update` | Any remaining fields            | Every entity                                                   |

- An environment's path also changes with its parent's name, so a rename or a move to a parent environment requires `environment:rename` or `environment:move` on all its child environments as well.
- An environment move additionally requires `secret:read` on the moved environment and every child moved along with it. They land below the new parent, where the holders of a [subtree entry](#environment-subtree-entries) read everything. Moves require `secret:read` on the new parent as well, since the moved environments' readers inherit its secrets.
- A file's path changes with its name or its parent. The paths of everything inside a folder change with it. A rename / move therefore requires `file:rename` / `file:move` and `file:read` on the node and on everything below it, as well as `file:create` to cover creating the new path it lands at.
- While [implied access](#implied-access) is on, the [naming rule](#naming) applies on top.
- Other resource's names are non-functional, no more than simple labels, so do not need this additional protection. Providers, secret mappings, checkpoints, policies, roles, users, devices, and onboarding keys can be renamed with the `:update` capability.

#### Devices

- A device may only hold the `secret:` and `file:` capabilities, plus `filesystem:list`. Any other capabilities only apply to user clients.
- Mounting a filesystem requires `filesystem:list`, `file:list`, and `file:read` on it. Mounting an environment requires `secret:read`. The `reader` role and [implied access](#implied-access) grant all of these.

### Roles

A role is a named set of capabilities. Cicada ships built-in roles such as `reader`, `writer`, and `manager`. [Roles and Capabilities](./roles-and-capabilities.md#roles) lists each one with its capabilities. [Custom roles](#custom-roles) can also be created to hold specific sets of capabilities. Both built-in and custom roles can be managed in the UI or with Terraform, with clients requiring [`role:` capabilities](./roles-and-capabilities.md#role-capabilities).

#### Built-in roles

Policies grant a built-in role by its name, as in `roles = ["writer"]`. Built-in roles may be customized, but can also be kept locked at its upstream [definition](./roles-and-capabilities.md#roles) by keeping `auto_update` enabled. This option resets the role to the built-in definition at every start. With `auto_update` enabled, the built-in roles will be kept up to date with future version of Cicada. The Terraform provider's [`cicada_builtin_role`](../ecosystem/terraform.md#roles) allows for easy customization of the built-in roles. Destroying the resource resets the role with `auto_update` enabled.

#### Custom roles

A custom role is a set of capabilities you choose. These can be used along the built-ins for complex access policies.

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

Most capabilities require target resources to which they apply. These target resources are known as the **scope**. For a concrete example, say a client needs to be able to read the secrets of 2 environments, `app1` and `app2`. In this case, the _capability_ is [`secret:read`](./roles-and-capabilities.md#secrets), while the _scope_ is the environments `app1` and `app2`.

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

The below capabilities grant access which is still be bounded by other policies, ie. `search:read` grants the search API, but it only returns results for resources which the client additionally has `:list` access to.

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

| `environments`   | Covers                                |
| ---------------- | ------------------------------------- |
| `[app]`          | `app` alone                           |
| `["app/*"]`      | Everything below `app`|
| `[app, "app/*"]` | `app` and everything below it         |
| `["*"]`          | Every environment                     |

#### Filesystem path entries

A path entry is a filesystem id followed by a `/<path>` inside the filesystem. The policy then grants that folder or a file alone. With `/*` appended it covers everything below the folder at the path, at any depth. Like [subtree entries](#environment-subtree-entries), the folder entry does not cover the folder itself. List both to cover the folder and its contents.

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

Here `tls` stands for the id of the filesystem `tls`:

| `filesystems`                  | Covers                                                                                                                                         |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `[tls]`                        | The whole filesystem                                                                                                                           |
| `["tls/certs/*"]`              | Everything below the folder `certs`, now and later                                                                                             |
| `["tls/certs"]`                | The folder `certs` itself. Its modes and settings, not its contents. Its name changes everything below it, so a rename requires a folder entry |
| `["tls/certs", "tls/certs/*"]` | The folder and everything below it                                                                                                             |
| `["tls/certs/ca.pem"]`         | That file                                                                                                                                      |
| `["*"]`                        | Every filesystem                                                                                                                               |

- **Every file capability.** The entry applies to the `file:` capabilities, and to the checkpoint capabilities on the files it covers. The `filesystem:` capabilities stay per whole filesystem.
- **The way down.** `filesystem:list` on the entry lists the filesystem, and `file:list` on it shows the folders on the way down to the entry. `ListNodes` on an ancestor shows the folder leading to the entry and nothing else there. A folder nothing is held at or below is refused with `403`. `GetFilesystemFiles` returns the covered files alone. Search, the counts, and the archive listings show the covered nodes.
- **Held by path.** The filesystem is held by id and the path by its text. The path need not exist when the policy is written. A folder a later sync creates at the path is covered at once. A folder renamed or moved away leaves the entry, and a folder placed at the path takes it. A filesystem rename changes nothing.
- **Archives.** A folder entry covers the archived nodes below it. A restore shows one to the entry's holders again. It requires `file:restore` on the node by the path it comes back to.
- **Renames, moves, and copies.** A node landing at a covered path is handed to the entry's holders. Every rename, move, and copy therefore requires `file:read` on what it changes and `file:create` covering where it lands, see [Renames and moves](#renames-and-moves). Taking a path someone holds hands them only what the taker puts there.
- **Grammar.** `"*"` still stands alone. `"<id>/*"` is refused, write the id. A trailing slash, an empty, `.`, `..`, or `*` component, a path on another scope, and an unknown filesystem id are refused with `400`. `*` is only the trailing "everything below" and never a wildcard elsewhere, so `tls/a*/b` names the folder `a*`. No file or folder may be named `*`.
- **Implied access stays by filesystem.** A group named `tls` reads the whole filesystem `tls`.
- **Devices.** A device holding a folder mounts the whole filesystem and sees the way down and the folder's contents, nothing else. It can also mount the folder directly with `remote=`, see [Single writer, many readers](#single-writer-many-readers). Events stay per filesystem.
- **Delegation.** Granting a path entry requires holding the capability on the filesystem, on the same entry, or on a folder entry above it, see [Subset](#subset).

#### Identity scope

The [`device:`](./roles-and-capabilities.md#devices), [`onboarding_key:`](./roles-and-capabilities.md#onboarding-keys), and [`user:`](./roles-and-capabilities.md#users) capabilities reach a principal only inside the caller's `managed_groups`.

- A principal is inside when all of its groups fall within the managed groups. This must hold before and after the change.
- A principal without groups is inside only `managed_groups = ["*"]`. Managing some groups never reaches the principals outside every group.
- Admin users are never reached. Acting on an admin is an [admin-only power](#admin-only-capabilities).
- Creating a user, device, or onboarding key needs its groups within the managed groups. Creating one without groups needs `["*"]`.
- `user:list` only shows names and avatars. Reading a user's record requires `user:read` on it. `device:list` and `onboarding_key:list` show the records without their keys.
- No user, device, or onboarding key is given the group `*`, which gets `400`. On a policy, `*` stands for everyone.

| Caller's `managed_groups` | Target's groups               | Reached |
| ------------------------- | ----------------------------- | ------- |
| `["prod-servers"]`        | `["prod-servers"]`            | Yes     |
| `["prod-servers"]`        | `[]`                          | No      |
| `["prod-servers"]`        | `["prod-servers", "billing"]` | No      |
| `["*"]`                   | Any, unless the user is admin | Yes     |

#### Policy scope

The `policy:` capabilities apply to the `managed_groups` scope, like the identity capabilities. A group has two sides, its members and its policies, and `managed_groups` reaches both. A policy capability reaches a policy whose `groups` all fall within the caller's managed groups. A team lead managing `payments` reads and writes the policies for `payments` alone. See [Team leads](#team-leads).

- An update checks the policy's groups before and after the change.
- A policy for everyone (`groups = ["*"]`) or without groups is reached only by `managed_groups = ["*"]`.
- The [subset rule](#subset) applies on top. The writer grants nothing it lacks.
- A write on a policy out of reach is refused with `403`. A lead cannot edit, disable, or delete another team's policy.
- `BatchDeletePolicies` skips the policies out of reach. It answers `403` when the caller holds `policy:delete` nowhere.
- `policy:read` reaches policies the same way. A lead lists and reads the policies of its managed groups alone. Reading another team's policy is refused with `403`.
- The role capabilities are global too. A role is shared by every policy granting it, so editing one is a job for those managing access across every team.
- A role edit also needs `policy:update` reaching every policy granting the role. A lead edits a role only while every policy granting it is the lead's team's.

| Caller's `managed_groups` | Policy's `groups`         | Reached |
| ------------------------- | ------------------------- | ------- |
| `["payments"]`            | `["payments"]`            | Yes     |
| `["payments"]`            | `["payments", "billing"]` | No      |
| `["payments"]`            | `["*"]`, or none          | No      |
| `["*"]`                   | Any                       | Yes     |

A policy granting a policy capability needs a `managed_groups` scope for it.

- A policy listing one in `capabilities` without a `managed_groups` scope is refused with `400`, like any capability without its scope.
- The `manager` role holds all four. Its policy needs `managed_groups = ["*"]` to reach every policy. Without a `managed_groups` scope, the role's policy capabilities reach nothing.

### Delegation

Policies let a client manage part of Cicada for others. Core keeps that delegation safe with the rules below. It checks them on the request, and again on the locked rows as it writes. A refusal is a `403` naming what is missing.

#### Subset

A policy or role write never grants more than the caller holds.

- Creating a policy checks the whole policy.
- Updating a policy checks what the update adds.
- Adding groups to a policy, or enabling it, checks the whole policy. The new members receive all of it.
- Assigning groups to a user, device, or onboarding key checks what the added groups grant, implied access included. Grants on archived resources count too, since a restore brings them back.
- Handing over a principal's credential checks what all of its groups grant, not only the added ones. The new holder acts with everything the groups grant. These requests are new `public_keys` on a device (`UpdateDevice`), a recovery key (`CreateRecoveryKey`), and a new `public_key` or rule binding of an onboarding key (`UpdateOnboardingKey`).
- Updating or resetting a role checks what the change adds to each policy granting the role, on that policy's scopes. It also needs `policy:update` reaching each of those policies, see [Policy scope](#policy-scope).
- Creating a role checks nothing, since no policy grants a new role yet.

A [subtree entry](#environment-subtree-entries) counts as a grant of its own.

- Granting `app/*` requires holding the capability over `app/*`, over a subtree entry above it, or over every environment.
- Grants on every current child of `app` do not cover `app/*`. The entry also grants the children created later.
- A held `app/*` covers a grant on any environment below `app`, archived ones included. That goes for an id and for a subtree entry.
- Policy updates, role edits, and group assignments follow the same coverage. An update checks a subtree entry it adds. Removing one adds nothing.

A [path entry](#filesystem-path-entries) counts as a grant of its own too.

- Granting `tls/certs/web/*` or `tls/certs/web` requires holding the capability on the filesystem `tls`, on the same entry, or on a folder entry above it, such as `tls/certs/*`.
- Explicit entries on every current child of a folder do not cover the folder's entry. The folder entry also grants the nodes created later.
- A held folder entry covers a grant on any node below its folder, archived ones included. That goes for a node entry and for a folder entry.
- Policy updates, role edits, and group assignments follow the same coverage.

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
- `environment:attach` does not imply `secret:read`. The built-in `environment-manager` role holds the first alone. `data-manager` holds both.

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

| Request                 | Always                                                                       | While implied access is on                            |
| ----------------------- | ---------------------------------------------------------------------------- | ----------------------------------------------------- |
| Renaming an environment | `environment:rename` on every environment whose path changes                 | `secret:read` on every environment whose path changes |
| Moving an environment   | `environment:move` and `secret:read` on every environment whose path changes | Nothing more                                          |
| Renaming a filesystem   | `filesystem:rename` on it                                                    | `file:read` on it                                     |

- The environments whose path changes are the environment and its descendants.
- A move requires `secret:read` on the environments it moves, with implied access on or off. It can place them below a [subtree entry](#environment-subtree-entries). The entry's holders then read them. Every move requires the read, so the rule reveals nothing about where subtree entries exist.
- A move also requires `environment:attach` and `secret:read` on the new parent, with implied access on or off. See [Attach](#attach).

A restore gives a name back. A group could have taken that name while the resource was archived. A restore therefore follows the same rule.

- Restoring an environment needs `secret:read` on it.
- Restoring a filesystem needs `file:read` on it.
- A single restore refused this way answers `403`. A batch restore skips those ids, like the ids without the restore capability.
- A restore also shows an environment to the holders of the [subtree entries](#environment-subtree-entries) above it again. That requires nothing more. The entries cover archived environments too.

### The base policy

A new install gets a policy named `base` when Core first starts, with no policy and no user yet. It grants everyone the `base` role.

| Field    | Value      |
| -------- | ---------- |
| `groups` | `["*"]`    |
| `roles`  | `["base"]` |

- `GetUsername` answers the caller's own username without any capability. Another user's requires `user:list` reaching it.
- Every user searches, and reads the dashboard and the archive overview. Both show only the entities the user's other capabilities list.
- A device holds nothing from it. The `base` role has no secret or file capability.
- It is a regular policy afterwards. Edit it to narrow what users see, or delete it.
- The `base` role is a [built-in role](#built-in-roles), listed in [Roles and Capabilities](./roles-and-capabilities.md#roles). Editing the role changes what the policy grants as well.
- Once deleted, it stays deleted. Core creates it on a new install alone.
- `skip_base_policy_creation = true` skips it, see [Advanced Setup](../setup/advanced.mdx#base-policy).
- Without a base policy, a user without other grants cannot search or read the dashboard.

### What policies do not cover

Policies grant every capability. A few tiers sit outside them or refine them.

| Tier                                                        | Who                                                                                                | Sees                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Admin-only powers](#admin-only-capabilities)               | Admins                                                                                             | Acting on other admins and the admin flag, login providers and trusted issuers, paths on the Core host, the app key and its load chain, the `kms` flag, and the supporter key. No capability grants them                                                                                                                                                                                                                                                                        |
| [Archived resources](../checkpoints.md#archive) by id       | Admins                                                                                             | Archived secrets, files, providers, and encryption keys, the secrets and secret mappings of an archived environment, the files of an archived filesystem, and their checkpoints. Also a soft-deleted secret's versions and metadata over the [Vault API](../ecosystem/vault-api.md#versions-delete-undelete-destroy). Everyone else gets the `404` of a missing resource, granted or not, while the [Archive page](../checkpoints.md#archive) still lists what they are granted |
| [Checkpoint history](../checkpoints.md#reading-checkpoints) | **Users** holding `secret:list` on the secret's environment / `file:list` on the file's filesystem | `ListCheckpoints` and `GetCheckpointInfo` on that secret or file. `GetCheckpoint` returns the contents and requires `secret:read` / `file:read` there. Devices get a `403`, even on a grant                                                                                                                                                                                                                                                                                     |
| Rendered content                                            | Devices (Periphery)                                                                                | Interpolated files, environment files, change fingerprints. Never provider topology, secret inventories, checkpoint history, usernames, or groups, which are user-only. Devices and onboarding keys read no instance metadata at all                                                                                                                                                                                                                                            |
| A _granted_ sourced filesystem's record                     | Anyone holding a capability on that filesystem                                                     | Its repo link (provider endpoint + repo path, or the remote Cicada filesystem's page). This is metadata of an entity the client was explicitly granted, never a credential                                                                                                                                                                                                                                                                                                      |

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

### Workload users

Machines can act as users too, without a stored credential. With [workload identity](../setup/authentication.mdx#trusted-issuers), a CI job or Kubernetes service account exchanges its platform's token for a short-lived Cicada token. It then acts as the user of the rule it matched. A workload user is never an admin. Its rule's groups grant its access. See [Trusted issuers](../setup/authentication.mdx#trusted-issuers).

### Signing keys and API keys

Signing keys and API keys let tools and scripts act as a user. Both carry the full permissions of their user. A [signing key](../ecosystem/api.md#signing-keys) signs each request with a private key Core never sees. An [API key](../ecosystem/api.md#authentication) sends its secret with every request, or mints [short-lived API tokens](../ecosystem/api.md#short-lived-api-tokens) that travel instead. The [API docs](../ecosystem/api.md#signing-keys) compare the two.

- A user creates their own keys from the profile page. Creating one requires a recent login. A key cannot create another key.
- A key can be given an expiry and [source IP whitelist](#source-ip-whitelists). The UI sets an expiry of 90 days by default, and also offers 180 days, 1 year, or never.
- A disabled user's keys are refused.
- A workload user is not allowed to hold any keys.

#### Managing keys

Keys are self-service. A user manages **their own** from the profile page. A client holding `user:credential` also manages the keys of users without admin in its [managed groups](#identity-scope). Admins manage every key. Disabling a compromised key does not need its owner.

- Whoever manages a key can disable, re-enable, delete, rename, or restrict it.
- Only an admin manages another admin's keys. Anyone else is refused with `403`, even to disable one.
- Anyone else acting on someone else's key without `user:credential` over its owner is refused with `403`.
- A multi-select delete skips the keys the caller may not manage.

## Devices

A device is a machine running the Periphery agent, authenticated by its public keys. A request signed with any of them is that device. A key belongs to one device, and to no other credential such as a user's signing key.

- The list normally holds one key. It holds two while the Periphery [rotates its key pair](../setup/connect-devices.mdx#key-rotation) or a manager stages a replacement (`device:credential`). A rotation ends with only the new key.
- A client holding `device:update` can give a device's keys a max age, after which each [expires](../setup/connect-devices.mdx#key-expiry). The Periphery rotates before then. A client holding `device:credential` can also issue a single-use [recovery key](../setup/connect-devices.mdx#recovery-keys) for a device whose own key no longer works.
- New keys and a recovery key take over everything the device's groups grant. Every one of those groups must grant nothing the caller lacks, see [Subset](#subset).
- Disabled devices cannot access any files. Devices get their groups and [source IP whitelist](#source-ip-whitelists) from a client holding `device:update`, or from the [onboarding key](../setup/connect-devices.mdx) that registered them.
- These device capabilities reach a device only within the caller's [managed groups](#identity-scope).
- A device holds the [`secret:`](./roles-and-capabilities.md#secrets) and [`file:`](./roles-and-capabilities.md#files) capabilities alone, whatever its groups grant. See [Devices](#devices).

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

## Admins

An admin holds every capability on all scopes, and the powers below that no capability grants. Only another admin sets the [`admin` flag](#user-flags), and the [first user](#the-first-user) gets it.

### Admin-only capabilities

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
The [identity capabilities](./roles-and-capabilities.md#users) on the `manager` role are scoped by `managed_groups`. With `["*"]` they reach every user without admin, every device and onboarding key, and every policy. See [Policy scope](#policy-scope).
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

Developers edit templates and manage dev secrets, reading what `app/dev` inherits from `app` along the way. They cannot touch `app/prod` values. Production devices, onboarded with a key carrying the `prod-servers` group, deliver fully resolved config but cannot modify anything. Operators rotate existing prod secrets. They also run the production fleet, managing only the devices and onboarding keys within `prod-servers`. Handing out that group passes the [subset rule](#subset), since they read everything it grants. They read the templates but cannot edit them. The release pipeline adds and updates prod secrets but never reads a value.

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

- The lead writes policies whose `groups` all fall within `payments`. See [Policy scope](#policy-scope).
- Each policy grants a subset of the lead's own access, by the [subset rule](#subset). `editor` on `payments` and `payments/*` passes, since the lead holds `writer` there.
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
- A device lists the `secret:` and `file:` capabilities and `filesystem:list` alone. See [Devices](#devices).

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
- A policy capability accepts the policy it would act on, as `{ "type": "Policy", "id": "<id or name>" }`. Its groups count like a principal's. `outside_groups` names the policy's groups that no grant's managed groups cover. See [Policy scope](#policy-scope).
- An admin principal reads `admin: true`. It holds every capability on every target.
