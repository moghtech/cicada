# Roles and Capabilities

This page lists the built-in roles and every capability, for reference. A [policy](./index.md#policies) grants them to its groups over its scopes. [Access Control](./index.md) explains how the grants work.

## Roles

A role is a named set of capabilities. Cicada ships the built-in roles below. A policy grants one by its name, as in `roles = ["writer"]`. [Custom roles](./index.md#custom-roles) hold sets of your own.

| Role             | Description                                                                                                                                                                                                   | Capabilities                                                                                                                                                                                                                                                                                                                                                                                                      |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `base`           | What every user needs to find their way: the names of providers, encryption keys, and users, search, the dashboard counts and health, and the archive overview, each within what the other capabilities show. | `provider:list`, `encryption_key:list`, `user:list`, `search:read`, `count:read`, `health:read`, `archive:list`                                                                                                                                                                                                                                                                                                   |
| `reader`         | Read secret values and file contents.                                                                                                                                                                         | `secret:read`, `file:read`                                                                                                                                                                                                                                                                                                                                                                                        |
| `editor`         | Read and update existing secrets and files.                                                                                                                                                                   | `reader` + `secret:update`, `file:update`                                                                                                                                                                                                                                                                                                                                                                         |
| `writer`         | Read, create, update, rename, move, archive, and restore secrets and files.                                                                                                                                   | `editor` + `secret:create`, `secret:rename`, `secret:move`, `secret:delete`, `secret:restore`, `file:create`, `file:rename`, `file:move`, `file:delete`, `file:restore`                                                                                                                                                                                                                                           |
| `maintainer`     | Everything a writer does, plus managing the environments, filesystems, secret mappings, and checkpoints. Nothing is purged.                                                                                   | `writer` + `environment:create`, `environment:update`, `environment:rename`, `environment:move`, `environment:attach`, `environment:delete`, `environment:restore`, `filesystem:create`, `filesystem:update`, `filesystem:rename`, `filesystem:source`, `filesystem:delete`, `filesystem:restore`, `mapping:create`, `mapping:update`, `mapping:move`, `mapping:delete`, `checkpoint:update`, `checkpoint:delete` |
| `key-operator`   | Load encryption keys.                                                                                                                                                                                         | `encryption_key:initialize`                                                                                                                                                                                                                                                                                                                                                                                       |
| `key-admin`      | Manage encryption keys, except purging them, taking custody of them, and using them through `WrapKey` / `UnwrapKey`.                                                                                          | `key-operator` + `encryption_key:read`, `encryption_key:create`, `encryption_key:update`, `encryption_key:rename`, `encryption_key:uninitialize`, `encryption_key:rotate`, `encryption_key:attach`, `encryption_key:delete`, `encryption_key:restore`                                                                                                                                                             |
| `provider-admin` | Manage providers, except purging them.                                                                                                                                                                        | `provider:read`, `provider:create`, `provider:update`, `provider:connect`, `provider:attach`, `provider:delete`, `provider:restore`                                                                                                                                                                                                                                                                               |
| `kms-user`       | Use encryption keys through `WrapKey` / `UnwrapKey`.                                                                                                                                                          | `encryption_key:wrap`                                                                                                                                                                                                                                                                                                                                                                                             |
| `device-manager` | Manage devices and onboarding keys.                                                                                                                                                                           | `device:read`, `device:create`, `device:update`, `device:credential`, `device:command`, `device:delete`, `onboarding_key:read`, `onboarding_key:create`, `onboarding_key:update`, `onboarding_key:delete`                                                                                                                                                                                                         |
| `user-manager`   | Manage the users without admin.                                                                                                                                                                               | `user:read`, `user:create`, `user:update`, `user:session`, `user:credential`, `user:delete`                                                                                                                                                                                                                                                                                                                       |
| `auditor`        | Read the audit log and the metadata of every entity, never secret values or file contents.                                                                                                                    | `log:read`, `search:read`, `count:read`, `health:read`, `archive:list`, `secret:list`, `file:list`, `mapping:list`, `environment:list`, `filesystem:list`, `encryption_key:read`, `provider:read`, `device:read`, `onboarding_key:read`, `user:read`, `policy:read`, `role:read`                                                                                                                                  |
| `manager`        | Every capability, purging and key custody included.                                                                                                                                                           | `maintainer`, `key-admin`, `provider-admin`, `kms-user`, `device-manager`, `user-manager`, `auditor` + `encryption_key:custody`, `secret:purge`, `file:purge`, `environment:purge`, `filesystem:purge`, `encryption_key:purge`, `provider:purge`, `policy:create`, `policy:update`, `policy:delete`, `role:create`, `role:update`, `role:delete`                                                                  |

- A built-in role holds the capabilities of the roles it includes, named before the `+`.
- The table shows each role as Cicada defines it. Core keeps a built-in role at its definition until someone edits the role, see [Built-in roles](./index.md#built-in-roles).
- `base` is what every user needs to find their way. The [base policy](./index.md#the-base-policy) grants it to every user.
- `manager` holds every capability. No other built-in role purges or takes [key custody](./index.md#providers-with-keys-on-them).
- No role holds an admin-only power, since no capability grants one. See [Admins](./index.md#admins).

## Capabilities

A capability names one action on one kind of entity, as `area:verb`. It applies to the policy [scope](./index.md#scopes) its row names. A capability whose scope is None is global and needs no scope. The sections below list them by resource.

- The **data plane** is the secrets, the files, and the KMS use of keys. A device holds the `secret:` and `file:` capabilities alone.
- The **control plane** is everything else, which manages Cicada itself. Devices never hold control-plane capabilities.
- `ListCapabilities` serves this catalog, with each capability's scope and plane. The first sentence of each description below is the one it serves and the UI shows. Every user and device may read it, without any capability.
- Any capability on an entity also shows the entity, see [List and read](./index.md#list-and-read). Otherwise capabilities are independent.

### Secrets

Secrets live in [environments](../environments.md). A policy grants these capabilities over its `environments` scope, and a device may hold them.

| Capability       | Scope          | Description                                                                                                                                                                                                      |
| ---------------- | -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `secret:list`    | `environments` | List the names and metadata of secrets and their checkpoints. Does not include access to values. Required for `ListSecrets` and `GetSecretInfo`, and for listing archived secrets and secret checkpoint history. |
| `secret:read`    | `environments` | Read secret values. Required for `GetSecret`, `FindSecret`, env file exports, `GetEnvironmentSecrets`, fingerprints, Vault API reads, interpolation into files, and secret checkpoint contents.                  |
| `secret:create`  | `environments` | Create secrets.                                                                                                                                                                                                  |
| `secret:update`  | `environments` | Change a secret's value and description, re-apply a checkpoint, and rotate its envelope key.                                                                                                                     |
| `secret:rename`  | `environments` | Rename secrets. Env files, interpolation, and the Vault API find a secret by its name.                                                                                                                           |
| `secret:move`    | `environments` | Move secrets out to another environment. The client must also hold `secret:create` on the new environment and `secret:read` on the old one.                                                                      |
| `secret:delete`  | `environments` | Archive secrets. Required for the Vault API's delete.                                                                                                                                                            |
| `secret:restore` | `environments` | Restore archived secrets. Required for the Vault API's undelete.                                                                                                                                                 |
| `secret:purge`   | `environments` | Permanently delete archived secrets. Required for the Vault API's destroy.                                                                                                                                       |

### Files

Files live in [filesystems](../filesystems.md). A policy grants these capabilities over its `filesystems` scope, on whole filesystems or through [path entries](./index.md#path-entries), and a device may hold them.

| Capability     | Scope         | Description                                                                                                                                                                                                                                                   |
| -------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `file:list`    | `filesystems` | List the names and metadata of files, folders, and their checkpoints. Does not include access to contents. Required for `ListNodes`, `GetNodeInfo`, and `FindNodeMetadata`, and for listing archived nodes and file checkpoint history.                       |
| `file:read`    | `filesystems` | Read file contents. Required for file reads, `GetFilesystemFiles`, and file checkpoint contents.                                                                                                                                                              |
| `file:create`  | `filesystems` | Create files and folders, and copy nodes. For `CopyNode`, the client must also hold `file:read` on the source. For a move or a rename, the client must also hold `file:create` covering the path the node lands at.                                           |
| `file:update`  | `filesystems` | Change a file's contents, mode, checkpointing and interpolation settings, re-apply a checkpoint, and rotate its envelope key.                                                                                                                                 |
| `file:rename`  | `filesystems` | Rename files and folders. Mounts, interpolation, and policies find a file by its path. A rename lands the node and everything below it at a new path, so the client must also hold `file:read` on all of them and `file:create` covering that path.           |
| `file:move`    | `filesystems` | Move files and folders to another folder or filesystem. A move hands the node and everything below it to the destination's readers, so the client must also hold `file:read` on all of them and `file:create` covering the destination.                       |
| `file:delete`  | `filesystems` | Archive files and folders, a folder with everything below it. Deleting a folder with `move_children` moves each child out first, so the client must also hold `file:move` and `file:read` on the children and `file:create` covering the folder they move to. |
| `file:restore` | `filesystems` | Restore archived files and folders.                                                                                                                                                                                                                           |
| `file:purge`   | `filesystems` | Permanently delete archived files and folders.                                                                                                                                                                                                                |

### Environments

The environment capabilities manage the [environments](../environments.md) themselves, over the `environments` scope. `environment:create` is global.

| Capability            | Scope          | Description                                                                                                                                                                                                                                                                                |
| --------------------- | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `environment:list`    | `environments` | List environments with their paths, parents, descriptions, and keys.                                                                                                                                                                                                                       |
| `environment:create`  | None           | Create environments.                                                                                                                                                                                                                                                                       |
| `environment:update`  | `environments` | Change an environment's description and key.                                                                                                                                                                                                                                               |
| `environment:rename`  | `environments` | Rename environments. Mounts, the loader, interpolation, and the Vault API find an environment by its path. Renaming an environment changes the paths of its descendants as well, so the client must hold `environment:rename` on every environment in the subtree.                         |
| `environment:move`    | `environments` | Move environments under another parent or to the root. Moving an environment changes the paths of its descendants as well, so the client must hold `environment:move` and `secret:read` on every environment in the subtree, and `environment:attach` and `secret:read` on the new parent. |
| `environment:attach`  | `environments` | Nest environments under this one, by creating a child under it or moving one under it. The client must also hold `secret:read` on the parent for a move, and for a create while implied access is on. See [Attach](./index.md#attach).                                                     |
| `environment:delete`  | `environments` | Archive environments.                                                                                                                                                                                                                                                                      |
| `environment:restore` | `environments` | Restore archived environments.                                                                                                                                                                                                                                                             |
| `environment:purge`   | `environments` | Permanently delete archived environments.                                                                                                                                                                                                                                                  |

### Secret mappings

A [secret mapping](../environments.md#external-secret-providers) serves a provider's secrets into an environment. A policy grants these capabilities over its `environments` scope.

| Capability       | Scope          | Description                                                                                                                                               |
| ---------------- | -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mapping:list`   | `environments` | List secret mappings.                                                                                                                                     |
| `mapping:create` | `environments` | Create secret mappings.                                                                                                                                   |
| `mapping:update` | `environments` | Update, rename, and test secret mappings.                                                                                                                 |
| `mapping:move`   | `environments` | Move secret mappings out to another environment. The client must also hold `mapping:create` on the new environment and `provider:attach` on the provider. |
| `mapping:delete` | `environments` | Delete secret mappings.                                                                                                                                   |

### Filesystems

The filesystem capabilities manage the [filesystems](../filesystems.md) themselves, over the `filesystems` scope. `filesystem:create` is global.

| Capability           | Scope         | Description                                                                                                                                                                                                                |
| -------------------- | ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `filesystem:list`    | `filesystems` | List filesystems with their names, sources, settings, and keys.                                                                                                                                                            |
| `filesystem:create`  | None          | Create filesystems.                                                                                                                                                                                                        |
| `filesystem:update`  | `filesystems` | Change a filesystem's default checkpointing and interpolation, and its key.                                                                                                                                                |
| `filesystem:rename`  | `filesystems` | Rename filesystems. Devices mount a filesystem by its name.                                                                                                                                                                |
| `filesystem:source`  | `filesystems` | Set, change, or clear an existing filesystem's Git or Cicada source, and refresh it. A new filesystem gets its first source at creation, which requires `filesystem:create` and `provider:attach` on the provider instead. |
| `filesystem:delete`  | `filesystems` | Archive filesystems.                                                                                                                                                                                                       |
| `filesystem:restore` | `filesystems` | Restore archived filesystems.                                                                                                                                                                                              |
| `filesystem:purge`   | `filesystems` | Permanently delete archived filesystems.                                                                                                                                                                                   |

### Checkpoints

The checkpoint capabilities apply to the checkpoint's container, the secret's environment or the file's filesystem. Listing and reading a checkpoint follows its secret or file, see [Reading checkpoints](../checkpoints.md#reading-checkpoints).

| Capability          | Scope                          | Description                                                                                                                                                            |
| ------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `checkpoint:update` | `environments` / `filesystems` | Rename checkpoints, change their descriptions, move them to another key, and rotate their envelope keys. Listing and reading checkpoints follows their secret or file. |
| `checkpoint:delete` | `environments` / `filesystems` | Permanently delete checkpoints.                                                                                                                                        |

### Encryption keys

A policy grants the [encryption key](../encryption.md) capabilities over its `encryption_keys` scope. `encryption_key:create` is global. `encryption_key:wrap` alone is data plane, the KMS use of a key by users only.

| Capability                    | Scope             | Description                                                                                                                                                                                             |
| ----------------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `encryption_key:list`         | `encryption_keys` | List encryption keys with their names and status.                                                                                                                                                       |
| `encryption_key:read`         | `encryption_keys` | Read full encryption key records and their usage.                                                                                                                                                       |
| `encryption_key:create`       | None              | Create encryption keys.                                                                                                                                                                                 |
| `encryption_key:update`       | `encryption_keys` | Change a key's default flag, cipher, and relative Disk path.                                                                                                                                            |
| `encryption_key:rename`       | `encryption_keys` | Rename encryption keys. Another Cicada Core may name a key in its `WrapKey` / `UnwrapKey` calls.                                                                                                        |
| `encryption_key:initialize`   | `encryption_keys` | Load the key material.                                                                                                                                                                                  |
| `encryption_key:uninitialize` | `encryption_keys` | Unload the key material.                                                                                                                                                                                |
| `encryption_key:rotate`       | `encryption_keys` | Rotate everything under the key onto another key. The client must also hold `encryption_key:attach` on the target key.                                                                                  |
| `encryption_key:attach`       | `encryption_keys` | Reference the key from an environment, a filesystem, a checkpoint, a provider credential, or a rotation.                                                                                                |
| `encryption_key:custody`      | `encryption_keys` | Take custody of the key, which covers moving it to another provider and changing the connection of the provider it lives on. See [Providers with keys on them](./index.md#providers-with-keys-on-them). |
| `encryption_key:delete`       | `encryption_keys` | Archive encryption keys.                                                                                                                                                                                |
| `encryption_key:restore`      | `encryption_keys` | Restore archived encryption keys.                                                                                                                                                                       |
| `encryption_key:purge`        | `encryption_keys` | Permanently delete archived encryption keys.                                                                                                                                                            |
| `encryption_key:wrap`         | `encryption_keys` | Use the key through `WrapKey` / `UnwrapKey`, while it holds the [`kms` flag](../encryption.md#cicada-as-a-kms). Granted to users only, see [The KMS use of keys](./index.md#the-kms-use-of-keys).       |

### Providers

The provider capabilities manage the [providers](../providers.md) over the `providers` scope. `provider:create` is global.

| Capability         | Scope       | Description                                                                                                                                                                                                                                      |
| ------------------ | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `provider:list`    | `providers` | List providers by name and kind, with the connection redacted.                                                                                                                                                                                   |
| `provider:read`    | `providers` | Read full provider records, connection config included.                                                                                                                                                                                          |
| `provider:create`  | None        | Create providers.                                                                                                                                                                                                                                |
| `provider:update`  | `providers` | Change a provider's name, cache and poll interval, test and refresh it, and move or rotate its credential's key.                                                                                                                                 |
| `provider:connect` | `providers` | Change a provider's connection, which covers its endpoints, credential, certificate, Vault namespace and mounts, role, federation, and project. On a provider keys live on, the client must also hold `encryption_key:custody` on each of them.  |
| `provider:attach`  | `providers` | Reference the provider from a secret mapping, a filesystem source, or an External encryption key living on it. Changing a mapping's provider, mode, path, field, or environment requires `provider:attach` again, and so does testing a mapping. |
| `provider:delete`  | `providers` | Archive providers.                                                                                                                                                                                                                               |
| `provider:restore` | `providers` | Restore archived providers.                                                                                                                                                                                                                      |
| `provider:purge`   | `providers` | Permanently delete archived providers.                                                                                                                                                                                                           |

### Devices

The device capabilities reach the [devices](./index.md#devices) in the caller's `managed_groups`, see [Identity scope](./index.md#identity-scope).

| Capability          | Scope            | Description                                                                                                                                    |
| ------------------- | ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `device:read`       | `managed_groups` | List and read devices and their recovery keys. Every other `device:` capability shows them too, see [List and read](./index.md#list-and-read). |
| `device:create`     | `managed_groups` | Create devices.                                                                                                                                |
| `device:update`     | `managed_groups` | Change a device's name, enabled state, groups, whitelist, key max age, and delete after disconnect.                                            |
| `device:credential` | `managed_groups` | Set a device's public keys, and create and delete its recovery keys.                                                                           |
| `device:command`    | `managed_groups` | Send devices the `ForceSync` and `RotateKey` commands.                                                                                         |
| `device:delete`     | `managed_groups` | Delete devices.                                                                                                                                |

### Onboarding keys

The onboarding key capabilities reach the [onboarding keys](../setup/connect-devices.mdx#onboard-with-an-onboarding-key) in the caller's `managed_groups`, see [Identity scope](./index.md#identity-scope).

| Capability              | Scope            | Description                                                                                                                                                                      |
| ----------------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `onboarding_key:read`   | `managed_groups` | List and read onboarding keys and the trusted issuer rules they bind to. Every other `onboarding_key:` capability shows them too, see [List and read](./index.md#list-and-read). |
| `onboarding_key:create` | `managed_groups` | Create onboarding keys.                                                                                                                                                          |
| `onboarding_key:update` | `managed_groups` | Update onboarding keys.                                                                                                                                                          |
| `onboarding_key:delete` | `managed_groups` | Delete onboarding keys.                                                                                                                                                          |

### Users

The user capabilities reach the [users](./index.md#users) without admin in the caller's `managed_groups`, see [Identity scope](./index.md#identity-scope).

| Capability        | Scope            | Description                                                     |
| ----------------- | ---------------- | --------------------------------------------------------------- |
| `user:list`       | `managed_groups` | List other users' names and avatars.                            |
| `user:read`       | `managed_groups` | Read the full records of users without admin.                   |
| `user:create`     | `managed_groups` | Create users without admin, their password included.            |
| `user:update`     | `managed_groups` | Change a user's username, enabled state, groups, and whitelist. |
| `user:session`    | `managed_groups` | End another user's sessions.                                    |
| `user:credential` | `managed_groups` | Manage another user's API keys and signing keys.                |
| `user:delete`     | `managed_groups` | Delete users.                                                   |

### Policies

The policy writes reach the [policies](./index.md#policies) of the caller's `managed_groups`, see [Policy scope](./index.md#policy-scope). `policy:read` is global.

| Capability      | Scope            | Description                                                                                                                                        |
| --------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `policy:read`   | None             | List and read policies and the groups they name, and [inspect the access](./index.md#inspecting-access) of the users and devices the caller reads. |
| `policy:create` | `managed_groups` | Create policies for the managed groups, granting no more than the caller holds. See [Policy scope](./index.md#policy-scope).                       |
| `policy:update` | `managed_groups` | Update the policies of the managed groups, granting no more than the caller holds.                                                                 |
| `policy:delete` | `managed_groups` | Delete the policies of the managed groups.                                                                                                         |

### Roles {#role-capabilities}

The role capabilities are global. They manage the [custom roles](./index.md#custom-roles) and the [built-in roles](./index.md#built-in-roles).

| Capability    | Scope | Description                                                                                                                                                                                                                        |
| ------------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `role:read`   | None  | List and read roles and the capabilities they hold. Required for `ListRoles` and `GetRole`.                                                                                                                                        |
| `role:create` | None  | Create custom roles.                                                                                                                                                                                                               |
| `role:update` | None  | Edit roles and reset built-in roles. The client must also hold `policy:update` reaching every policy granting the role, and what the change adds to them. See [Editing and deleting roles](./index.md#editing-and-deleting-roles). |
| `role:delete` | None  | Delete custom roles.                                                                                                                                                                                                               |

### Audit log

`log:read` is global. It reads the [audit log](../audit-logs.md).

| Capability | Scope | Description                                    |
| ---------- | ----- | ---------------------------------------------- |
| `log:read` | None  | Read the audit log and the activity it charts. |

### Search, dashboard, and archive

These reads are global. Each shows what the caller's other capabilities reach, and the `base` role holds them all.

| Capability     | Scope | Description                                                                               |
| -------------- | ----- | ----------------------------------------------------------------------------------------- |
| `search:read`  | None  | Search, within what the other capabilities show.                                          |
| `count:read`   | None  | Count entities for the dashboard, within what the other capabilities show.                |
| `health:read`  | None  | Read what needs attention on the dashboard, within what the other capabilities show.      |
| `archive:list` | None  | List archived resources in the archive overview, within what the other capabilities show. |
