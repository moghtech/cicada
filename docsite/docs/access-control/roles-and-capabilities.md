# Roles and Capabilities

This page lists the built-in roles and every capability, for reference. A [policy](./index.md#policies) grants them to its groups over its scopes. [Access Control](./index.md) explains how the grants work.

## Roles

A role is a named set of capabilities. Cicada ships the built-in roles below. A policy grants one by its name, as in `roles = ["writer"]`. A policy grants a single capability without a role, as in `capabilities = ["encryption_key:wrap"]`. [Custom roles](./index.md#custom-roles) hold sets of your own.

| Role                  | Description                                                                                                     | Capabilities                                                                                                                                                                                                                                                                                                                                                      |
| --------------------- | --------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `base`                | Use search, the dashboard, and the archive overview.                                                            | `search:read`, `count:read`, `health:read`, `archive:list`                                                                                                                                                                                                                                                                                                        |
| `reader`              | Read secret values and file contents.                                                                           | `secret:list`, `secret:read`, `file:list`, `file:read`, `environment:list`, `mapping:list`, `filesystem:list`                                                                                                                                                                                                                                                     |
| `editor`              | Read and update existing secrets and files.                                                                     | `reader` + `secret:update`, `file:update`                                                                                                                                                                                                                                                                                                                         |
| `writer`              | Read, create, update, rename, move, archive, and restore secrets and files.                                     | `editor` + `secret:create`, `secret:rename`, `secret:move`, `secret:delete`, `secret:restore`, `file:create`, `file:rename`, `file:move`, `file:delete`, `file:restore`                                                                                                                                                                                           |
| `environment-manager` | Manage environments and secret mappings. Does not include purging.                                              | `environment:list`, `environment:create`, `environment:update`, `environment:rename`, `environment:move`, `environment:attach`, `environment:delete`, `environment:restore`, `mapping:list`, `mapping:create`, `mapping:update`, `mapping:move`, `mapping:delete`, `encryption_key:list`, `encryption_key:attach`, `provider:list`, `provider:attach`             |
| `filesystem-manager`  | Manage filesystems. Does not include purging.                                                                   | `filesystem:list`, `filesystem:create`, `filesystem:update`, `filesystem:rename`, `filesystem:source`, `filesystem:delete`, `filesystem:restore`, `encryption_key:list`, `encryption_key:attach`, `provider:list`, `provider:attach`                                                                                                                              |
| `checkpoint-manager`  | Manage the checkpoints of secrets and files. Does not include access to secret values or file contents.         | `secret:list`, `file:list`, `environment:list`, `filesystem:list`, `checkpoint:update`, `checkpoint:delete`                                                                                                                                                                                                                                                       |
| `data-manager`        | Manage secrets, files, environments, filesystems, secret mappings, and checkpoints. Does not include purging.   | `writer`, `environment-manager`, `filesystem-manager`, `checkpoint-manager`                                                                                                                                                                                                                                                                                       |
| `key-manager`         | Manage encryption keys. Does not include purging, key custody, or use through `WrapKey` / `UnwrapKey`.          | `encryption_key:list`, `encryption_key:read`, `encryption_key:create`, `encryption_key:update`, `encryption_key:rename`, `encryption_key:initialize`, `encryption_key:uninitialize`, `encryption_key:rotate`, `encryption_key:attach`, `encryption_key:delete`, `encryption_key:restore`                                                                          |
| `provider-manager`    | Manage providers. Does not include purging.                                                                     | `provider:list`, `provider:read`, `provider:create`, `provider:update`, `provider:connect`, `provider:attach`, `provider:delete`, `provider:restore`                                                                                                                                                                                                              |
| `device-manager`      | Manage devices and onboarding keys.                                                                             | `device:list`, `device:read`, `device:create`, `device:update`, `device:credential`, `device:command`, `device:delete`, `onboarding_key:list`, `onboarding_key:read`, `onboarding_key:create`, `onboarding_key:update`, `onboarding_key:delete`                                                                                                                   |
| `user-manager`        | Manage users. Does not include admins.                                                                          | `user:list`, `user:read`, `user:create`, `user:update`, `user:session`, `user:credential`, `user:delete`                                                                                                                                                                                                                                                          |
| `auditor`             | Read the audit log and the metadata of every entity. Does not include access to secret values or file contents. | `base` + `log:read`, `secret:list`, `file:list`, `mapping:list`, `environment:list`, `filesystem:list`, `encryption_key:list`, `encryption_key:read`, `provider:list`, `provider:read`, `device:list`, `device:read`, `onboarding_key:list`, `onboarding_key:read`, `user:list`, `user:read`, `policy:read`, `role:read`                                          |
| `manager`             | Every capability, including purging and key custody.                                                            | `data-manager`, `key-manager`, `provider-manager`, `device-manager`, `user-manager`, `auditor` + `encryption_key:custody`, `encryption_key:wrap`, `secret:purge`, `file:purge`, `environment:purge`, `filesystem:purge`, `encryption_key:purge`, `provider:purge`, `policy:create`, `policy:update`, `policy:delete`, `role:create`, `role:update`, `role:delete` |

- A built-in role holds the capabilities of the roles it includes, named before the `+`.
- A role named after an area, such as `key-manager`, manages that one kind of entity. `data-manager` groups `writer` with the managers of environments, filesystems, and checkpoints. `manager` groups every role.
- The table shows each role as Cicada defines it. Core keeps a built-in role at its definition until someone edits the role, see [Built-in roles](./index.md#built-in-roles).
- `base` is what the [base policy](./index.md#the-base-policy) grants every user.
- `manager` holds every capability. No other built-in role purges or takes [key custody](../encryption.md#providers-with-keys-on-them).

## Capabilities

A capability names one action on one kind of entity, as `area:verb`. It applies to the policy [scope](./index.md#scopes) its row names. A capability whose scope is None is global and needs no scope. The sections below list them by resource.

- A device holds the `secret:` and `file:` capabilities, and `filesystem:list`. Every other capability reaches users.
- `ListCapabilities` serves this catalog, with each capability's scope. The first sentence of each description below is the one it serves and the UI shows. Every user and device may read it, without any capability.
- Capabilities are independent. Each grants the requests it names, and none implies a list, see [Capabilities](./index.md#capabilities).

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

Files live in [filesystems](../filesystems.md). A policy grants these capabilities over its `filesystems` scope, on whole filesystems or through [path entries](./index.md#filesystem-path-entries), and a device may hold them.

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

A policy grants the [encryption key](../encryption.md) capabilities over its `encryption_keys` scope. `encryption_key:create` is global. `encryption_key:wrap` is the KMS use of a key, by users only.

| Capability                    | Scope             | Description                                                                                                                                                                                                   |
| ----------------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `encryption_key:list`         | `encryption_keys` | List encryption keys with their names and status.                                                                                                                                                             |
| `encryption_key:read`         | `encryption_keys` | Read full encryption key records and their usage.                                                                                                                                                             |
| `encryption_key:create`       | None              | Create encryption keys.                                                                                                                                                                                       |
| `encryption_key:update`       | `encryption_keys` | Change a key's default flag, cipher, and relative Disk path.                                                                                                                                                  |
| `encryption_key:rename`       | `encryption_keys` | Rename encryption keys. Another Cicada Core may name a key in its `WrapKey` / `UnwrapKey` calls.                                                                                                              |
| `encryption_key:initialize`   | `encryption_keys` | Load the key material.                                                                                                                                                                                        |
| `encryption_key:uninitialize` | `encryption_keys` | Unload the key material.                                                                                                                                                                                      |
| `encryption_key:rotate`       | `encryption_keys` | Rotate everything under the key onto another key. The client must also hold `encryption_key:attach` on the target key.                                                                                        |
| `encryption_key:attach`       | `encryption_keys` | Reference the key from an environment, a filesystem, a checkpoint, a provider credential, or a rotation.                                                                                                      |
| `encryption_key:custody`      | `encryption_keys` | Take custody of the key, which covers moving it to another provider and changing the connection of the provider it lives on. See [Providers with keys on them](../encryption.md#providers-with-keys-on-them). |
| `encryption_key:delete`       | `encryption_keys` | Archive encryption keys.                                                                                                                                                                                      |
| `encryption_key:restore`      | `encryption_keys` | Restore archived encryption keys.                                                                                                                                                                             |
| `encryption_key:purge`        | `encryption_keys` | Permanently delete archived encryption keys.                                                                                                                                                                  |
| `encryption_key:wrap`         | `encryption_keys` | Use the key through `WrapKey` / `UnwrapKey`, while it holds the [`kms` flag](../encryption.md#cicada-as-a-kms). Granted to users only, see [Cicada as a KMS](../encryption.md#cicada-as-a-kms).             |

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
| `device:list`       | `managed_groups` | List devices with their names, status, groups, mounts, and settings, without their keys.         |
| `device:read`       | `managed_groups` | Read full device records, their public keys and recovery keys included.                                                                        |
| `device:create`     | `managed_groups` | Create devices.                                                                                                                                |
| `device:update`     | `managed_groups` | Change a device's name, enabled state, groups, whitelist, key max age, and delete after disconnect.                                            |
| `device:credential` | `managed_groups` | Set a device's public keys, and create and delete its recovery keys.                                                                           |
| `device:command`    | `managed_groups` | Send devices the `ForceSync` and `RotateKey` commands.                                                                                         |
| `device:delete`     | `managed_groups` | Delete devices.                                                                                                                                |

### Onboarding keys

The onboarding key capabilities reach the [onboarding keys](../setup/connect-devices.mdx#onboard-with-an-onboarding-key) in the caller's `managed_groups`, see [Identity scope](./index.md#identity-scope).

| Capability              | Scope            | Description                                                                                                                                                                      |
| ----------------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `onboarding_key:list`   | `managed_groups` | List onboarding keys and the trusted issuer rules they bind to, without the keys' public key.                              |
| `onboarding_key:read`   | `managed_groups` | Read full onboarding key records, their public key included.                                                                                                                     |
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

The policy capabilities reach the [policies](./index.md#policies) of the caller's `managed_groups`, see [Identity scope](./index.md#identity-scope). A lead reads and writes the policies of its own groups alone.

| Capability      | Scope            | Description                                                                                                                                  |
| --------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `policy:read` | `managed_groups` | List and read the policies of the managed groups and the groups they name, and [inspect the access](./index.md#inspecting-access) of the users and devices the caller reads. |
| `policy:create` | `managed_groups` | Create policies for the managed groups, granting no more than the caller holds. See [Identity scope](./index.md#identity-scope).                 |
| `policy:update` | `managed_groups` | Update the policies of the managed groups, granting no more than the caller holds.                                                           |
| `policy:delete` | `managed_groups` | Delete the policies of the managed groups.                                                                                                   |

### Roles {#role-capabilities}

The role capabilities are global. They manage the [custom roles](./index.md#custom-roles) and the [built-in roles](./index.md#built-in-roles).

| Capability    | Scope | Description                                                                                                                                                                                                                        |
| ------------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `role:read`   | None  | List and read roles and the capabilities they hold. Required for `ListRoles` and `GetRole`.                                                                                                                                        |
| `role:create` | None  | Create custom roles.                                                                                                                                                                                                               |
| `role:update` | None  | Edit roles and reset built-in roles. The client must also hold `policy:update` reaching every policy granting the role, and what the change adds to them. See [Identity scope](./index.md#identity-scope). |
| `role:delete` | None  | Delete custom roles.                                                                                                                                                                                                               |

### Audit log

`log:read` is global. It reads the [audit log](../audit-logs.md) of what the client's other capabilities list, and all of it for an admin, see [Viewing the trail](../audit-logs.md#viewing-the-trail).

| Capability | Scope | Description                                    |
| ---------- | ----- | ---------------------------------------------- |
| `log:read` | None  | Read the audit log and the activity it charts. |

### Search, dashboard, and archive

These reads are global. Each covers only the entities the caller's other capabilities list, and the `base` role holds them all.

| Capability     | Scope | Description                                      |
| -------------- | ----- | ------------------------------------------------ |
| `search:read`  | None  | Search names across every kind of entity.        |
| `count:read`   | None  | Count entities for the dashboard.                |
| `health:read`  | None  | Read what needs attention on the dashboard.      |
| `archive:list` | None  | List archived resources in the archive overview. |
