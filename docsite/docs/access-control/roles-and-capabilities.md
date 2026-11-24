# Roles and Capabilities

This page lists every capability with its description, followed by the built-in roles. Use it for reference when building policies.

## Capabilities

### Secrets

Secrets live in [environments](../environments.md). A policy grants these capabilities over its [`environments` scope](./index.md#scopes), which supports [subtree entries](./index.md#environment-subtree-entries). They can be granted to devices.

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
| `secret:purge`   | `environments` | Permanently delete archived secrets. Required for the Vault API's metadata delete of a deleted secret, as doing so purges the secret.                                                                            |

### Files

Files live in [filesystems](../filesystems.md). A policy grants these capabilities over its [`filesystems` scope](./index.md#scopes), which supports [path entries](./index.md#filesystem-path-entries). They can be granted to devices.

| Capability     | Scope         | Description                                                                                                                                                                                                                                                         |
| -------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `file:list`    | `filesystems` | List the names and metadata of files, folders, and their checkpoints. Does not include access to contents. Required for `ListNodes`, `GetNodeInfo`, `FindNodeMetadata`, and `FindNodeMetadataWithPath`, and for listing archived nodes and file checkpoint history. |
| `file:read`    | `filesystems` | Read file contents. Required for file reads, `GetFilesystemFiles`, and file checkpoint contents.                                                                                                                                                                    |
| `file:create`  | `filesystems` | Create files and folders, and copy nodes. For `CopyNode`, the client must also hold `file:read` on the source. For a move or a rename, the client must also hold `file:create` covering the path the node lands at.                                                 |
| `file:update`  | `filesystems` | Change a file's contents, mode, checkpointing and interpolation settings, re-apply a checkpoint, and rotate its envelope key.                                                                                                                                       |
| `file:rename`  | `filesystems` | Rename files and folders. Mounts, interpolation, and policies find a file by its path. A rename lands the node and everything below it at a new path, so the client must also hold `file:read` on all of them and `file:create` covering that path.                 |
| `file:move`    | `filesystems` | Move files and folders to another folder or filesystem. A move hands the node and everything below it to the destination's readers, so the client must also hold `file:read` on all of them and `file:create` covering the destination.                             |
| `file:delete`  | `filesystems` | Archive files and folders, a folder with everything below it. Deleting a folder with `move_children` moves each child out first, so the client must also hold `file:move` and `file:read` on the children and `file:create` covering the folder they move to.       |
| `file:restore` | `filesystems` | Restore archived files and folders.                                                                                                                                                                                                                                 |
| `file:purge`   | `filesystems` | Permanently delete archived files and folders.                                                                                                                                                                                                                      |

### Environments

The environment capabilities manage the [environments](../environments.md) themselves, over the `environments` scope. `environment:create` is global. They cannot be granted to devices.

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

A [secret mapping](../environments.md#external-secret-providers) serves a provider's secrets into an environment. A policy grants these capabilities over its `environments` scope. They cannot be granted to devices.

| Capability       | Scope          | Description                                                                                                                                               |
| ---------------- | -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mapping:list`   | `environments` | List secret mappings.                                                                                                                                     |
| `mapping:create` | `environments` | Create secret mappings.                                                                                                                                   |
| `mapping:update` | `environments` | Update, rename, and test secret mappings.                                                                                                                 |
| `mapping:move`   | `environments` | Move secret mappings out to another environment. The client must also hold `mapping:create` on the new environment and `provider:attach` on the provider. |
| `mapping:delete` | `environments` | Delete secret mappings.                                                                                                                                   |

### Filesystems

The filesystem capabilities manage the [filesystems](../filesystems.md) themselves, over the `filesystems` scope. `filesystem:create` is global. Of these, only `filesystem:list` can be granted to devices. A device must have it to mount a filesystem, and it is included in the [built-in `reader` role](#roles).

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

The checkpoint capabilities apply to the checkpoint's container resource, ie. a secret's environment or a file's filesystem. Listing / reading a checkpoint follows the grant on the associated secret or file, see [Reading checkpoints](../checkpoints.md#reading-checkpoints). They cannot be granted to devices.

| Capability          | Scope                          | Description                                                                                                                                                            |
| ------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `checkpoint:update` | `environments` / `filesystems` | Rename checkpoints, change their descriptions, move them to another key, and rotate their envelope keys. Listing and reading checkpoints follows their secret or file. |
| `checkpoint:delete` | `environments` / `filesystems` | Permanently delete checkpoints, and update checkpoint retention. Required for the Vault API's destroy.                                                                 |

### Encryption keys

A policy grants the [encryption key](../encryption.md) capabilities over its `encryption_keys` scope. `encryption_key:create` is global. They cannot be granted to devices.

| Capability                    | Scope             | Description                                                                                                                                                                                                                                                |
| ----------------------------- | ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `encryption_key:list`         | `encryption_keys` | List encryption keys with their names and status.                                                                                                                                                                                                          |
| `encryption_key:read`         | `encryption_keys` | Read full encryption key records and their usage.                                                                                                                                                                                                          |
| `encryption_key:create`       | None              | Create encryption keys.                                                                                                                                                                                                                                    |
| `encryption_key:update`       | `encryption_keys` | Change a key's cipher and relative Disk path. If held on every key, can also change the instance-wide [default key](../encryption.md#key-flags).                                                                                                           |
| `encryption_key:rename`       | `encryption_keys` | Rename encryption keys. Another Cicada Core may name a key in its `WrapKey` / `UnwrapKey` calls.                                                                                                                                                           |
| `encryption_key:initialize`   | `encryption_keys` | Load the key material.                                                                                                                                                                                                                                     |
| `encryption_key:uninitialize` | `encryption_keys` | Unload the key material.                                                                                                                                                                                                                                   |
| `encryption_key:rotate`       | `encryption_keys` | Rotate everything under the key onto another key. The client must also hold `encryption_key:attach` on the target key.                                                                                                                                     |
| `encryption_key:attach`       | `encryption_keys` | Reference the key from an environment, a filesystem, a checkpoint, a provider credential, a split key, or a rotation.                                                                                                                                      |
| `encryption_key:custody`      | `encryption_keys` | Take custody of the key, which covers moving it to another provider, changing the connection of the provider it lives on, changing a split key's parts, and its kms flag. See [Providers with keys on them](../encryption.md#providers-with-keys-on-them). |
| `encryption_key:delete`       | `encryption_keys` | Archive encryption keys.                                                                                                                                                                                                                                   |
| `encryption_key:restore`      | `encryption_keys` | Restore archived encryption keys.                                                                                                                                                                                                                          |
| `encryption_key:purge`        | `encryption_keys` | Permanently delete archived encryption keys.                                                                                                                                                                                                               |
| `encryption_key:wrap`         | `encryption_keys` | Use the key through `WrapKey` / `UnwrapKey`, while it holds the [`kms` flag](../encryption.md#cicada-as-a-kms). See [Cicada as a KMS](../encryption.md#cicada-as-a-kms).                                                                                   |

### Providers

The provider capabilities manage the [providers](../providers.md) over the `providers` scope. `provider:create` is global. They cannot be granted to devices.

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

The device capabilities reach the [devices](../setup/connect-devices.mdx) in scope of the policy's `managed_groups`, see [Identity scope](./index.md#identity-scope). They cannot be granted to devices.

| Capability          | Scope            | Description                                                                                         |
| ------------------- | ---------------- | --------------------------------------------------------------------------------------------------- |
| `device:list`       | `managed_groups` | List devices with their names, status, groups, mounts, and settings, without their keys.            |
| `device:read`       | `managed_groups` | Read full device records, their public keys, recovery keys and hook runs included.                  |
| `device:create`     | `managed_groups` | Create devices.                                                                                     |
| `device:update`     | `managed_groups` | Change a device's name, enabled state, groups, whitelist, key max age, and delete after disconnect. |
| `device:credential` | `managed_groups` | Set a device's public keys, and create and delete its recovery keys.                                |
| `device:command`    | `managed_groups` | Send devices the `ForceSync` and `RotateKey` commands.                                              |
| `device:delete`     | `managed_groups` | Delete devices.                                                                                     |

### Onboarding keys

The onboarding key capabilities reach the [onboarding keys](../setup/connect-devices.mdx#onboard-with-an-onboarding-key) in scope of the policy's `managed_groups`. See [Identity scope](./index.md#identity-scope). They cannot be granted to devices.

| Capability              | Scope            | Description                                                                                   |
| ----------------------- | ---------------- | --------------------------------------------------------------------------------------------- |
| `onboarding_key:list`   | `managed_groups` | List onboarding keys and the trusted issuer rules they bind to, without the keys' public key. |
| `onboarding_key:read`   | `managed_groups` | Read full onboarding key records, their public key included.                                  |
| `onboarding_key:create` | `managed_groups` | Create onboarding keys.                                                                       |
| `onboarding_key:update` | `managed_groups` | Update onboarding keys.                                                                       |
| `onboarding_key:delete` | `managed_groups` | Delete onboarding keys.                                                                       |

### Users

The user capabilities reach the [users](./index.md#users) without admin in scope of the policy's `managed_groups`, see [Identity scope](./index.md#identity-scope). They cannot be granted to devices.

| Capability        | Scope            | Description                                                                                                                              |
| ----------------- | ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `user:list`       | `managed_groups` | List other users' names and avatars.                                                                                                     |
| `user:read`       | `managed_groups` | Read the full records of users without admin.                                                                                            |
| `user:create`     | `managed_groups` | Create users without admin, their password included.                                                                                     |
| `user:update`     | `managed_groups` | Change a user's username, enabled state, groups, and whitelist.                                                                          |
| `user:assign`     | `managed_groups` | Add or remove the managed groups on any user, and list the members of those groups. See [Assigning groups](./index.md#assigning-groups). |
| `user:session`    | `managed_groups` | End another user's sessions.                                                                                                             |
| `user:credential` | `managed_groups` | Manage another user's API keys and signing keys.                                                                                         |
| `user:delete`     | `managed_groups` | Delete users.                                                                                                                            |

### Policies

The policy capabilities reach the [policies](./index.md#policies) in scope of the policy's `managed_groups`, see [Identity scope](./index.md#identity-scope). A lead reads and writes the policies of its own groups alone. They cannot be granted to devices.

| Capability      | Scope            | Description                                                                                                                                  |
| --------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `policy:read`   | `managed_groups` | List and read the policies of the managed groups and the groups they name, and inspect the access of the users and devices the caller reads. |
| `policy:create` | `managed_groups` | Create policies for the managed groups, granting no more than the caller holds. See [Identity scope](./index.md#identity-scope).             |
| `policy:update` | `managed_groups` | Update the policies of the managed groups, granting no more than the caller holds.                                                           |
| `policy:delete` | `managed_groups` | Delete the policies of the managed groups.                                                                                                   |

### Roles {#role-capabilities}

The role capabilities are global. They allow users to manage both the [built-in roles](./index.md#built-in-roles) and the [custom roles](./index.md#custom-roles). They cannot be granted to devices.

| Capability    | Scope | Description                                                                                                                                                                                                                                  |
| ------------- | ----- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `role:read`   | None  | List and read roles and the capabilities they hold. Required for `ListRoles` and `GetRole`.                                                                                                                                                  |
| `role:create` | None  | Create custom roles.                                                                                                                                                                                                                         |
| `role:update` | None  | Edit roles and reset built-in roles. The client must also hold `policy:update` reaching every policy granting the role, and themselves already be granted any new access the role change grants by the [subset rule](./index.md#delegation). |
| `role:delete` | None  | Delete custom roles. Built-in roles cannot be deleted.                                                                                                                                                                                       |

### Audit log

`log:read` is global. It allows clients to read the [audit logs](./audit-logs.md) only within the scope of what the client is granted by other policies, see [Viewing the audit trail](./audit-logs.md#viewing-the-audit-trail). It cannot be granted to devices.

| Capability | Scope | Description                                       |
| ---------- | ----- | ------------------------------------------------- |
| `log:read` | None  | Read the audit log and dashboard activity charts. |

### Search, dashboard, and archive

These reads grants are global. Each is restricted only to results within the scope of what the client is granted by other policies. The [`base` role / policy](./index.md#the-base-policy) grants these to all users by default. They cannot be granted to devices.

| Capability     | Scope | Description                                      |
| -------------- | ----- | ------------------------------------------------ |
| `search:read`  | None  | Search names across every kind of entity.        |
| `count:read`   | None  | Count entities for the dashboard.                |
| `health:read`  | None  | Read what needs attention on the dashboard.      |
| `archive:list` | None  | List archived resources in the archive overview. |

## Roles

| Role                  | Description                                                                                                                                                                         | Capabilities                                                                                                                                                                                                                                                                                                                                                      |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `base`                | Use search, the dashboard, and the archive overview.                                                                                                                                | `search:read`, `count:read`, `health:read`, `archive:list`                                                                                                                                                                                                                                                                                                        |
| `reader`              | Read secret values and file contents.                                                                                                                                               | `secret:list`, `secret:read`, `file:list`, `file:read`, `environment:list`, `mapping:list`, `filesystem:list`                                                                                                                                                                                                                                                     |
| `editor`              | Read and update existing secrets and files.                                                                                                                                         | `reader` + `secret:update`, `file:update`                                                                                                                                                                                                                                                                                                                         |
| `writer`              | Read, create, update, rename, move, archive, and restore secrets and files.                                                                                                         | `editor` + `secret:create`, `secret:rename`, `secret:move`, `secret:delete`, `secret:restore`, `file:create`, `file:rename`, `file:move`, `file:delete`, `file:restore`                                                                                                                                                                                           |
| `environment-manager` | Manage environments and secret mappings. Does not include purging or access to secret values.                                                                                       | `environment:list`, `environment:create`, `environment:update`, `environment:rename`, `environment:move`, `environment:attach`, `environment:delete`, `environment:restore`, `mapping:list`, `mapping:create`, `mapping:update`, `mapping:move`, `mapping:delete`, `encryption_key:list`, `encryption_key:attach`, `provider:list`, `provider:attach`             |
| `filesystem-manager`  | Manage filesystems. Does not include purging or access to file contents.                                                                                                            | `filesystem:list`, `filesystem:create`, `filesystem:update`, `filesystem:rename`, `filesystem:source`, `filesystem:delete`, `filesystem:restore`, `encryption_key:list`, `encryption_key:attach`, `provider:list`, `provider:attach`                                                                                                                              |
| `checkpoint-manager`  | Manage the checkpoints of secrets and files. Does not include access to secret values or file contents.                                                                             | `secret:list`, `file:list`, `environment:list`, `filesystem:list`, `checkpoint:update`, `checkpoint:delete`                                                                                                                                                                                                                                                       |
| `data-manager`        | Manage secrets, files, environments, filesystems, secret mappings, and checkpoints. Includes full read / write access to secret values and file contents. Does not include purging. | `writer`, `environment-manager`, `filesystem-manager`, `checkpoint-manager`                                                                                                                                                                                                                                                                                       |
| `key-manager`         | Manage encryption keys. Does not include purging, key custody, or use through `WrapKey` / `UnwrapKey`.                                                                              | `encryption_key:list`, `encryption_key:read`, `encryption_key:create`, `encryption_key:update`, `encryption_key:rename`, `encryption_key:initialize`, `encryption_key:uninitialize`, `encryption_key:rotate`, `encryption_key:attach`, `encryption_key:delete`, `encryption_key:restore`                                                                          |
| `provider-manager`    | Manage providers. Does not include purging.                                                                                                                                         | `provider:list`, `provider:read`, `provider:create`, `provider:update`, `provider:connect`, `provider:attach`, `provider:delete`, `provider:restore`                                                                                                                                                                                                              |
| `device-manager`      | Manage devices and onboarding keys.                                                                                                                                                 | `device:list`, `device:read`, `device:create`, `device:update`, `device:credential`, `device:command`, `device:delete`, `onboarding_key:list`, `onboarding_key:read`, `onboarding_key:create`, `onboarding_key:update`, `onboarding_key:delete`                                                                                                                   |
| `user-manager`        | Manage users. Does not include admins.                                                                                                                                              | `user:list`, `user:read`, `user:create`, `user:update`, `user:assign`, `user:session`, `user:credential`, `user:delete`                                                                                                                                                                                                                                           |
| `auditor`             | Read the audit log and the metadata of every entity. Does not include access to secret values or file contents.                                                                     | `base` + `log:read`, `secret:list`, `file:list`, `mapping:list`, `environment:list`, `filesystem:list`, `encryption_key:list`, `encryption_key:read`, `provider:list`, `provider:read`, `device:list`, `device:read`, `onboarding_key:list`, `onboarding_key:read`, `user:list`, `user:read`, `policy:read`, `role:read`                                          |
| `manager`             | Every capability, including purging and key custody.                                                                                                                                | `data-manager`, `key-manager`, `provider-manager`, `device-manager`, `user-manager`, `auditor` + `encryption_key:custody`, `encryption_key:wrap`, `secret:purge`, `file:purge`, `environment:purge`, `filesystem:purge`, `encryption_key:purge`, `provider:purge`, `policy:create`, `policy:update`, `policy:delete`, `role:create`, `role:update`, `role:delete` |
