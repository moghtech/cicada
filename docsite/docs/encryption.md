# Encryption Keys

All secret values and file contents are stored in the database **encrypted at rest**, using envelope encryption with **XChaCha20-Poly1305** or **AES-256-GCM**. Every secret, file, and checkpoint gets its own data key wrapped by a named **encryption key**.

The ciphertext in the database and the encryption key material are only useful together, so security can be improved by decentralizing their storage. Each storage boundary is an additional layer which must be compromised in order to decrypt data. To facilitate decentralization, keys can be sourced through a variety of methods, including from [external services](#external-keys), and can then be arbitrarily combined using [split keys](#split-keys).

```mermaid
flowchart LR
  Database -->|ciphertext| Items["Raw secrets / files"]
  K1["Key Source 1"] -->|holds| P1["Part 1"]
  K2["Key Source 2"] -->|holds| P2["Part 2"]
  P1 -->|combined| EK["Encryption Key"]
  P2 -->|combined| EK
  EK -->|encrypts| Items
```

## Key kinds

The kind determines the source of the encryption key.

| Kind                                                | Stored                                                                                                  | On Cicada Core restart                                                                                                                                                      |
| --------------------------------------------------- | ------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`Memory`](#memory-keys)                            | Cicada's process memory only. The key material is returned once at creation.                            | Data is not readable until the key is initialized by a client holding `encryption_key:initialize` on the keys scope.                                                        |
| [`Disk`](#disk-keys)                                | A file in Cicada's key directory, `/config/keys` by default, or at an absolute path on the Cicada host. | The key loads from the local disk and data is readable immediately.                                                                                                         |
| [`Database`](#database-keys) (**development only**) | The key's own database row.                                                                             | The key loads from the database and data is readable immediately.                                                                                                           |
| [`External`](#external-keys)                        | An external KMS or secret store.                                                                        | Depends on the [provider](./providers.md) configuration. Most setups initialize automatically. The exception is a provider whose credential is encrypted with a memory key. |
| [`Split`](#split-keys)                              | Key parts are stored encrypted on the database under their specified parent key.                        | Depends on the encryption keys of the shares. The key is initialized automatically when every part is initialized.                                                          |

## Key flags

A Cicada instance may hold only a single key with either of these flags at any given time. Enabling a flag on a new key disables it on the old key. The same key may hold both flags, as the [first key](#the-first-key) does.

- **Default key**: The UI auto selects this encryption key when creating new environments and filesystems. It is also used when no key is passed in the creation request. A client must hold `encryption_key:update` on all keys to change this flag. If no key has the flag, Cicada uses the earliest made key which is still enabled, and restoring an archived key which is older than that key requires `encryption_key:update` on all keys (because it changes the default key).
- **App key**: The key used to encrypt the [app secrets](#app-secrets), such as users' TOTP secrets and login provider client secrets.

## The first key

By default, Cicada creates a [disk key](#disk-keys) named **Local** on its first start against an empty database. This key is given both the _Default_ and the _App Key_ [flags](#key-flags), with its key file `Local.ec` generated in the key directory. An existing file there is used in place, as it is for any Disk key. The default key directory is `/config/keys` (the `keys` mount). The first key creation can be skipped with `skip_first_key_creation = true`.

```toml title="core.config.toml"
## The directory holding Disk key files.
## Must be persisted through a volume or bind mount.
key_directory = "/config/keys" # CICADA_KEY_DIRECTORY

## Start without a first key. The install then has no encryption
## key until a client holding 'encryption_key:create' creates one.
## For use with Terraform.
skip_first_key_creation = false # CICADA_SKIP_FIRST_KEY_CREATION
```

## Memory keys

Cicada either generates the 32-byte key material or accepts existing material you supply. Cicada returns the material **once** in the creation response and stores it in its process memory only. Make sure to store it yourself in a password manager, KMS, or hardware token, since **it cannot be retrieved again**. After every Cicada restart, a client holding `encryption_key:initialize` on the key's scope has to **initialize the key** by providing the key material through the UI or an API call.

```hcl
resource "terraform_data" "prod_key_version" {
  input = 1 # bump to rotate the key, see Rotation
}

resource "cicada_encryption_key" "prod" {
  name = "prod-v${terraform_data.prod_key_version.input}"
  kind = "Memory"
  # Cicada generates the 32-byte key material.
  # Terraform keeps it in the state as generated_key.
  keep_generated_key = true

  # Rotation: a new version replaces the key. The replacement is
  # created and every reference re-pointed before the old key is
  # deleted.
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.prod_key_version]
  }
}

# Initialize the key with this after every Cicada restart:
# tofu output -raw prod_key
output "prod_key" {
  value     = cicada_encryption_key.prod.generated_key
  sensitive = true
}
```

:::warning
Terraform keeps the key material in its state, so [protect the state accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data).
:::

- **Before it is initialized**, data bound to it cannot be read or written. Devices reading affected environments or filesystems fail to receive contents.
- The key material submitted during initialization is verified against an encrypted blob stored during key creation. Invalid key material will fail to initialize.
- A client holding `encryption_key:uninitialize` can also **uninitialize** a key, which drops it from Cicada's memory without a restart. Data encrypted with the key is no longer readable after the key is uninitialized. Every [split key](#split-keys) parented by the key is uninitialized as well.

## Disk keys

Disk keys load from a base64url-encoded key file. The file lives in Cicada's **key directory** unless an admin names an absolute path on the Cicada host. An existing file is used as is. Otherwise Cicada generates a key (or accepts one you supply) and writes it there, readable only by the Cicada process user.

```toml title="core.config.toml"
## The directory holding Disk key files.
## Must be persisted through a volume or bind mount.
key_directory = "/config/keys" # CICADA_KEY_DIRECTORY
```

```hcl
resource "terraform_data" "bootstrap_key_version" {
  input = 1 # bump to rotate the key, see Rotation
}

resource "cicada_encryption_key" "bootstrap" {
  name = "bootstrap-v${terraform_data.bootstrap_key_version.input}"
  kind = "Disk"
  # Path is optional, it is inferred from the name: '<name>.ec'.
  # It is relative to the configured key_directory (/config/keys).
  # This key is stored at /config/keys/bootstrap-v1.ec.
  # An explicit path carries the version too: no two keys share a file.
  path = "bootstrap-v${terraform_data.bootstrap_key_version.input}.ec"

  # Rotation: a new version replaces the key. The replacement is
  # created and every reference re-pointed before the old key is
  # deleted.
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.bootstrap_key_version]
  }
}
```

- **Loads by itself**, with no initialization step. The key material is checked against the verification blob each time, so a swapped or corrupted file is rejected.
- **The `path` is optional.** Left out, the file is named after the key (`<name>.ec` in the key directory).
- **No two keys share a key file**, archived keys included. A key created with the name of an archived key is refused with `409`. Restore the archived key instead, or use another `path`.
- **With the key directory and the database on different systems**, a single compromised system alone is not enough to decrypt the data.
- **Changing the `path` points the key at another file.** The file must already hold this key's material, verified like a pre-existing file at creation. Otherwise the change is refused with `400`. Renaming a key does not move its file.

## Database keys

Database keys store the base64-encoded master key in the database row itself. They load automatically, with no initialization step after restarts.

:::danger
Database keys are an **unsafe development convenience, not for production**. The master key sits next to the data it encrypts, so database access means plaintext access.
:::

## External keys

**External** keys are loaded from **outside Cicada**. Each one lives on a [provider](./providers.md), the connection to an external KMS or secret store, configured once with its endpoint and credential. The key's `provider` names it, and a provider whose kind serves no encryption keys is refused with `400`. One provider may serve any number of encryption keys, next to the secrets and filesystems its kind serves.

The provider's credential is stored encrypted under a **bootstrap key**, read from a file on the Cicada host, or replaced by a workload identity. The bootstrap key is the default key unless `encryption_key` names another, and its kind sets the posture of every key on the provider. A `Memory` bootstrap key keeps them unloadable after a restart until it is initialized, a `Disk` one loads them automatically, and an `External` one chains providers. See [Credentials](./providers.md#credentials) and [Bootstrap keys and chains](./providers.md#bootstrap-keys-and-chains).

### For all external keys

- **Save the key creation response as a backup.** The response of `CreateEncryptionKey` carries the raw 32-byte master key, base64url encoded, in its `key` field. This is the only time Cicada hands it out. It is your disaster-recovery backup for the day the provider, or your access to it, goes away. Terraform keeps it in the state as the sensitive `generated_key` when the `cicada_encryption_key` sets `keep_generated_key = true`.
- **One provider round trip per key**. Keys are loaded into memory at startup. A key that fails to load shows _Uninitialized_ and retries on first use.
- **Initialize** accepts the backed up key when the provider is unreachable or gone. Cicada verifies it against the verification blob first.
- **Uninitialize** drops the cached key, forcing a fresh load and permission check through the provider on the next use. Revoking the credential's access prevents loading after the next restart or uninitialize. A running Cicada keeps its cached copy until then. Uninitializing the provider's bootstrap key unloads the External key too.
- **Moving a key to another provider** of the same kind requires `encryption_key:custody` on the key, and `provider:attach` on the new provider.
- **Changing the connection settings** of an external provider which keys are already attached to also requires `encryption_key:custody` on every one of the attached keys. See [Providers with keys on them](#providers-with-keys-on-them).

### Providers with keys on them

An external key is loaded through a request to the provider endpoint, and the response contains the key itself. The provider could be updated to point at a compromised endpoint, which could relay the load and read the key off the response. Because of this, when providers are used to load keys, provider endpoint update access is additionally restricted only to the purpose-made [`encryption_key:custody` capability](./access-control/roles-and-capabilities.md#encryption-keys). Any client trying to update a provider's endpoint must also hold this capability on all the attached encryption keys in order for the update to be accepted.

- **Changing the connection or credential** of a provider keys live on, archived keys included, requires `encryption_key:custody` on every key on it. `provider:connect` alone gets `403`.
- **Moving a key to another provider** (`provider` on `UpdateEncryptionKey`) requires `encryption_key:custody` on the key for the same reason. It also requires `provider:attach` on the new provider. Sending the current provider is no move.
- **No built-in role besides `manager` holds custody.** Grant it only when required, since it decides who may put a server of their own in a key's loading path.
- **A provider the [app key](#app-secrets) loads through** requires an [admin](./access-control/index.md#admin-only-capabilities) for every sensitive change.

### Cicada keys

Anchor to an encryption key on **another Cicada Core** through a [Cicada provider](./providers.md#cicada). The remote then acts [as a KMS](#cicada-as-a-kms) for the local through its `WrapKey` / `UnwrapKey` API. At creation, the local Cicada generates the master key (or accepts the one you supply) and has the remote key wrap it. The local Cicada stores only the wrapped blob. On first use after each restart, the blob is unwrapped by the remote Cicada, checked against the verification blob, and cached in memory. There is no manual initialization step, and a stolen database is useless without access to the remote Cicada.

```mermaid
sequenceDiagram
  participant L as Local Cicada
  participant R as Remote Cicada
  Note over R: a key holding the kms flag
  Note over L: CreateEncryptionKey on a Cicada provider
  L->>R: WrapKey (master key, context)
  R-->>L: wrapped blob, the only thing stored here
  Note over L: each load after a restart
  L->>R: UnwrapKey (blob, context)
  R-->>L: master key, verified and cached
  Note over R: every call lands in the audit trail
```

#### Settings

The remote Cicada's address and credential are set up once as a [Cicada provider](./providers.md#cicada).

| Setting                              | Meaning                                                                                                                                                    |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Remote Encryption Key** (`key_id`) | The encryption key on the remote Cicada by name or id. This key wraps the local key. It must hold the [`kms` flag](#cicada-as-a-kms) on the remote Cicada. |

#### Terraform example

```hcl
# On the REMOTE Cicada: a dedicated key flagged for the WrapKey / UnwrapKey api.
# Never rotated by replacement: what is wrapped under it only unwraps with it.
resource "cicada_encryption_key" "kek" {
  name = "kek"
  kind = "Disk"
  kms  = true # Must be set to enable the KMS API
}

# On LOCAL Cicada: wrap External keys under the remote key named by key_id,
# through a Cicada provider connected as one of the remote's users.
resource "terraform_data" "wrapped_key_version" {
  input = 1 # bump to rotate the key, see Rotation
}

resource "cicada_encryption_key" "wrapped" {
  name        = "prod-v${terraform_data.wrapped_key_version.input}"
  kind        = "External"
  provider_id = cicada_provider.upstream.id # see Providers
  key_id      = "kek"                       # the remote key by id or name
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.wrapped_key_version]
  }
}
```

#### Additional notes

- The provider acts on the remote as one of that Cicada's users, see [the Cicada provider](./providers.md#cicada). That user must have `encryption_key:wrap` on the remote key to use the KMS API. Grant it through a [policy](./access-control/index.md#policies) that names the [`encryption_key:wrap` capability](./access-control/roles-and-capabilities.md#encryption-keys) and the target encryption key.
- The create response returns the raw key **once**. Save it as a disaster-recovery backup for **Initialize**, following the steps under [For all external keys](#for-all-external-keys), in case the remote Cicada is not accessible.
- Every wrap and unwrap lands in the remote's [audit trail](./access-control/audit-logs.md) and names the key.

:::warning
Deleting the wrapping key on the remote Cicada, or unsetting its `kms` flag there, makes this key unloadable. Without the backed up create-response key, the data may not be recoverable. Archiving the remote key only pauses wrap and unwrap until it is restored. Archiving or deleting the key here never touches the remote one. Treat the remote key's lifecycle as part of your [backup plan](./setup/backup.md).
:::

### Vault / OpenBao keys

External keys on a Vault provider store the key material in the `key` field of a KV version 2 secret in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) (identical API). On first use after each restart, the key is fetched through the Vault REST API, checked against the verification blob, and cached in memory. There is no initialization step, and a stolen database is useless without access to your Vault.

#### Settings

The provider's address, namespace, KV mount, and credential are set up once as a [Vault / OpenBao provider](./providers.md#vault--openbao). The key just adds the specific KV path.

| Setting                          | Meaning                                                                                  |
| -------------------------------- | ---------------------------------------------------------------------------------------- |
| **KV Path** (`path`, on the key) | The KV v2 location to hold the key, as `mount/sub/path`, eg. `secret/cicada/master-key`. |

#### Terraform example

```hcl
resource "terraform_data" "vault_key_version" {
  input = 1 # bump to rotate the key, see Rotation
}

resource "cicada_encryption_key" "vault" {
  name        = "prod-v${terraform_data.vault_key_version.input}"
  provider_id = cicada_provider.vault.id
  # The KV v2 location holding the key: loaded when a secret with a
  # `key` field already exists there, or created otherwise. It carries
  # the version too, or the new key would load the old one.
  path = "secret/cicada/master-key-v${terraform_data.vault_key_version.input}"
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.vault_key_version]
  }
}
```

#### Additional notes

- Unlike on the other provider kinds, an valid secret which already exists at the specified path will be accepted, similar to [Disk keys](#disk-keys). Otherwise a new secret is created holding the key.
- Nothing is ever written over. An existing secret without a `key` field, or one whose current version is deleted or destroyed, is refused on creation. Pick another `path`.

:::warning
Deleting the KV secret makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada does not touch the Vault secret, so clean it up in Vault when the key is permanently deleted.
:::

:::info
The provider's identity needs `read` and `create` on the key's KV path. See [Vault policy](./providers.md#vault-policy).
:::

### OpenStack Key Manager (Barbican) keys

External keys on a Barbican provider store the master key as a secret in an [OpenStack Key Manager](https://docs.openstack.org/barbican/latest/). On first use after each restart, the key is fetched through the Key Manager REST API, checked against the verification blob, and cached in memory. There is no initialization step, and a stolen database is useless without access to your OpenStack project.

#### Terraform example

The provider is set up once under [OpenStack Key Manager (Barbican)](./providers.md#openstack-key-manager-barbican). The key needs no settings beyond it.

```hcl
resource "terraform_data" "barbican_key_version" {
  input = 1 # bump to rotate the key, see Rotation
}

resource "cicada_encryption_key" "barbican" {
  name        = "prod-v${terraform_data.barbican_key_version.input}"
  provider_id = cicada_provider.barbican.id # see Providers; no key settings beyond the provider
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.barbican_key_version]
  }
}
```

#### Additional notes

- A Barbican external key needs no configuration beyond the provider. The secret is created in the Key Manager under the key's name, and only its ref is stored.
- Unlike on OVH KMS, you may supply a pre-existing `key` at creation.

:::warning
Deleting the secret in the Key Manager (or losing the OpenStack project holding it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada never touches the Barbican secret, so clean it up in OpenStack when the key is permanently deleted.
:::

### OVH KMS keys

External keys on an OvhKms provider combine the automatic loading of Disk keys with the off-host security of Memory keys. They anchor to a service key in an [OVHcloud KMS](https://www.ovhcloud.com/en/identity-security-operations/key-management-service/). At creation, the 32-byte master key is generated inside the KMS and returned both in plaintext and **wrapped** by your service key. The database stores only the wrapped blob. The plaintext key lives in Cicada's memory alone, loaded at creation and again on first use after each restart, when the blob is unwrapped through the KMS REST API and checked against the verification blob. There is no initialization step, and a stolen database is useless without access to your KMS.

#### Settings

The provider's endpoint, KMS domain, and credential are set up once under [OVH KMS](./providers.md#ovh-kms). The key adds the service key.

| Setting                                | Meaning                                                                                                                                     |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| **Service Key** (`key_id`, on the key) | The id of the KMS service key wrapping the master key. Fixed at creation, since the wrapped blob only unwraps there. `path` does not apply. |

#### Terraform example

```hcl
# Create an encryption key using an OvhKms provider
resource "terraform_data" "ovh_key_version" {
  input = 1 # bump to rotate the key, see Rotation
}

resource "cicada_encryption_key" "ovh" {
  name               = "prod-v${terraform_data.ovh_key_version.input}"
  provider_id        = cicada_provider.ovh.id                 # see Providers
  key_id             = "7c6b5a49-3827-4605-b4e3-d2c1b0a99887" # the service key wrapping the master key
  keep_generated_key = true                                   # keep the disaster-recovery copy in the state as generated_key (sensitive)
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.ovh_key_version]
  }
}
```

:::warning
`keep_generated_key` puts the master key in the Terraform state, so [protect it accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data). Without it, a key Terraform creates has no backup.
:::

:::warning
Deleting or deactivating the service key in the OVHcloud KMS makes the wrapped master key permanently unrecoverable. Every Cicada key wrapped by it dies with it, once the cached copy drops. Treat the KMS service key's lifecycle as part of your [backup plan](./setup/backup.md).
:::

## Split keys

**Split keys** assemble their key material from two or more parent keys. The key is initialized only when all parent keys are initialized. Any attacker needs to compromise _all_ parent keys _plus_ the database ciphertext in order to decrypt the data.

```hcl
# Part one: a Memory key, initialized after every Cicada restart.
resource "cicada_encryption_key" "memory_part" {
  name               = "memory-part"
  kind               = "Memory"
  keep_generated_key = true # see Memory keys
  lifecycle { create_before_destroy = true }
}

# Part two: a KV v2 secret in a remote Vault.
resource "cicada_encryption_key" "vault_part" {
  name        = "vault-part"
  kind        = "External"
  provider_id = cicada_provider.vault.id # see Providers
  path        = "secret/cicada/vault-part"
  lifecycle { create_before_destroy = true }
}

# Create the split key
resource "cicada_encryption_key" "prod" {
  name = "prod"
  kind = "Split"
  # Accepts up to 8 parts
  parts = [
    cicada_encryption_key.memory_part.id,
    cicada_encryption_key.vault_part.id,
  ]
  lifecycle { create_before_destroy = true }
}
```

- **A split key accepts 2 to 8 distinct parts** of any kind, including other split keys. A part cannot load through its own split key, with such loops rejected with `400`.
- **A split key creation response holds no key material.**
- **A split key cannot load without all its parts.** Cicada keeps no other copy of the key material. If you cannot get one part back, you cannot decrypt the data again. Make a backup of each part before you encrypt data with the split key, or this risk is assumed to be intentional (such as when key parts are held by multiple independant organizations).
- **A `key` provided at creation** is accepted, but whoever provided it could save it elsewhere in its entirety. Leave it out so no single party holds the whole key material at rest.
- **Creating a split key** requires `encryption_key:create`. The client must also hold `encryption_key:attach` on each part. Every part must be loaded.
- **The split key is initialized** only when every parent key is initialized.
- **Uninitializing any key** also uninitializes every key that loads through it. These include the split keys it is a part of and the External keys behind a provider it bootstraps. The response lists them as `dependents`.
- **The [app key](#app-secrets)** may be a split key.
- **See [Rotating split keys](#rotating-split-keys)** for details on rotation.

### Split control

When two or more people can each hold a `Memory` key part, no single holder can initialize the split key alone.

1. Each holder creates their own Memory key. A create response returns the key material only to whoever created the key.
2. An operator holding `encryption_key:attach` on both keys creates the split key over them.
3. After every restart, each holder initializes their own part. The split key loads right after the second one.

:::note
Neither key holder should be granted `encryption_key:custody` on the split key. Custody would let them re-split it onto keys of their own.
:::

## Cicada as a KMS

This is the other side of a [Cicada key](#cicada-keys). Any Cicada instance serves as a KMS for encryption keys holding the **`kms` flag**. Any number of keys can hold the flag.

Setting or unsetting the kms flag, as well as uninitializing, archiving, or purging a kms-flagged key, require [`encryption_key:custody`](./access-control/roles-and-capabilities.md#encryption-keys) on the key's scope.

```hcl
resource "cicada_encryption_key" "kek" {
  name = "kek"
  kind = "Disk"
  kms  = true # Must be set to enable the KMS API
}
```

:::warning
Use caution when deleting `kms` encryption keys. When a key encrypts data _locally_, Cicada will not allow it to be deleted, as it would leave the data unreadable. Data must be rotated to another encryption key before it can be deleted. Remote data encrypted with a `kms` key has no such protections, so it is up to Cicada operators to ensure remote data is rotated to a new encryption key before the old key is deleted.
:::

### Curl example

```bash
# WrapKey: plaintext is standard base64 decoding to at most 512 bytes.
# For key material, not bulk data. `context` is optional, at most 256 bytes.
curl -X POST https://cicada.example.com/read/WrapKey \
  -H "X-Api-Key: $CICADA_API_KEY" -H "X-Api-Secret: $CICADA_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "key": "kek", "plaintext": "<base64 key material>", "context": "core-b/prod" }'
# => { "blob": "ck1:..." }   an opaque string of at most 8 KiB; the caller keeps it

# UnwrapKey: The same key and context, byte for byte.
curl -X POST https://cicada.example.com/read/UnwrapKey \
  -H "X-Api-Key: $CICADA_API_KEY" -H "X-Api-Secret: $CICADA_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "key": "kek", "blob": "ck1:...", "context": "core-b/prod" }'
# => { "plaintext": "<base64 key material>" }
```

:::info
The `plaintext` is never stored by Cicada, nor revealed in any logs.
:::

### Access control

In addition to being limited to keys with `kms = true`, KMS API access is also restricted to users holding `encryption_key:wrap` on the key's scope. The remote user must be granted access through a [policy](./access-control/index.md#policies) naming the capability and the encryption key (see example below). Every KMS API request (including refusals) is recorded in the [audit trail](./access-control/audit-logs.md), naming the user and key. The plaintext is never stored in the database or exposed through any logs.

```hcl
# The remote user of a consuming Cicada uses the key through a policy.
resource "cicada_policy" "core_b_kms" {
  name            = "core-b-kms"
  groups          = ["kek"]
  capabilities    = ["encryption_key:wrap"]
  encryption_keys = [cicada_encryption_key.kek.id]
}

resource "cicada_user" "core_b" {
  username = "core-b"
  groups   = ["kek"]
}
```

:::tip
Dedicate specific keys to use with the KMS API. Serving other Cicadas from a key which encrypts its own data will couple the key management and operations, while a dedicated key can be archived, rotated, or retired independently.
:::

## App secrets

**App secrets** include the client secrets of [stored login providers](./setup/authentication.mdx#stored-on-the-database), users' TOTP two-factor secrets, and the Mogh supporter key. They are stored on the database with envelope encryption, just like secrets and files. Rather than manage each of these resources encryption key individually, they all use the encryption key with the [_App Key_ flag](#key-flags).

```hcl
resource "terraform_data" "app_key_version" {
  input = 1 # bump to rotate the key, see Rotation
}

resource "cicada_encryption_key" "app" {
  name = "app-v${terraform_data.app_key_version.input}"
  kind = "Disk"
  app  = true # Set as the app key. A replacement takes the flag along.
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.app_key_version]
  }
}
```

:::info
A new install's [first key](#the-first-key) holds the _App Key_ flag.
:::

:::warning
When using a **Memory** app key, an External key whose provider chain ends at a Memory key, or a [split key](#split-keys) with such a part:

If the key is not initialized (such as after a restart), TOTP codes cannot be checked and stored login providers show as disabled. Make sure there is a way for a user holding `encryption_key:initialize` to initialize the key, such as a password login with a passkey, an API or signing key, or a login provider in the Cicada config file instead of the database.
:::

## Rotation

Rotating a resource to a different key re-encrypts only the wrapped data keys, not the data, so rotation is cheap. Checkpoints rotate with their resource, so history is never stranded on an old key. Both keys must be initialized to rotate.

```bash
# Move everything encrypted with `from` onto `to`, archived items included.
curl -X POST https://cicada.example.com/write/RotateEncryptionKey \
  -H "X-Api-Key: $CICADA_API_KEY" -H "X-Api-Secret: $CICADA_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "from": "enckey_...", "to": "enckey_..." }'
# => { "filesystems": 2, "environments": 3, "nodes": 41, "secrets": 17, "checkpoints": 120,
#      "providers": 1, "login_providers": 1, "users": 4, "supporter_key": 1, ... }
```

- **Rotate per filesystem.** Changing a filesystem's key rotates every file on it, archived files and checkpoints included. A rotation that fails part way leaves the rest on their previous keys, and flags the filesystem unhealthy with the unrotated count. Saving the key again rotates the remainder. Terraform does so on the next apply, see [Filesystems](./filesystems.md#encryption-key).
- **Bulk move.** `RotateEncryptionKey` moves everything at once between encryption keys, effectively "rotating" the encryption layer. It requires `encryption_key:rotate` on the current key and `encryption_key:attach` on the new one.

### Terraform example

In [Terraform](./integrations/terraform.md), `lifecycle { create_before_destroy = true }` on every `cicada_encryption_key` makes a replacement create the new key, re-point every `encryption_key` reference, and delete the old key last.

A version number in the configuration can trigger that replacement. The built-in `terraform_data` resource holds the version, and the key's `replace_triggered_by` replaces the key when it changes. The key's `name` (and in some cases `path`) must carry the version too, since both keys exist while the rotation is happening, and key names have to be unique.

```hcl title="Before"
resource "terraform_data" "main_key_version" {
  input = 1 # bump to rotate the key
}

resource "cicada_encryption_key" "main" {
  # The path follows the name, main-v1.ec, main-v2.ec, and so on
  name = "main-v${terraform_data.main_key_version.input}"
  kind = "Disk"
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.main_key_version]
  }
}

resource "cicada_environment" "prod" {
  name           = "prod"
  # Environments and Filesystems using the key
  # keep the same reference 'cicada_encryption_key.main.id'
  encryption_key = cicada_encryption_key.main.id
}

resource "cicada_filesystem" "app" {
  name           = "app"
  encryption_key = cicada_encryption_key.main.id
}
```

To rotate, bump the version in a commit. Nothing else in the configuration changes.

```hcl title="After"
resource "terraform_data" "main_key_version" {
  input = 2 # bump to rotate the key
}
```

The next `tofu apply` runs in three steps.

1. Terraform creates the key `main-v2`, with a new key file.
2. It updates `prod` and `app` to the new key. Cicada rotates their secrets, files, and checkpoints onto `main-v2`.
3. It deletes `main-v1` last, which moves it to the Archive.

The delete of `main-v1` is refused while anything else still uses it, such as resources outside the configuration. Move those with a [bulk move](#rotation), then apply again.

<details>
<summary>Add versioning to an existing key</summary>

To add versioning to an existing key, first apply the `terraform_data` resource and the new versioned name, then add `replace_triggered_by` in a second apply.

```hcl title="Before"
resource "cicada_encryption_key" "main" {
  name = "main"
  kind = "Disk"
  lifecycle { create_before_destroy = true }
}
```

The first apply adds the version and renames the key. A rename changes the key in place, and a Disk key keeps the same key file, `main.ec`.

```hcl title="First apply"
resource "terraform_data" "main_key_version" {
  input = 1 # bump to rotate the key
}

resource "cicada_encryption_key" "main" {
  name = "main-v${terraform_data.main_key_version.input}" # renamed in place to main-v1
  kind = "Disk"
  lifecycle { create_before_destroy = true }
}
```

The second apply adds the trigger. Its plan shows no changes.

```hcl title="Second apply"
resource "terraform_data" "main_key_version" {
  input = 1 # bump to rotate the key
}

resource "cicada_encryption_key" "main" {
  name = "main-v${terraform_data.main_key_version.input}"
  kind = "Disk"
  lifecycle {
    create_before_destroy = true
    # Add this after the terraform_data / key rename is applied
    replace_triggered_by  = [terraform_data.main_key_version]
  }
}
```

From then on, bumping the version rotates the key as above. The first rotation creates `main-v2`, with its own key file `main-v2.ec`.

</details>

### Rotating split keys

A split key can be rotated in two ways. Each parent key has its own version number in the Terraform configuration as above.

- **Rotating a part** replaces one parent key. Cicada re-splits the key material across the new set of parts. The split key keeps its id and key material, so the data encrypted with it is not touched.
- **Rotating the split key** replaces the key material itself. A new split key is created over the same parts, and the data is rotated onto it.

```hcl title="Before"
resource "cicada_encryption_key" "memory_part" {
  name               = "memory-part"
  kind               = "Memory"
  keep_generated_key = true # see Memory keys
  lifecycle { create_before_destroy = true }
}

resource "terraform_data" "vault_part_version" {
  input = 1 # bump to rotate this part
}

resource "cicada_encryption_key" "vault_part" {
  name        = "vault-part-v${terraform_data.vault_part_version.input}"
  kind        = "External"
  provider_id = cicada_provider.vault.id # see Providers
  # The path carries the version too, see Vault / OpenBao keys
  path = "secret/cicada/vault-part-v${terraform_data.vault_part_version.input}"
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.vault_part_version]
  }
}

resource "terraform_data" "prod_key_version" {
  input = 1 # bump to rotate the split key
}

resource "cicada_encryption_key" "prod" {
  name = "prod-v${terraform_data.prod_key_version.input}"
  kind = "Split"
  # The references follow a rotated part.
  # A change of parts re-splits the key in place.
  parts = [
    cicada_encryption_key.memory_part.id,
    cicada_encryption_key.vault_part.id,
  ]
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.prod_key_version]
  }
}
```

To **rotate a part**, bump the part's version.

```hcl title="Rotate a part"
resource "terraform_data" "vault_part_version" {
  input = 2 # bump to rotate this part
}
```

The next `tofu apply` runs in three steps.

1. Terraform creates the key `vault-part-v2` with a new secret in Vault.
2. It updates the `parts` of `prod-v1` in place. Cicada re-splits the same key material across the parent keys `memory-part` and the new `vault-part-v2` .
3. Deletes `vault-part-v1` last.

To **rotate the split key itself**, bump the split key's version.

```hcl title="Rotate the split key"
resource "terraform_data" "prod_key_version" {
  input = 2 # bump to rotate the split key
}
```

The next `tofu apply` for this also runs in three steps.

1. Terraform creates the split key `prod-v2` with the same parent parts.
2. Cicada re-encrypts all `prod-v1` data under `prod-v2`.
3. Deletes `prod-v1` last.

**Both versions can be bumped in the same apply.**

## Ciphers

Keys can be configured to encrypt with one of two AEAD ciphers. The cipher can be changed at any time with `UpdateEncryptionKey`, on the key page, or with [Terraform](./integrations/terraform.md#encryption-keys-and-rotation). A change re-encrypts everything under the key with the new cipher. Both ciphers use the same 32-byte master key, so the key material (ie. used for initialization) stays the same.

| `cipher`                      | Notes                                                                                                                                                                                                                                                                                                                   |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `XChaCha20Poly1305` (default) | 192-bit random nonces, fast in software on every CPU.                                                                                                                                                                                                                                                                   |
| `Aes256Gcm`                   | AES-256-GCM, hardware accelerated where AES-NI is available. Its 96-bit random nonces bound one key to roughly 2^32 encryptions. Every secret, file, and checkpoint is one wrap of the master key, so rotate the master key (`RotateEncryptionKey` onto a fresh key) before a single key approaches billions of writes. |

Every ciphertext (secret, file, or credential) carries a **format marker** naming the cipher it was produced with. Decryption follows the marker, not the key's current setting. A key's data can mix both ciphers while a change is underway, and all of it stays readable.

## Bound ciphertexts

Every ciphertext is encrypted with the `id` of the row holding it as its `associated data`, so it only decrypts at the `id` it was written. A direct write to the database which copies a ciphertext onto another row, like an old checkpoint over a secret's current value, will then fail to decrypt.

| Ciphertext                                                                    | Bound to                                                                                                                                       |
| ----------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| A file's contents                                                             | The file's id                                                                                                                                  |
| A secret's value                                                              | The secret's id                                                                                                                                |
| A checkpoint's data                                                           | The checkpoint's own id, not its secret's or file's. Each checkpoint is encrypted on its own and is not just a copy of the current ciphertext. |
| A provider credential, a login provider's client secret, a user's TOTP secret | The provider's or user's id                                                                                                                    |
| A share of a [split key](#split-keys)                                         | The share's own id, behind a prefix that sets it apart from every other ciphertext                                                             |

[Restoring a checkpoint](./checkpoints.md) decrypts the data back under its own id, and writes the re-encrypted value to the secret or file, so ciphertext always stays bound to its row id. Similarly, key rotations will rewrap a data key with the same associated data it was wrapped with, so whatever bindings the data had before rotation are preserved.

## Archiving keys

Archiving a key is blocked while any non-archived resources reference it. [Bulk move](#rotation) everything onto another key first. Deleting an **archived** key removes it permanently.

- **A part of an active [split key](#split-keys)** counts as in use. A bulk move off the part moves its share onto the target too.
- **A part of any split key** cannot be deleted permanently, archived split keys included.
- **Restoring an archived split key** requires its parts to be active. Otherwise the restore is refused with `409`.
- **Restoring an archived key** which would become the default key, as no key has the [default flag](#key-flags) and it is older than the active keys, requires `encryption_key:update` on all keys. A batch restore leaves such a key out.
