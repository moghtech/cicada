# Encryption Keys

All secret values and file contents are stored in the database **encrypted at rest**, using envelope encryption with **XChaCha20-Poly1305** or **AES-256-GCM**. Every secret, file and checkpoint gets its own data key, wrapped by a named **encryption key**. Admins manage keys in the UI, over the API, or with Terraform. You can encrypt everything under one key, or point different filesystems and environments at different keys. For example, a separate key for `prod` that only production operators initialize.

```mermaid
flowchart LR
  Mem["Core memory"] -->|holds| MK
  Disk["Core host disk"] -->|holds| MK
  KMS["External KMS"] -->|holds| MK
  MK["Encryption key"] -->|wraps| DK["Data key"]
  DK -->|encrypts| Items["Secrets / files / checkpoints"]
```

:::info
The ciphertext in the database and the encryption key material are only useful together. Database contents cannot be read without the key. The key reveals nothing without the database contents. Any attacker needs both in order to gain access to the encrypted contents. Storing the two seperately (different hosts, providers, access rules) should be preferred, so a single breach only compromises one of the two and does not reveal the encrypted contents.
:::

## Key flags

A Cicada instance holds only a single key with each of these flags at any given time. Enabling a flag on a new key disables it on the old key. The same key may hold both flags, as the [first key](#the-first-key) does.

- **Default key**: The UI auto selects this encryption key when creating new environments and filesystems. It is also used when no key is passed in the creation request.
- **App key**: The key used to encrypt the [app secrets](#app-secrets), such as users' TOTP secrets and login provider client secrets.

## Key kinds

The kind determines the source of the encryption key.

| Kind                                                | Stored                                                                                              | On Cicada Core restart                                                                                                                                                      |
| --------------------------------------------------- | --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`Memory`](#memory-keys)                            | Core's process memory only. The key material is returned once at creation.                          | Data is not readable until an admin initializes the key (`InitializeEncryptionKey`).                                                                                        |
| [`Disk`](#disk-keys)                                | A file in Core's key directory, `/config/keys` by default, or at an absolute path on the Core host. | The key loads from the local disk and data is readable immediately.                                                                                                         |
| [`Database`](#database-keys) (**development only**) | The key's own database row                                                                          | The key loads from the database and data is readable immediately                                                                                                            |
| [`External`](#external-keys)                        | An external KMS or secret store                                                                     | Depends on the [provider](./providers.md) configuration. Most setups initialize automatically. The exception is a provider whose credential is encrypted with a memory key. |

## The first key

By default, Core creates a [disk key](#disk-keys) named **Local** on its first start against an empty database. This key is given both the _Default_ and the _App Key_ [flags](#key-flags), with its key file `Local.ec` generated in the key directory. An existing file there is used in place, as it is for any Disk key. The default key directory is `/config/keys` (the `keys` mount). The first key creation can be skipped with `skip_first_key_creation = true`.

```toml title="core.config.toml"
## The directory holding Disk key files.
## Must be persisted through a volume or bind mount.
key_directory = "/config/keys" # CICADA_KEY_DIRECTORY

## Start without a first key. The install then has no encryption
## key until an admin creates one. For use with Terraform.
skip_first_key_creation = false # CICADA_SKIP_FIRST_KEY_CREATION
```

## Memory keys

Cicada either generates the 32-byte key material or accepts existing material you supply. Core returns the material **once** in the creation response and stores it in its process memory only. Make sure to store it yourself in a password manager, KMS, or hardware token, since **it cannot be retrieved again**. After every Cicada restart, an admin has to **initialize the key** by providing the key material through the UI or an API call.

```hcl
resource "cicada_encryption_key" "prod" {
  name = "prod"
  kind = "Memory"
  # Cicada generates the 32-byte key material.
  # Terraform keeps it in the state as generated_key.
  keep_generated_key = true

  # Required for rotation: the replacement is created and every
  # reference re-pointed before the old key is deleted.
  lifecycle { create_before_destroy = true }
}

# Initialize the key with this after every Core restart:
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
- An admin can also **uninitialize** a key (`UninitializeEncryptionKey`), which drops it from Core's memory without a restart. Data encrypted with the key is no longer readable, just as after a restart.

## Disk keys

Disk keys load from a base64url-encoded key file. The file lives in Core's **key directory** unless a super admin names an absolute path on the Core host. An existing file is used as is. Otherwise Cicada generates a key (or takes one you supply) and writes it there, readable only by the Core process user.

```toml title="core.config.toml"
## The directory holding Disk key files.
## Must be persisted through a volume or bind mount.
key_directory = "/config/keys" # CICADA_KEY_DIRECTORY
```

```hcl
resource "cicada_encryption_key" "bootstrap" {
  name = "bootstrap"
  kind = "Disk"
  # Path is optional, it is inferred from the name: '<name>.ec'.
  # It is relative to the configured key_directory (/config/keys).
  # This key is stored at /config/keys/bootstrap.ec.
  path = "bootstrap.ec" # Defaults to '<name>.ec'

  # Required for rotation: the replacement is created and every
  # reference re-pointed before the old key is deleted.
  lifecycle { create_before_destroy = true }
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

The provider's credential is stored encrypted under a **bootstrap key**, read from a file on the Core host, or replaced by a workload identity. The bootstrap key is the default key unless `encryption_key` names another, and its kind sets the posture of every key on the provider. A `Memory` bootstrap key keeps them unloadable after a restart until it is initialized, a `Disk` one loads them automatically, and an `External` one chains providers. See [Credentials](./providers.md#credentials) and [Bootstrap keys and chains](./providers.md#bootstrap-keys-and-chains).

### For all keys

- **Save the key creation response as a backup.** The response of `CreateEncryptionKey` carries the raw 32-byte master key, base64url encoded, in its `key` field. This is the only time Cicada hands it out. It is your disaster-recovery backup for the day the provider, or your access to it, goes away. Terraform keeps it in the state as the sensitive `generated_key` when the `cicada_encryption_key` sets `keep_generated_key = true`.
- **One provider round trip per key**. Keys are loaded into memory at startup. A key that fails to load shows _Uninitialized_ and retries on first use.
- **Initialize** takes the backed up key when the provider is unreachable or gone. Core verifies it against the verification blob first.
- **Uninitialize** drops the cached key, forcing a fresh load and permission check through the provider on the next use. Revoking the credential's access prevents loading after the next restart or uninitialize. A running Core keeps its cached copy until then.

### Cicada keys

Anchor to an encryption key on **another Cicada Core** through a [Cicada provider](./providers.md#cicada). The remote then acts [as a KMS](#cicada-as-a-kms) for the local through its `WrapKey` / `UnwrapKey` API. At creation, the local Cicada generates the master key (or takes the one you supply) and has the remote key wrap it. The local Cicada stores only the wrapped blob. On first use after each restart, the blob is unwrapped by the remote Cicada, checked against the verification blob, and cached in memory. There is no initialization step, and a stolen database is useless without access to the remote Cicada.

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
# On the REMOTE Core: a dedicated key flagged for the WrapKey / UnwrapKey api.
resource "cicada_encryption_key" "kek" {
  name = "kek"
  kind = "Disk"
  kms  = true  # Must be set to enable the KMS API
  lifecycle { create_before_destroy = true }
}

# On LOCAL Core: wrap External keys under the remote key named by key_id,
# through a Cicada provider connected as one of the remote's users.
resource "cicada_encryption_key" "wrapped" {
  name        = "prod"
  kind        = "External"
  provider_id = cicada_provider.upstream.id # see Providers
  key_id      = "kek"                       # the remote key by id or name
  lifecycle { create_before_destroy = true }
}
```

#### Additional notes

- The provider acts on the remote as one of that Core's users, see [Remote Cicada identities](./access-control.md#remote-cicada-identities). That user needs a grant to use the remote key with the KMS API through [implied access](./access-control.md#implied-access) or a [policy](./access-control.md#policies).
- The create response returns the raw key **once**. Save it as a disaster-recovery backup for **Initialize**, following the steps under [For all keys](#for-all-keys), in case the remote Cicada is not accessible.
- Every wrap and unwrap lands in the remote's [audit trail](./audit-logs.md) and names the key.

:::warning
Deleting the wrapping key on the remote Core, or unsetting its `kms` flag there, makes this key unloadable. Without the backed up create-response key, the data may not be recoverable. Archiving the remote key only pauses wrap and unwrap until it is restored. Archiving or deleting the key here never touches the remote one. Treat the remote key's lifecycle as part of your [backup plan](./setup/backup.md).
:::

### Vault / OpenBao keys

External keys on a Vault provider store the key material in the `key` field of a KV version 2 secret in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) (identical API). On first use after each restart, the key is fetched through the Vault REST API, checked against the verification blob, and cached in memory. There is no initialization step, and a stolen database is useless without access to your Vault.

#### Settings

The provider's address, namespace, KV mount and credential are set up once as a [Vault / OpenBao provider](./providers.md#vault--openbao). The key just adds the specific KV path.

| Setting                          | Meaning                                                                                  |
| -------------------------------- | ---------------------------------------------------------------------------------------- |
| **KV Path** (`path`, on the key) | The KV v2 location to hold the key, as `mount/sub/path`, eg. `secret/cicada/master-key`. |

#### Terraform example

```hcl
resource "cicada_encryption_key" "vault" {
  name        = "prod"
  provider_id = cicada_provider.vault.id
  # The KV v2 location holding the key: loaded when a secret with a
  # `key` field already exists there, or created otherwise.
  # Changing `path` replaces the key.
  path = "secret/cicada/master-key"
  lifecycle { create_before_destroy = true }
}
```

#### Additional notes

- Unlike on the other provider kinds, an valid secret which already exists at the specified path will be accepted, similar to [Disk keys](#disk-keys). Otherwise a new secret is created holding the key.
- Nothing is ever written over. An existing secret without a `key` field, or one whose current version is deleted or destroyed, is refused on creation. Pick another `path`.

:::warning
Deleting the KV secret (or the token losing read access to it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada does not touch the Vault secret, so clean it up in Vault when the key is permanently deleted.
:::

### OpenStack Key Manager (Barbican) keys

External keys on a Barbican provider store the master key as a secret in an [OpenStack Key Manager](https://docs.openstack.org/barbican/latest/). On first use after each restart, the key is fetched through the Key Manager REST API, checked against the verification blob and cached in memory. There is no initialization step, and a stolen database is useless without access to your OpenStack project.

#### Terraform example

The provider is set up once under [OpenStack Key Manager (Barbican)](./providers.md#openstack-key-manager-barbican). The key needs no settings beyond it.

```hcl
resource "cicada_encryption_key" "barbican" {
  name        = "prod"
  provider_id = cicada_provider.barbican.id # see Providers; no key settings beyond the provider
  lifecycle { create_before_destroy = true }
}
```

#### Additional notes

- A Barbican external key needs no configuration beyond the provider. The secret is created in the Key Manager under the key's name, and only its ref is stored.
- Unlike on OVH KMS, you may supply a pre-existing `key` at creation.

:::warning
Deleting the secret in the Key Manager (or losing the OpenStack project holding it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada never touches the Barbican secret, so clean it up in OpenStack when the key is permanently deleted.
:::

### OVH KMS keys

External keys on an OvhKms provider combine the automatic loading of Disk keys with the off-host security of Memory keys. They anchor to a service key in an [OVHcloud KMS](https://www.ovhcloud.com/en/identity-security-operations/key-management-service/). At creation, the 32-byte master key is generated inside the KMS and returned both in plaintext and **wrapped** by your service key. The database stores only the wrapped blob. The plaintext key lives in Core's memory alone, loaded at creation and again on first use after each restart, when the blob is unwrapped through the KMS REST API and checked against the verification blob. There is no initialization step, and a stolen database is useless without access to your KMS.

#### Settings

The provider's endpoint, KMS domain and credential are set up once under [OVH KMS](./providers.md#ovh-kms). The key adds the service key.

| Setting                                | Meaning                                                                                                                                     |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| **Service Key** (`key_id`, on the key) | The id of the KMS service key wrapping the master key. Fixed at creation, since the wrapped blob only unwraps there. `path` does not apply. |

#### Terraform example

```hcl
# Create an encryption key using an OvhKms provider
resource "cicada_encryption_key" "ovh" {
  name               = "prod"
  provider_id        = cicada_provider.ovh.id                 # see Providers
  key_id             = "7c6b5a49-3827-4605-b4e3-d2c1b0a99887" # the service key wrapping the master key
  keep_generated_key = true                                   # keep the disaster-recovery copy in the state as generated_key (sensitive)
  lifecycle { create_before_destroy = true }
}
```

:::warning
`keep_generated_key` puts the master key in the Terraform state, so [protect it accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data). Without it, a key Terraform creates has no backup.
:::

:::warning
Deleting or deactivating the service key in the OVHcloud KMS makes the wrapped master key permanently unrecoverable. Every Cicada key wrapped by it dies with it, once the cached copy drops. Treat the KMS service key's lifecycle as part of your [backup plan](./setup/backup.md).
:::

## Cicada as a KMS

This is the other side of a [Cicada key](#cicada-keys). Any Cicada instance serves as a KMS for encryption keys holding the **`kms` flag**. Any number of keys can hold the flag.

```hcl
resource "cicada_encryption_key" "kek" {
  name = "kek"
  kind = "Disk"
  kms  = true  # Must be set to enable the KMS API
  lifecycle { create_before_destroy = true }
}
```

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

In addition to being limited to keys with `kms = true`, KMS API access is additionally restricted to users in [groups](./access-control.md) with access to the key, either through a [policy](./access-control.md#policies) or [implied access](./access-control.md#implied-access). Everyone else gets a `403`, the same answer as for a key that does not exist. Every KMS API request (including refusals) is recorded in the [audit trail](./audit-logs.md), naming the user and key. The plaintext is never stored in the database, logs, or otherwise.

```hcl
# The remote user of a consuming Core uses the key through its group ...
resource "cicada_user" "core_b" {
  username = "core-b"
  groups   = ["kek"] # the key's name: implied access, no policy needed
}

# ... or through a policy, for a key named otherwise.
resource "cicada_policy" "core_b_kms" {
  name            = "core-b-kms"
  groups          = ["core-b"]
  encryption_keys = [cicada_encryption_key.kek.id]
}
```

:::tip
Dedicate specific keys to use with the KMS API. Serving other Cicadas from a key which encrypts its own data will couple the key management and operations, while a dedicated key can be archived, rotated, or retired independently.
:::

## App secrets

**App secrets** are the client secrets of [stored login providers](./setup/authentication.mdx#stored-on-the-database), users' TOTP two-factor secrets, and the Mogh supporter key. They are stored on the database with envelope encryption, just like files and secrets. Rather than manage each of these resources encryption key individually, they all use the encryption key with the [_App Key_ flag](#key-flags).

```hcl
resource "cicada_encryption_key" "app" {
  name = "app"
  kind = "Disk"
  app  = true # Set as the app key
  lifecycle { create_before_destroy = true }
}
```

:::info
A new install's [first key](#the-first-key) holds the _App Key_ flag.
:::

:::warning
When using a **Memory** app key, or an External key whose provider chain ends at a Memory key:

If the key is not initialized (such as after a restart), TOTP codes cannot be checked and stored login providers show as disabled. Make sure there is a way for an admin user to initialize the key, such as a password login with a passkey, an API or signing key, or a login provider in the Core config file instead of the database.
:::

## Ciphers

Keys can be configured to encrypt with one of two AEAD ciphers. The cipher can be changed at any time with `UpdateEncryptionKey`, on the key page, or with [Terraform](./ecosystem/terraform.md#encryption-keys-and-rotation). A change re-encrypts everything under the key with the new cipher. Both ciphers use the same 32-byte master key, so switching cipher never touches the key material.

| `cipher`                      | Notes                                                                                                                                                                                                                                                                                                                  |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `XChaCha20Poly1305` (default) | 192-bit random nonces, fast in software on every CPU.                                                                                                                                                                                                                                                                  |
| `Aes256Gcm`                   | AES-256-GCM, hardware accelerated where AES-NI is available. Its 96-bit random nonces bound one key to roughly 2^32 encryptions. Every file, secret and checkpoint is one wrap of the master key, so rotate the master key (`RotateEncryptionKey` onto a fresh key) before a single key approaches billions of writes. |

Every ciphertext (encryption file, secret, or credential) carries a **format marker** naming the cipher it was produced with. Decryption follows the marker, not the key's current setting. A key's data can mix both ciphers while a change is underway, and all of it stays readable.

### Changing the cipher

Saving a new cipher re-encrypts every item under the key, one item at a time. Each item gets a fresh data key, and both layers of its envelope use the new cipher.

- **Everything under the key is covered.** That includes files, secrets and their checkpoints, the provider credentials the key bootstraps, and the app secrets under it. Archived items are included.
- **The key's verification blob is renewed first.** Every load checks the key material against this blob. Cicada checks the loaded key against the stored blob, then creates a new blob with the new cipher. The new blob must verify the key before it replaces the stored one. If a check fails, the change stops before any item is re-encrypted.
- **The cost grows with the data.** A key rotation only rewraps the small data keys. A cipher change reads and writes back all the ciphertext under the key, checkpoints included. The cipher setting on the key page shows how much the key holds.
- **The contents stay the same.** Files, secrets, checkpoints and provider credentials keep their `updated_at`. Devices don't fetch them again, and environment fingerprints hold still.
- **The key must be loaded.** A key awaiting initialization refuses the change with `409`, and keeps its cipher.
- **Items written meanwhile are fine.** A write during the change already uses the new cipher.
- **Sending the same cipher does nothing.** Clients may send the key's current cipher with any update, as Terraform does. Only a change of the cipher re-encrypts, or finishing an unfinished one (see below).

A failure on one item does not stop the others. The failed item keeps its previous cipher and still decrypts. The new cipher stays saved, and the call reports what was left behind. The key then counts the remainder as `unconverted_items`, and its page shows a warning with a **Finish Re-encryption** button. The button sends the same cipher again, which re-encrypts the rest. Terraform sends it again on its next apply.

<details>
<summary>Data moved onto a key, and single item re-encryption</summary>

- The filesystem / environment wide rotations and `RotateEncryptionKey` only rewrap the data keys, under the target key's cipher. Moved data keeps the cipher it was written with, and the target key does not count it. The next change of the target key's cipher re-encrypts it, along with everything else under the key.
- The per-item envelope rotations (`RotateNodeEnvelopeKey`, `RotateSecretEnvelopeKey`, `RotateCheckpointEnvelopeKey`) re-encrypt one item under its key's cipher. The file and secret pages offer the first two as **Rotate Envelope**. Unlike a cipher change, they count as a content change and move the item's `updated_at`.

</details>

## Bound ciphertexts

Every ciphertext is encrypted with the id of the row holding it as associated data, so it only decrypts where it was written. Someone with write access to the database could copy a ciphertext onto another row, say an old checkpoint over a secret's current value. It then fails to decrypt instead of serving the old value.

| Ciphertext                                                                    | Bound to                                                                                                                                                                                                          |
| ----------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A file's contents                                                             | The file's id                                                                                                                                                                                                     |
| A secret's value                                                              | The secret's id                                                                                                                                                                                                   |
| A checkpoint's data                                                           | The checkpoint's own id, not its file's or secret's. Each checkpoint is encrypted on its own and is never a copy of the live ciphertext. Neither can stand in for the other, and neither can another checkpoint's |
| A provider credential, a login provider's client secret, a user's TOTP secret | The provider's or user's id                                                                                                                                                                                       |
| The supporter key                                                             | Its own purpose (a single row)                                                                                                                                                                                    |

A rollback stays a decrypt and a write. [Restoring a checkpoint](./checkpoints.md) reads it back under its own id and writes the value to the file or secret, encrypted for that row. Rotations rewrap a data key under the associated data it was wrapped with, so moving keys never changes what a ciphertext is bound to.

## Key material in memory

Loaded master keys, unwrapped data keys, decrypted contents, provider credentials and values fetched from remote stores are all held in buffers **wiped when dropped** (via `zeroize`). They never appear in logs.

- **One buffer per master key** for the whole process, shared by reference. Uninitializing it or archiving its key wipes the material as soon as the last request using it completes. Plaintext stays wrapped through interpolation and env file assembly, and is unwrapped only where it becomes an API response body.
- **Periphery does the same** for what it holds long term. The merged secrets kept in memory for an environment mount, and the contents snapshot behind each open file on a FUSE mount (one per file, shared by its open descriptors), are wiped when refreshed, closed or dropped. What Periphery has written to a tmpfs, and what the kernel keeps in its page cache, are the host's to protect.
- **The limit.** This protects against secrets lingering in freed memory on the Core and Periphery hosts. It does not protect against a process image taken while a request is in flight. Keep swap encrypted or disabled and core dumps off, exactly as for any process that decrypts data.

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

- **Per filesystem.** Changing a filesystem's key rotates every file on it, archived files and checkpoints included. A rotation that fails part way leaves the rest on their previous keys, and flags the filesystem unhealthy with the unrotated count. Saving the key again rotates the remainder. Terraform does so on the next apply, see [Filesystems](./filesystems.md#encryption-key).
- **Bulk move.** A key's page (`GetEncryptionKeyUsage`) shows everything encrypted with it. That covers filesystems using it, files, secrets, checkpoints, the credentials of the [providers](./providers.md#credentials) it bootstraps, the [app secrets](#app-secrets) it holds (login provider client secrets, users' TOTP secrets, the supporter key), and archived items still holding ciphertext. From there admins move everything between keys in either direction, via `RotateEncryptionKey`.
- **Flags.** The _Default_ flag stays on the source key. A move off the app key takes the _App Key_ flag along and needs a super admin. So does a move carrying a login provider's client secret, or off a key the app secrets load through (see [App secrets](#app-secrets)).

In [Terraform](./ecosystem/terraform.md), `lifecycle { create_before_destroy = true }` on every `cicada_encryption_key` makes a replacement (`tofu apply -replace=...`) create the new key, re-point every `encryption_key` reference and delete the old key last.

<details>
<summary>Refused targets, partial moves and what counts as a change</summary>

- An archived target key is refused (`400`).
- **Contents stay put.** A rotated file or secret keeps its `updated_at` (a mounted file's mtime). Devices don't fetch it again, and environment fingerprints hold still. Only the per-item envelope rotations (`RotateNodeEnvelopeKey`, `RotateSecretEnvelopeKey`), which re-encrypt the data, count as a change.
- **Partial moves.** A move that fails part way leaves the already-moved items on the new key, and re-running it moves the rest. A move whose target loads through one of the providers the source bootstraps is refused with `400` before anything moves (see [Bootstrap keys and chains](./providers.md#bootstrap-keys-and-chains)).

</details>

## Deleting is archiving

Deleting a key is blocked while any **active** resource references it, a checkpoint of an active file or secret included. Bulk move everything onto another key (or delete it) first. Deleting a key no active resource references archives it. A `tofu destroy` that archives everything encrypted under a key therefore archives the key too. Deleting an **archived** key removes it permanently, once nothing references it anymore.

| Key state    | Loaded                                                                    | Flags                                                                                                                                | Resources under it                                                                                                                                                                                                       | The next delete                                                                                                                             |
| ------------ | ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------- |
| **Active**   | Yes (a Memory key once initialized)                                       | All                                                                                                                                  | Read and written as usual                                                                                                                                                                                                | Archives the key. Refused while an active resource, or a checkpoint of one, references it.                                                  |
| **Archived** | No. Skipped at startup, hidden from listings, unusable until **restored** | _Default_ and _App Key_ cleared. The [`kms` flag](#cicada-as-a-kms) survives, with wrap and unwrap answering `409` until the restore | Archived resources keep referencing it. Reading their contents (an old version of a soft-deleted secret on the [Vault API](./ecosystem/vault-api.md)) and restoring them answer `409`. Restore the encryption key first. | Purges the key. Refused (`400`) while archived resources still reference it. Purge them from the [archive](./checkpoints.md#archive) first. |
| **Purged**   | Gone                                                                      | Gone                                                                                                                                 | Were purged before it                                                                                                                                                                                                    | None                                                                                                                                        |

- The record is kept while archived, including any KMS-wrapped blob or remote secret ref. Archiving is therefore a clean way to retire, say, an OVH KMS key without Core contacting the KMS on every boot.
- Archiving the app key needs a super admin. So do archiving and purging a key holding the [`kms` flag](#cicada-as-a-kms).
- Restoring initializes the key on the spot, except for Memory keys, which always need their material submitted.

<details>
<summary>A failed load on restore, and the dependency order for restoring and purging</summary>

- A self-loading key whose load fails (an unreachable KMS) still restores. Check `initialized` on the response. The key retries on first use, or takes the backed up material through Initialize.
- An archived key still pins its provider. The provider can be archived too, but not permanently deleted until the key is purged.
- The key cannot be restored while its provider is archived. Restore the provider first.
- Restore the key before the resources. Restoring a resource whose key is archived answers `409`, including a folder holding a file on the key and a file or secret with a checkpoint on it.
- Purge in the opposite order: the archived resources (files, secrets, checkpoints), then the key, then its provider.

</details>
