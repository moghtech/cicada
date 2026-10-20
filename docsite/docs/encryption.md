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
  path = "bootstrap.ec"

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

#### Additional notes

- **Save the key creation response as a backup.** The response of `CreateEncryptionKey` carries the raw 32-byte master key, base64url encoded, in its `key` field. This is the only time Cicada hands it out. It is your disaster-recovery backup for the day the KMS, or your access to it, goes away. Terraform keeps it in the state as the sensitive `generated_key` when the `cicada_encryption_key` sets `keep_generated_key = true`.
- **One KMS round trip per key**. Keys are loaded into memory at startup. A key that fails to load shows _Uninitialized_ and retries on first use.
- **Uninitialize** drops the cached key, forcing a fresh remote KMS unwrap and permission check on the next use. Revoking the credential or service key prevents loading on the next restart or uninitialize. A running Core keeps its cached copy until then.

:::warning
Deleting or deactivating the service key in the OVHcloud KMS makes the wrapped master key permanently unrecoverable. Every Cicada key wrapped by it dies with it, once the cached copy drops. Treat the KMS service key's lifecycle as part of your [backup plan](./setup/backup.md).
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
- The create response returns the raw key **once**. Save it as a disaster-recovery backup for **Initialize**, following the steps under [OVH KMS keys](#ovh-kms-keys), in case Key Manager access is lost.
- Startup loading, _Uninitialized_ handling, Initialize / Uninitialize, archiving and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the secret in the Key Manager (or losing the OpenStack project holding it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada never touches the Barbican secret, so clean it up in OpenStack when the key is permanently deleted.
:::

### Vault / OpenBao keys

External keys on a Vault provider store the master key as a KV version 2 secret in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) (identical API). On first use after each restart, the key is fetched through the Vault REST API, checked against the verification blob and cached in memory. There is no initialization step, and a stolen database is useless without access to your Vault.

#### Settings

The provider's address, namespace, KV mount and credential are set up once under [Vault / OpenBao](./providers.md#vault--openbao). The key adds its location.

| Setting                          | Meaning                                                                                                                                                                                                                                                   |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **KV Path** (`path`, on the key) | The KV v2 location to hold the key, as `mount/sub/path`, eg. `secret/cicada/master-key`. With a KV Mount on the provider it is the location under it (`cicada/master-key`). It is not a host path, so any admin may create a Vault key on a new location. |

#### Terraform example

```hcl
resource "cicada_encryption_key" "vault" {
  name        = "prod"
  provider_id = cicada_provider.vault.id # see Providers; implies kind = "External"
  # The KV v2 location holding the key: loaded when a secret with a
  # `key` field already exists there (super admin), written
  # otherwise. Fixed at creation and never read back; changing
  # `path` replaces the key.
  path = "secret/cicada/master-key"
  lifecycle { create_before_destroy = true }
}
```

#### Additional notes

- Unlike on the other provider kinds, an existing secret at the specified path will be accepted, similar to [Disk keys](#disk-keys). Otherwise the generated or supplied key is written there.
- Nothing is ever written over. An existing secret without a `key` field, or one whose current version is deleted or destroyed, is refused on creation. Pick another `path`.
- The create response returns the raw key **once**. Save it as a disaster-recovery backup for **Initialize**, following the steps under [OVH KMS keys](#ovh-kms-keys), in case Vault access is lost.
- Startup loading, _Uninitialized_ handling, Initialize / Uninitialize, archiving and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the KV secret (or the token losing read access to it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada does not touch the Vault secret, so clean it up in Vault when the key is permanently deleted.
:::

### Cicada keys

External keys on a Cicada provider anchor to an encryption key on **another Cicada Core**, which acts [as a KMS](#cicada-as-a-kms) through its `WrapKey` / `UnwrapKey` API. At creation, the local Core generates the master key (or takes the one you supply) and has the remote key wrap it. The local cicada Cicada stores only the wrapped blob. On first use after each restart, the blob is unwrapped by the remote Core, checked against the verification blob, and cached in memory. There is no initialization step, and a stolen database is useless without access to the remote Cicada.

```mermaid
sequenceDiagram
  participant L as Local Core
  participant R as Remote Core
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

The remote Core's address and the credential of the remote user are set up once under [Cicada](./providers.md#cicada). The key adds the remote key.

| Setting                                          | Meaning                                                                                                                                                                                                                                                                        |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Remote Encryption Key** (`key_id`, on the key) | The encryption key on the remote Core, by id or name, whose WrapKey wraps the master key. It must hold the [`kms` flag](#cicada-as-a-kms) there. `path` does not apply. Prefer the id. A name re-resolves at every load, so a rename on the remote could silently retarget it. |

#### Terraform example

```hcl
# On the REMOTE Core: a dedicated key flagged for the WrapKey / UnwrapKey api.
resource "cicada_encryption_key" "kek" {
  name = "kek"
  kind = "Disk"
  kms  = true # super admin to change; any enabled remote user may call the api naming it
  lifecycle { create_before_destroy = true }
}

# On THIS Core: wrap External keys under the remote key named by key_id,
# through a Cicada provider connected as one of the remote's users.
resource "cicada_encryption_key" "wrapped" {
  name        = "prod"
  kind        = "External"
  provider_id = cicada_provider.upstream.id # see Providers
  key_id      = "kek"                       # the remote key, by id or name; no `path`
  lifecycle { create_before_destroy = true }
}
```

#### Additional notes

- **A grant on the remote key.** The provider acts on the remote as one of that Core's users, see [Remote Cicada identities](./access-control.md#remote-cicada-identities). That user needs a grant on the remote key: a [policy](./access-control.md#policies) listing it under `encryption_keys` (or granting every key), or membership of the group named like the key ([implied access](./access-control.md#implied-access)). No other grant, since the remote key's `kms` flag is what opens its wrap / unwrap API.
- **A pre-existing key round-trips exactly**, since the remote wraps whatever this Core sends. Either way the create response returns the raw key **once**. Save it as a disaster-recovery backup for **Initialize**, following the steps under [OVH KMS keys](#ovh-kms-keys), in case the remote Core (or your access to it) goes away. Creating the key wraps it immediately, proving the config and credentials work before anything is encrypted under it.
- **The remote sees each load.** Every wrap and unwrap lands in the remote's [audit trail](./audit-logs.md) against its key. Startup loading, _Uninitialized_ handling, Initialize / Uninitialize, archiving and restore behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the wrapping key on the remote Core, or unsetting its `kms` flag there, makes this key unloadable. Without the backed up create-response key it is unrecoverable. Archiving the remote key only pauses wrap and unwrap (`409`) until it is restored. Archiving or deleting the key here never touches the remote one. Treat the remote key's lifecycle as part of your [backup story](./setup/backup.md).
:::

## Cicada as a KMS

This is the other side of a [Cicada key](#cicada-keys). Any Cicada instance serves as a KMS for encryption keys holding the **`kms` flag**. Any number of keys can hold the flag.

```bash
# WrapKey: plaintext is standard base64 decoding to 1 to 512 bytes (key
# material, not bulk data); context is optional, at most 256 bytes.
curl -X POST https://cicada.example.com/read/WrapKey \
  -H "X-Api-Key: $CICADA_API_KEY" -H "X-Api-Secret: $CICADA_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "key": "kek", "plaintext": "<base64 key material>", "context": "core-b/prod" }'
# => { "blob": "ck1:..." }   an opaque string of at most 8 KiB; the caller keeps it

# UnwrapKey: the same key and the same context, byte for byte.
curl -X POST https://cicada.example.com/read/UnwrapKey \
  -H "X-Api-Key: $CICADA_API_KEY" -H "X-Api-Secret: $CICADA_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "key": "kek", "blob": "ck1:...", "context": "core-b/prod" }'
# => { "plaintext": "<base64 key material>" }
```

**The flag opens the key, a grant names who may use it.** A super admin sets the flag on the key. The users who may call the two [read requests](./ecosystem/api.md#other-requests-worth-knowing) against it are the admins, the groups a [policy](./access-control.md#policies) grants the key (`encryption_keys`, or every flagged key with `all_encryption_keys`), and the group named exactly like the key ([implied access](./access-control.md#implied-access)). Everyone else gets a `403`, the same answer as for a key that does not exist. `key` takes the id or the name. Every call is recorded in the [audit trail](./audit-logs.md) against the key, refused ones included, by id or by name exactly as the request referenced it. The plaintext is never stored here. The blob is the caller's to keep, and only the same context unwraps it.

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
Dedicate a key to the purpose. Serving other Cores from the [app key](#app-secrets) or a key your own data rests under ties their fate together. A dedicated key can be archived, rotated or retired on its own terms. As with the other Cicada provider kinds, give each consuming Core a [remote user of its own](./access-control.md#remote-cicada-identities) with an API key or signing key, a [source IP whitelist](./access-control.md#source-ip-whitelists), and a grant on the key alone. One Core can then be rotated or cut off without touching another, and the audit trail says which Core wrapped what.
:::

## App secrets

**App secrets** are the secrets a login reads. They are users' TOTP two-factor secrets, the client secrets of [stored login providers](./setup/authentication.mdx#stored-on-the-database), and the Mogh supporter key a super admin sets in the UI or with Terraform (served by the [`/supporter` API](./ecosystem/api.md#supporter)). They are envelope encrypted like everything else, each bound to its user or provider, or in the supporter key's case to its own purpose. Every one of them follows the **app key**, the key with the _App Key_ flag. The app key decides whether anyone can log in with TOTP or a stored provider, so only super admins set or clear it. This is done on the key's page, with `app` on `CreateEncryptionKey` / `UpdateEncryptionKey`, or in Terraform. A new install's [first key](#the-first-key) holds the flag from the start. There is no per-user or per-provider key choice.

| Event                                                                    | Where the secret lands, or what is refused                                                                                                                                                                                                                                                                                                              |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A key is chosen as app key (`app: true`)                                 | Every app secret under another key moves onto it, re-encrypting only the wrapped data keys. The key must be loaded, so the move answers `409` while it awaits initialization. Turning the flag off moves nothing.                                                                                                                                       |
| New TOTP enrollment, client secret or supporter key, app key chosen      | Sealed under the app key.                                                                                                                                                                                                                                                                                                                               |
| New client secret, no app key                                            | Refused with `409`, so choose an app key first. The fallback below is whatever key an admin marks _Default_ or creates last, and where client secrets rest is a super admin's call.                                                                                                                                                                     |
| New TOTP secret or supporter key, no app key                             | Falls back to a key that loads by itself at startup (`self_loading` on the key, in `GetEncryptionKey` and `ListEncryptionKeys`). That is the default key if it does, otherwise the most recently created active key that does. Memory keys are skipped. So are External keys whose provider chain ends at a Memory key or runs through an archived one. |
| No app key and no such fallback (a Memory-only instance)                 | Refused with `400`.                                                                                                                                                                                                                                                                                                                                     |
| The picked key awaits initialization                                     | Refused with `409`. A new secret never lands on another key than the one picked.                                                                                                                                                                                                                                                                        |
| The picked key cannot be loaded (a missing key file, an unreachable KMS) | Refused with `503`.                                                                                                                                                                                                                                                                                                                                     |
| A provider saved with its client secret unchanged                        | The secret stays where it is.                                                                                                                                                                                                                                                                                                                           |
| A TOTP login while the key holding the secret cannot be loaded           | TOTP codes are refused with `503` and the reason. The user stays enrolled, so the second factor is still required. Everything else about the account keeps working, including logging in with a recovery code.                                                                                                                                          |
| A startup while the key holding the supporter key cannot be loaded       | The supporter key is ignored with a warning until the next start, so the badge does not show. Core starts anyway.                                                                                                                                                                                                                                       |

[Trusted issuers](./setup/authentication.mdx#trusted-issuers) store nothing secret. The recovery codes shown at TOTP enrollment are stored as bcrypt hashes, not encrypted.

:::warning
The app key can be any kind, Memory included. A **Memory** app key, or an External one whose provider chain ends at a Memory key, is a deliberate trade-off. After every restart, until it is initialized, enrolled users (the admin initializing it included) pass the second factor only with a recovery code, and stored login providers show as disabled. The same happens the moment it is uninitialized. Keep a way in that needs no key, such as a password login without TOTP, an admin's API key, or a login provider from the Core config. The key page warns when the app key does not load by itself after a restart. It also warns before a bulk move carries app secrets onto a key that does not, though the move is allowed.
:::

<details>
<summary>Partial moves and unrotated_app_secrets</summary>

- A move that fails part way, for example on a secret whose current key cannot load, leaves the rest on their previous keys. The key keeps the flag.
- `UpdateEncryptionKey` then returns the error, saying how many moved of how many.
- `CreateEncryptionKey` still succeeds and only logs a warning, since its response carries the only copy of a new Memory key's material. The record it returns has no count, so read the key back with `GetEncryptionKey`.
- How many are left shows as `unrotated_app_secrets` on `GetEncryptionKey` and on the app key's page. A nonzero count marks the app key unhealthy.
- Setting the flag again once the cause is fixed moves the remainder. Use the page's _Finish Move_ button, or `UpdateEncryptionKey` with the key's `id` and `app: true`.
- [Terraform](./ecosystem/terraform.md) sends `app` only when it changes, so re-applying does not finish a move.

</details>

<details>
<summary>Guarding keys and who may change them</summary>

- A key's page lists the users and login providers whose secrets it holds (`GetEncryptionKeyUsage`). The key counts as in use while it does. A [bulk move](#rotation) carries them along, onto a key of any kind.
- A bulk move off the app key takes the _App Key_ flag to the target as well, before any secret moves. App secrets written during the move therefore land on the target.
- Bulk moving off the app key or off a key holding a login provider's client secret, archiving the app key and uninitializing it are super admin only.
- A key _guards_ the login providers' client secrets when it is the app key, when a client secret still rests under it (left behind by an app flag change or a move that did not finish), or when either of those loads through it. In the last case it bootstraps the credential of a provider on their load chain.
- Uninitializing a guarding key and bulk moving off it take a super admin, as moving any key to another provider does. So do changes to a provider a guarding key loads through, except a rename. This covers its connection and credential fields, `UpdateProviderEncryptionKey` and `RotateProviderEnvelopeKey`. A plain admin gets `403`.
- A bulk move checks again as it writes. A plain admin's move never carries a client secret, nor a TOTP secret off a key that became the app key after the move was checked. Those stay on the source key, everything else moves, and the move answers `403`.
- Uninitializing the app key disables TOTP (recovery codes still work) and every stored login provider for everyone until the key loads again. A Memory key only does so once initialized.

</details>

## Ciphers

Every key encrypts with one of two AEAD ciphers, chosen per key as `cipher`. It is set at creation, or changed later with `UpdateEncryptionKey`, the key page, or Terraform. Both use the same 32-byte master key, so switching cipher never touches the key material.

| `cipher`                      | Notes                                                                                                                                                                                                                                                                                                                  |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `XChaCha20Poly1305` (default) | 192-bit random nonces, fast in software on every CPU.                                                                                                                                                                                                                                                                  |
| `Aes256Gcm`                   | AES-256-GCM, hardware accelerated where AES-NI is available. Its 96-bit random nonces bound one key to roughly 2^32 encryptions. Every file, secret and checkpoint is one wrap of the master key, so rotate the master key (`RotateEncryptionKey` onto a fresh key) before a single key approaches billions of writes. |

Every ciphertext carries a **format marker** naming the cipher it was produced with (`$aes256gcm$…` before the base64 payload). Decryption follows the marker, not the key's current setting. Changing a key's cipher therefore applies to new writes only, and existing data keeps decrypting as is. The per-item envelope rotations (`RotateNodeEnvelopeKey`, `RotateSecretEnvelopeKey`, `RotateCheckpointEnvelopeKey`) re-encrypt an item's data under the new cipher. Run them for the items whose switch should be complete. The file and secret pages offer the first two as **Rotate Envelope**. The filesystem / environment wide rotations and `RotateEncryptionKey` only rewrap the data keys, under the target key's cipher. The data keeps the cipher it was written with.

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
