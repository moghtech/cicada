# Encryption Keys

All secret values and file contents are stored in the database **encrypted at rest**, using envelope encryption with XChaCha20-Poly1305 or AES-256-GCM. Every secret, file and checkpoint gets its own data key, wrapped by a named **encryption key**. Admins manage keys in the UI or over the API. You can run everything under one key, or point different filesystems and environments at different keys, say a separate key for `prod` that only production operators initialize.

```mermaid
flowchart LR
  Mem["Core memory"] -->|holds| MK
  Disk["Core host disk"] -->|holds| MK
  KMS["External KMS"] -->|holds| MK
  MK["Encryption key"] -->|wraps| DK["Data key"]
  DK -->|encrypts| Items["Secrets / files / checkpoints"]
```

## Key flags

Cicada instances may contain only a single key at any given time with each of these flags. Enabling either on a new key will disable it on the old key. The same key may be given both flags, as the [the first key](#the-first-key) is.

- **Default key**: The UI will auto select this encryption key when creating new environments and filesystems, and it will be used when no key is passed in the creation request.
- **App key**: The key used to encrypt the [app secrets](#app-secrets) (users' TOTP secrets, login provider client secrets).

## Key kinds

The kind determines the source of the encryption key:

| Kind                                                | Stored                                                                     | On Cicada Core restart                                                                                                                                                |
| --------------------------------------------------- | -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`Memory`](#memory-keys)                            | Core's process memory only. The key material is returned once at creation. | Data is not readable until an admin initializes the key (`InitializeEncryptionKey`).                                                                                  |
| [`Disk`](#disk-keys)                                | A file on the Core host, usually inside the `/config/keys` mount.          | The key loads from the local disk and data is readable immediately.                                                                                                   |
| [`Database`](#database-keys) (**development only**) | The key's own database row                                                 | The key loads from the database and data is readable immediately                                                                                                      |
| [`External`](#key-providers)                        | An external KMS or secret store                                            | Depends on the key provider configuration. Most setups initialize automatically, the exception being if the key provider credentials are encrypted with a memory key. |

## The first key

By default, Core creates a [disk key](#disk-keys) named **Local** on its first start against an empty database. This key is given both the _Default_ and the _App Key_ flags, with its key file generated at `first_key_path`. The first key creation can be skipped with `skip_first_key_creation = true`.

```toml title="core.config.toml"
## Where the first key's file is generated: on the `keys` volume.
## Running Core outside Docker, point it at a directory Core can
## write (created if missing).
first_key_path = "/config/keys/local.ec" # CICADA_FIRST_KEY_PATH

## Start without a first key. The install then has no encryption
## key until an admin creates one.
skip_first_key_creation = false # CICADA_SKIP_FIRST_KEY_CREATION
```

- **An existing file at the path is adopted**, as for any Disk key, so a database restored or wiped while the `keys` volume survived gets the Local key back with the same material.
- **Back the `keys` volume up with the database** (see [Backup](./setup/backup.md)): like every Disk key file, `local.ec` is the only copy of the material.
- **Only while the install has no key at all**, archived ones included. An install that has or had keys never gets a second one, and purging every key brings it back on the next start.

It is a regular key afterwards: rename it, move the flags to another key, [bulk move](#rotation) everything off it onto a Memory or KMS key when the material should never sit on the Core host, archive it. With `skip_first_key_creation`, nothing can be stored until an admin creates a key (see [App secrets](#app-secrets) for what a missing app key refuses). A first key Core cannot create, for example at an unwritable path, is a warning in the startup log, never a failed start: the install is simply in that same state.

## Memory keys

Cicada either generates the 32-byte key material or accepts an existing one you supply. It is not stored in any persistant storage by Core, and only returned **once** in the response. Make sure to store it in a password manager, a KMS, or a hardware token, since **it cannot be retrieved again**. On every Cicada restart, an admin user will have to **initialize the key** by providing the key material through the UI or an API call.

- **Before it is initialized**, data bound to it cannot be read or written. Devices mounting affected filesystems cannot receive contents.
- The key material submitted during initialization is verified against an encrypted blob stored during key creation.
- An admin can also **uninitialize** a key (`UninitializeEncryptionKey`), which drops it from Core's memory without a restart.

:::warning
Anyone with database access sees only ciphertext, and a stolen database backup is useless without the Memory key material. The flip side is that **if you lose the key material itself, the data it protects is gone.** Treat the create-response key like the root secret it is, and factor it into your [backup story](./setup/backup.md).
:::

## Disk keys

Disk keys point at a base64url-encoded key file (padding optional) on the **Core host's local disk**, at a path you choose. An existing file is used as is, otherwise Cicada generates a key (or takes one you supply) and writes it there, readable only by the Core process user.

```hcl
resource "cicada_encryption_key" "bootstrap" {
  name = "bootstrap"
  kind = "Disk"
  path = "/var/lib/cicada/bootstrap.key" # a file on the Core host: super admin
  # Required for rotation: the replacement is created and every
  # reference re-pointed before the old key is deleted.
  lifecycle { create_before_destroy = true }
}
```

- **Loads by itself**, with no initialization step. The key material is checked against the verification blob each time, so a swapped or corrupted file is rejected.
- **With the disk key and the database on different systems**, a compromised database host alone is not enough to decrypt the data.
- **Creating a Disk key or changing its `path` takes a super admin** (`403` for an admin), since the path names a file on the Core host: see [Paths on the Core host](./access-control.md#paths-on-the-core-host). A new path must already hold this key's material, verified like a pre-existing file at creation (`400` otherwise).

## Key providers

**External** keys keep the master key **outside Cicada**, in OVH KMS, OpenStack Key Manager (Barbican), Vault / OpenBao, or another Cicada Core. The connection is a **Key Provider**, the endpoint and one credential, managed on the UI's _Key Providers_ page; an External key is created _on_ a provider, whose kind decides which KMS holds it and what its settings mean (the sections below). The key carries only its own location there (the wrapped blob, secret ref or KV path), so one credential serves any number of keys on that KMS, rotating to a fresh key or rotating the credential touches one record, and a super admin can move a key to another provider of the same kind, keeping its KMS location. A credential stored on the database is itself encrypted under a **bootstrap key**, which may be External in turn, so providers chain.

```mermaid
flowchart LR
  EK["External key"] -->|unwrapped through| C1["Provider credential"]
  C1 -->|encrypted under| B1["Bootstrap key, External"]
  B1 -->|unwrapped through| C2["Its provider's credential"]
  C2 -->|encrypted under| B2["Bootstrap key: Memory / Disk / Database"]
```

### Bootstrap keys and chains

The bootstrap key's kind sets the posture, and the choice is yours.

| Bootstrap key kind | Posture                                                                                                                                                                                                                                     |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Memory`           | **Unseal.** After every restart the External keys on the providers it bootstraps stay unloadable until its material is submitted through **Initialize**, so nothing on the host decrypts anything on its own.                               |
| `Disk`             | **Automatic.** Trades the unseal step for automatic startup, while still protecting against offline disk theft.                                                                                                                             |
| `Database`         | **Colocated.** The credential and its wrapping key share one database, so a database breach alone yields the KMS credential. The KMS still adds revocation, its own audit trail, and destroying the key there to shred everything under it. |
| `External`         | **Chained.** The provider sits behind another provider, for example a Vault token wrapped by a key in OVH KMS. Chains can be any depth, and each key loads the chain behind it on first use.                                                |

- A chain must end at a non-External key.
- A bootstrap key counts as in use by the providers it wraps, so it cannot be archived while active ones reference it.

<details>
<summary>Changes refused as key loops, and the startup load order</summary>

- A change that would make a key load through itself is refused with `400`: moving a key to another provider, moving a provider's credential to another bootstrap key, or bulk moving a bootstrap key's items onto a key that loads through one of the providers it bootstraps.
- At startup Disk and Database keys load first, then External keys, each resolving its provider's credential (and any chain behind it) as it loads.

</details>

### Credential storage

A key provider holds its kind's connection settings and one credential, supplied one of two ways. Endpoints are plain base URLs: one carrying credentials (`https://user:password@kms.example.com`) is refused with `400`, since credentials belong in the credential field, where they are encrypted and kept out of logs, as for [secret and filesystem providers](./environments.md#external-secret-providers). Plain `http://` is accepted for in-cluster setups, with a warning in Core's log and the UI for every kind: the KMS credential and the key material (for Vault, the master key itself on every load) then cross the network unencrypted, and responses can be forged.

| Storage                                        | Fields                                                                                                                                                     | Who sets it                                                                                                                                               | A host-only breach yields                                                                                                                |
| ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| **Encrypted on the database** (the UI default) | `credential` (OvhKms also `certificate` / `certificate_key`), envelope encrypted under the bootstrap key `encryption_key` and stored on the provider's row | Any admin, until a key lives on the provider (then a super admin)                                                                                         | Only a bootstrap key with no ciphertext to apply it to: an attacker needs host and database, and the KMS-side credential stays revocable |
| **Files on the Core host**                     | `token_path` / `certificate_path` / `certificate_key_path`, read on use                                                                                    | A super admin, since Core sends what it reads there to the provider's endpoint (see [Paths on the Core host](./access-control.md#paths-on-the-core-host)) | A live KMS credential, and for Vault providers the master key material it can fetch, which revocation cannot un-leak                     |

The stored credential is write-only: reads report only that a credential exists and which bootstrap key wraps it, and the provider's page moves it between bootstrap keys in place (`UpdateKeyProviderEncryptionKey`). Credential files can be rotated externally, for example by a mounted Kubernetes secret, without touching the Cicada API.

### Verifying, updating and deleting a provider

Creating a Vault, Barbican or Cicada provider verifies the credential first, and **Test Provider** (`TestKeyProvider`) re-checks any time (for OVH KMS by unwrapping one of its keys, so it needs a key). Provider changes apply the next time a key loads, so keys already cached keep working until Core restarts or they are **uninitialized**.

- Changing the `endpoint` (or a Barbican provider's `auth_endpoint`, or a Cicada provider's `credential_id`) needs the credential again in the same update, since Core never sends a stored credential to a new endpoint: see [Changing a provider's endpoint](./access-control.md#changing-a-providers-endpoint).
- Once an encryption key lives on a provider (archived ones included), changing its connection or credential takes a super admin (`403` for an admin): the `endpoint`, a Barbican provider's `auth_endpoint`, the `credential_id`, the inline credential and certificate parts, and the credential file paths. Every load of those keys goes through its endpoint, which is handed their location on the KMS (or their wrapped material), so a provider pointed elsewhere could capture them. Renaming it and moving its stored credential to another bootstrap key stay any admin's.
- Moving a key to another provider (`provider` on `UpdateEncryptionKey`) takes a super admin for the same reason.
- A provider that the app key or another key [guarding the login providers' client secrets](#app-secrets) loads through takes a super admin for every change but a rename.
- Deleting a provider is refused while any _active_ encryption key lives on it, so delete the keys first. Deleting moves it to the [archive](./checkpoints.md#archive), from which it can be restored or permanently deleted.

<details>
<summary>Partial updates, concurrent edits, and archived keys on a provider</summary>

`UpdateKeyProvider` changes only the fields it sends.

- A new `credential` switches the provider to database storage (under `encryption_key` when given, else its current bootstrap key); a file path set by a super admin switches it to files.
- An empty string clears a credential file path or one part of the stored credential: an OvhKms provider can drop its token and keep its certificate (or the other way round), or drop a separate private key file once the certificate PEM holds the key. Any admin may clear a path.
- What remains must still hold a credential for the kind: a token or a certificate for OvhKms, a token for Barbican and Vault, the API secret or signing key for Cicada. A certificate key path also needs its certificate path. Breaking either rule is `400`, also when two concurrent updates break it together.
- An update keeping a stored credential part is refused with `409` when the stored credential changed after the update read it, so a concurrent credential change is never silently reverted. Retry it.
- With the endpoint moving, send the credential inline (`credential`, or for OvhKms a complete credential on its own: the token, or a `certificate` with its private key) plus a bootstrap `encryption_key` when the provider was on files; the OvhKms parts sent then replace the stored credential, so a token sent alone drops a stored certificate. Or, as a super admin, send every stored path (`token_path`, `certificate_path`, `certificate_key_path`) again or clear it with an empty string, since one left out would still be read and sent to the new endpoint. Anything else is `400`, not naming a missing path.
- An OvhKms update that sends the `endpoint` while keeping a stored part is refused with `409` when a concurrent update moved the endpoint after it read the provider, since the kept part would otherwise reach an endpoint it was never entered for. Retry it.
- A Cicada provider's `credential_id` chooses its auth mode, so any change to it needs the credential again, and every update changing its endpoint, credential or `credential_id` is verified against the remote before it is stored, as for [Cicada secret providers](./environments.md#cicada-secrets). Sending the stored endpoint or `credential_id` back (compared trimmed) is no change.

Archived keys keep referencing their provider: they cannot be restored while it is archived, and it cannot be permanently deleted until they are purged.

</details>

## OVH KMS keys

External keys on an OvhKms provider combine the automatic loading of Disk keys with the off-host security of Memory keys, anchoring to a service key in an [OVHcloud KMS](https://www.ovhcloud.com/en/identity-security-operations/key-management-service/). At creation the 32-byte master key is generated inside the KMS and returned **wrapped** by your service key, and Cicada stores only that blob. On first use after each restart it is unwrapped through the KMS REST API, checked against the verification blob and cached in memory: no initialization step, and a stolen database is useless without access to your KMS.

```hcl
resource "cicada_key_provider" "ovh" {
  name     = "ovh-kms"
  kind     = "OvhKms"
  endpoint = "https://eu-west-rbx.okms.ovh.net"      # regional KMS REST endpoint
  kms_id   = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"  # okms domain id, fixed at creation
  # Either a bearer token ...
  credential = var.ovh_kms_token
  # ... or an mTLS access certificate with its private key (PEM):
  # certificate     = file("kms-access.crt")
  # certificate_key = file("kms-access.key")
  encryption_key = cicada_encryption_key.bootstrap.id # the bootstrap key the credential is encrypted under
}

resource "cicada_encryption_key" "ovh" {
  name         = "prod"
  key_provider = cicada_key_provider.ovh.id            # implies kind = "External"
  key_id       = "7c6b5a49-3827-4605-b4e3-d2c1b0a99887" # the service key wrapping the master key
  lifecycle { create_before_destroy = true }
}
```

| Setting                     | Attribute                                                                                                             | Meaning                                                                                                                                                                                                                                                                                                                                                      |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Endpoint                    | `endpoint`                                                                                                            | The regional KMS REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`.                                                                                                                                                                                                                                                                                      |
| KMS ID                      | `kms_id`                                                                                                              | The KMS (okms) domain id (UUID). Fixed at creation, since the wrapped keys are bound to the domain.                                                                                                                                                                                                                                                          |
| Credentials                 | `credential`, or `certificate` + `certificate_key`; as files `token_path`, `certificate_path`, `certificate_key_path` | A **bearer token** ([Personal Access Token or service account access token](https://docs.ovhcloud.com/en/guides/manage-and-operate/kms/okms-authentication-methods)), or a KMS **access certificate** and its **private key** (PEM) for mTLS. One of token or certificate is required. Inline (encrypted under the bootstrap key) or files on the Core host. |
| Service Key ID (on the key) | `key_id`                                                                                                              | The id (UUID) of the service key that wraps the master key: a symmetric (AES 256) key with the **wrapKey / unwrapKey** operations enabled. Several keys on one provider may use different service keys.                                                                                                                                                      |

The identity behind the credential needs an [IAM policy](https://docs.ovhcloud.com/en/guides/account-and-service-management/account-information/iam-policy-ui) on the KMS domain granting two actions. Cicada calls exactly two endpoints on the KMS, `datakey` to generate the wrapped master key and `datakey/decrypt` to unwrap it.

```json
{
  "name": "cicada-okms",
  "identities": ["<identity_urn>"],
  "resources": [{ "urn": "<okms_urn>" }],
  "action": [
    "okms:apikms:serviceKey/dataKey/create",
    "okms:apikms:serviceKey/dataKey/decrypt"
  ]
}
```

:::info
Mind the channel and the capitalization. These are `okms:apikms` (**regional data plane**) actions with a capital K in `dataKey`, not the `okms:apiovh:serviceKey/datakey` / `datakeyDecrypt` pair listed for the OVHcloud API, since Cicada calls the regional endpoint directly. `dataKey/create` is exercised only on key creation or rotation, so a Core that just loads existing keys runs on `dataKey/decrypt` alone. **wrapKey / unwrapKey** are a property of the service key itself, set when you create it in OVHcloud, not IAM actions. Cicada never lists or reads key metadata, so no `serviceKey/get` grant is needed; that leaves no permission-free call to probe with, so a provider is verified through its keys: creating the first key exercises the KMS, and **Test Provider** unwraps an existing one.
:::

- **No pre-existing key.** The key is born inside the KMS, so supplying one is not supported on this provider kind. To move existing data onto an OVH KMS key, create it fresh and use [rotation](#rotation).
- **Save the create response.** It returns the raw key **once**, like a Memory key, as a disaster-recovery backup. If the KMS or your access to it goes away, submit that backup through **Initialize**, which verifies and loads it into memory, bringing the key online without the KMS. Creating the key also proves the config and credentials work before anything is encrypted under it.
- **One KMS round trip per key per Core process**, so read and write performance matches the other kinds. Keys load at startup, so an unreachable KMS or bad credentials show in the startup logs, and a key that fails shows _Uninitialized_ and retries on first use.
- **Uninitialize** drops the cached key, forcing a fresh unwrap and permission check next use. Revoking the credential or service key prevents loading on the next restart or uninitialize, and a running Core keeps its cached copy until then.

:::warning
Deleting or deactivating the service key in the OVHcloud KMS makes the wrapped master key permanently unrecoverable, since every Cicada key wrapped by it dies with it, after the cached copy drops. Treat the KMS service key's lifecycle as part of your [backup story](./setup/backup.md).
:::

## OpenStack Key Manager (Barbican) keys

External keys on a Barbican provider store the master key as a secret in an [OpenStack Key Manager](https://docs.openstack.org/barbican/latest/), so no key material touches Cicada's database, which holds only the secret ref. On first use after each restart it is fetched through the Key Manager REST API, checked against the verification blob and cached in memory: no initialization step, and a stolen database is useless without access to your OpenStack project.

```hcl
resource "cicada_key_provider" "barbican" {
  name           = "openstack-kms"
  kind           = "Barbican"
  endpoint       = "https://keymanager.example.com:9311"  # Key Manager
  auth_endpoint  = "https://keystone.example.com:5000"    # Keystone
  credential_id  = "3a2b1c0d-9e8f-4765-b4a3-c2d1e0f9a8b7" # application credential id
  credential     = var.openstack_app_credential_secret    # or token_path = "/run/secrets/..." (super admin)
  encryption_key = cicada_encryption_key.bootstrap.id
}

resource "cicada_encryption_key" "barbican" {
  name         = "prod"
  key_provider = cicada_key_provider.barbican.id # no key settings beyond the provider
  lifecycle { create_before_destroy = true }
}
```

| Setting                       | Attribute                    | Meaning                                                                                                                                                            |
| ----------------------------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Key Manager Endpoint          | `endpoint`                   | The Key Manager address, eg. `https://keymanager.example.com:9311`.                                                                                                |
| Keystone Auth Endpoint        | `auth_endpoint`              | The identity endpoint used to authenticate, eg. `https://keystone.example.com:5000`.                                                                               |
| Application Credential ID     | `credential_id`              | The id (UUID) of a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) with access to the Key Manager. |
| Application credential secret | `credential` or `token_path` | Inline (encrypted under the bootstrap key) or a file on the Core host.                                                                                             |

- An External key on it needs no configuration beyond the provider: the secret is created in the Key Manager under the key's name, and only its ref is stored.
- Unlike on OVH KMS, you may supply a pre-existing `key` at creation, since Barbican stores whatever Cicada gives it.
- Either way the create response returns the raw key **once**: save it as a disaster-recovery backup for **Initialize** if Key Manager access is lost. Creating the key stores the secret immediately, proving the config works before anything is encrypted under it.
- Startup loading, _Uninitialized_ handling, Initialize / Uninitialize, archiving and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the secret in the Key Manager (or losing the OpenStack project holding it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada never touches the Barbican secret, so clean it up in OpenStack when the key is permanently deleted.
:::

## Vault / OpenBao keys

External keys on a Vault provider store the master key as a KV version 2 secret in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) (identical API), so no key material touches Cicada's database, which holds only the KV location. On first use after each restart it is fetched through the Vault REST API, checked against the verification blob and cached in memory: no initialization step, and a stolen database is useless without access to your Vault.

```hcl
resource "cicada_key_provider" "vault" {
  name           = "vault-kms"
  kind           = "Vault"                        # or OpenBao, identical API
  endpoint       = "https://vault.example.com:8200"
  credential     = var.vault_token                # or an AppRole secret id, with credential_id = the role id
  encryption_key = cicada_encryption_key.bootstrap.id
}

resource "cicada_encryption_key" "vault" {
  name         = "prod"
  key_provider = cicada_key_provider.vault.id     # implies kind = "External"
  # The KV v2 location holding the key: loaded when a secret with a
  # `key` field already exists there (super admin), written
  # otherwise. Fixed at creation and never read back; changing
  # `path` replaces the key.
  path = "secret/cicada/master-key"
  lifecycle { create_before_destroy = true }
}
```

| Setting              | Attribute                    | Meaning                                                                                                                                                                                                                          |
| -------------------- | ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Vault Address        | `endpoint`                   | The server address, eg. `https://vault.example.com:8200`.                                                                                                                                                                        |
| Vault token          | `credential` or `token_path` | Permitted to read (and, at key creation, write) the keys' KV locations. Inline (encrypted under the bootstrap key) or a file on the Core host.                                                                                   |
| AppRole Role ID      | `credential_id`              | Optional. Set it to authenticate via [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) instead of a static token; the credential then holds the **secret id**.                                                  |
| Namespace            | `namespace`                  | Optional. The Vault namespace the provider works in, sent as `X-Vault-Namespace` with every request, the AppRole login included: `admin` on HCP Vault Dedicated, or `admin/team-a`. Unset, the root namespace.                   |
| KV Mount             | `kv_mount`                   | Optional. The path the KV v2 secrets engine is mounted at, for a nested mount such as `teams/a`: each key's `path` is then the location under it. Unset, the first segment of a key's `path` names the mount.                    |
| AppRole Mount        | `approle_mount`              | Optional. The path the AppRole auth method is mounted at, `auth/` included: Core logs in at `{approle_mount}/login`. Unset, `auth/approle`.                                                                                      |
| KV Path (on the key) | `path`                       | The KV v2 location to hold the key, as `mount/sub/path`, eg. `secret/cicada/master-key`, or with a KV Mount the location under it (`cicada/master-key`). Not a host path, so any admin may create a Vault key on a new location. |

- Like Disk key files, an existing secret at the location is the source of truth: a secret with a `key` field there is loaded and checked against any supplied key, otherwise the generated or supplied key is written there.
- **Adopting a location's key takes a super admin** (`403` for an admin, before any key material is returned), since the create answers with the material of a key that already exists, perhaps another key's.
- Nothing is ever written over. A secret without a `key` field, or one whose current version is deleted or destroyed, is refused with `409`: pick another `path`.
- Either way the create response returns the raw key **once**: save it as a disaster-recovery backup for **Initialize** if Vault access is lost. Creating the key reads or stores the secret immediately, proving the config works before anything is encrypted under it.
- Startup loading, _Uninitialized_ handling, Initialize / Uninitialize, archiving and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).
- The namespace and mounts are part of the provider's connection: while keys live on it, changing one takes a super admin, like the endpoint. A key's stored `path` is not rewritten, so a new namespace or KV Mount reads every key of the provider there: move the secrets in Vault first.

:::warning
Deleting the KV secret (or the token losing read access to it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada never touches the Vault secret, so clean it up in Vault when the key is permanently deleted.
:::

<details>
<summary>Two creates racing for one location, and namespace / mount syntax</summary>

- The write is create-only (KV v2 check-and-set), so of two creates racing for one location the second loads the first's key (an adoption, so a super admin's).
- The namespace and mounts follow the [secret providers'](./environments.md#vault--openbao-secrets) rules (no surrounding slashes or whitespace, `400` otherwise; an empty string clears one on an update).

</details>

## Cicada keys

External keys on a Cicada provider anchor to an encryption key on **another Cicada Core**, which acts as the KMS through its [WrapKey / UnwrapKey API](#serving-as-a-kms). At creation the master key is wrapped by that remote key, and Cicada stores only the wrapped blob, as on OVH KMS. On first use after each restart the blob is unwrapped at the remote Core, checked against the verification blob and cached in memory: no initialization step, and a stolen database is useless without access to the remote Core.

```mermaid
sequenceDiagram
  participant L as This Core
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

```hcl
# On the REMOTE Core: a dedicated key flagged for the WrapKey / UnwrapKey api.
resource "cicada_encryption_key" "kek" {
  name = "kek"
  kind = "Disk"
  path = "/var/lib/cicada/kek.key" # super admin
  kms  = true                      # super admin to change; any enabled remote user may call the api naming it
  lifecycle { create_before_destroy = true }
}

# On THIS Core: connect to the remote as one of its users ...
resource "cicada_key_provider" "upstream" {
  name           = "upstream-kms"
  kind           = "Cicada"
  endpoint       = "https://cicada-upstream.example.com"
  credential_id  = var.upstream_api_key    # K_..._K; omit for signing key auth
  credential     = var.upstream_api_secret # S_..._S, or the signing key's private key
  encryption_key = cicada_encryption_key.bootstrap.id
}

# ... and wrap External keys under the remote key named by key_id.
resource "cicada_encryption_key" "wrapped" {
  name         = "prod"
  kind         = "External"
  key_provider = cicada_key_provider.upstream.id
  key_id       = "kek" # the remote key, by id or name; no `path`
  lifecycle { create_before_destroy = true }
}
```

| Setting                            | Attribute                                                                                                                            | Meaning                                                                                                                                                                                                                                                                         |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Cicada Core Address                | `endpoint`                                                                                                                           | The remote Core's base URL, eg. `https://cicada.example.com` (`http://` is allowed, but mind the warning below). It must be another Core: an address reaching this Core itself is refused with `400`.                                                                           |
| Auth, **API Key** mode             | `credential_id` = an API key (`K_…_K`) of the remote user; the credential is its secret (`S_…_S`)                                    | Exchanged at the remote for short-lived API tokens.                                                                                                                                                                                                                             |
| Auth, **Signing Key** mode         | `credential_id` empty; the credential is the private key of one of the remote user's [signing keys](./ecosystem/api.md#signing-keys) | The private key never leaves this Core. Both modes are the ones every [Cicada provider](./environments.md#cicada-secrets) has.                                                                                                                                                  |
| API Secret or Signing Key          | `credential` or `token_path`                                                                                                         | Inline (encrypted under the bootstrap key) or a file on the Core host, like the other kinds' credentials. `auth_endpoint`, `kms_id` and the certificate fields do not apply.                                                                                                    |
| Remote Encryption Key (on the key) | `key_id`                                                                                                                             | The encryption key on the remote Core, by id or name, whose WrapKey wraps the master key. It must hold the [`kms` flag](#serving-as-a-kms) there. `path` does not apply. Prefer the id: a name re-resolves at every load, so a rename on the remote could silently retarget it. |

:::warning
Prefer `https://`. Over plain `http://` the **key material crosses the network unencrypted on every wrap and unwrap**, and a signing key does not change that: it keeps the credential off the wire, but here the payload itself is what is sensitive. Core logs a warning for a Cicada key provider on `http://`, and the UI shows one.
:::

- **A dedicated remote user.** The provider acts on the remote as one of that Core's users, so give it a user with a key per consuming Core and a [source IP whitelist](./access-control.md#source-ip-whitelists), as for any [remote Cicada identity](./access-control.md#remote-cicada-identities). The user needs **no policy grants**: the remote key's `kms` flag is what opens its wrap / unwrap API. The credential is checked against its mode before anything is sent, and signing key mode's host, clock and proxy notes are the [secret provider's](./environments.md#cicada-secrets).
- **A pre-existing key round-trips exactly**, since the remote wraps whatever this Core sends. Either way the create response returns the raw key **once**: save it as a disaster-recovery backup for **Initialize** if the remote Core (or your access to it) goes away. Creating the key wraps it immediately, proving the config and credentials work before anything is encrypted under it.
- **The remote sees each load.** Every wrap and unwrap lands in the remote's [audit trail](./audit-logs.md) against its key. Startup loading, _Uninitialized_ handling, Initialize / Uninitialize, archiving and restore behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the wrapping key on the remote Core, or unsetting its `kms` flag there, makes this key unloadable and, without the backed up create-response key, unrecoverable. Archiving it only pauses wrap and unwrap (`409`) until it is restored, and archiving or deleting the key here never touches the remote one. Treat the remote key's lifecycle as part of your [backup story](./setup/backup.md).
:::

<details>
<summary>Moving to another provider, chained Cores and loops</summary>

- **Moving providers.** The blob only unwraps at the remote key that wrapped it, so the key can move to another Cicada provider when that provider reaches the **same remote Core**, say as another user or through another address.
- **Chains and loops.** Cores can chain, the remote key being External on a third Core in turn. A wrap or unwrap that comes back to a Core it passed through, or crosses more than 8 Cores, is refused like a [secret mapping loop](./environments.md#cicada-secrets), so Cores keying each other in a cycle fail fast instead of recursing.

</details>

## Serving as a KMS

The other side of a [Cicada key](#cicada-keys): any Core serves as a KMS with an encryption key holding the **`kms` flag**, wrapping other Cores' master keys so only wrapped blobs rest on them. A **super admin** sets the flag (`kms` on `CreateEncryptionKey` / `UpdateEncryptionKey`), and unsetting it is a super admin's move too, since it cuts off every Core wrapped under the key: their keys stop loading. The same goes for uninitializing, archiving and permanently deleting a flagged key (`403` for an admin). Any number of keys can hold the flag, and nothing on this Core lists what rests under one (the [audit trail](./audit-logs.md) is where its use shows), so unset it as deliberately as you set it.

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

**The flag is the whole grant.** Any enabled user may call both [read requests](./ecosystem/api.md#other-requests-worth-knowing) against a flagged key (`key` takes the id or the name), policies play no part, and every call is recorded in the [audit trail](./audit-logs.md) against the key, refused ones included, by id or by name exactly as the request referenced it. The plaintext is never stored here; the blob is the caller's to keep, and only the same context unwraps it.

| Request                      | Answer                                                                                                                                                                                     |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Key without the `kms` flag   | `403`                                                                                                                                                                                      |
| Key awaiting initialization  | `409`                                                                                                                                                                                      |
| Archived key, by id          | `409`. The flag survives the archive, unlike _Default_ and _App Key_, and wrap and unwrap resume on restore, so archiving pauses the Cores wrapped under the key without cutting them off. |
| Archived key, by name        | `404`, since names address active keys                                                                                                                                                     |
| Oversized or malformed input | `400`, naming the field or limit                                                                                                                                                           |
| A blob that does not unwrap  | `400` ("wrong key, blob or context", deliberately no more specific)                                                                                                                        |

:::tip
Dedicate a key to the purpose. Serving other Cores from the [app key](#app-secrets) or a key your own data rests under ties their fate together, while a dedicated key can be archived, rotated or retired on its own terms. As with the other Cicada provider kinds, give each consuming Core a [remote user of its own](./access-control.md#remote-cicada-identities) with an API key or signing key and a [source IP whitelist](./access-control.md#source-ip-whitelists), so one Core can be rotated or cut off without touching another, and the audit trail says which Core wrapped what.
:::

## Database keys

Database keys store the base64-encoded master key in the database row itself and load it automatically, with no initialization step after restarts.

:::danger
Database keys are an **unsafe development convenience, not for production**. The master key sits next to the data it encrypts, so database access means plaintext access.
:::

## App secrets

**App secrets** are the secrets a login reads, users' TOTP two-factor secrets and the client secrets of [stored login providers](./setup/authentication.mdx#stored-on-the-database), and the Mogh supporter key a super admin sets in the UI or with Terraform (served by the [`/supporter` API](./ecosystem/api.md#supporter)). They are envelope encrypted like everything else, each bound to its user, provider or (the supporter key) its own purpose, and every one of them follows the **app key**, the key with the _App Key_ flag. It decides whether anyone can log in with TOTP or a stored provider, so only super admins set or clear it: on the key's page, with `app` on `CreateEncryptionKey` / `UpdateEncryptionKey`, or in Terraform. A new install's [first key](#the-first-key) holds the flag from the start, and there is no per-user or per-provider key choice.

| Event                                                                    | Where the secret lands, or what is refused                                                                                                                                                                                                                                                                                                          |
| ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A key is chosen as app key (`app: true`)                                 | Every app secret under another key moves onto it, re-encrypting only the wrapped data keys. The key must be loaded: `409` while it awaits initialization. Turning the flag off moves nothing.                                                                                                                                                       |
| New TOTP enrollment, client secret or supporter key, app key chosen      | Sealed under the app key.                                                                                                                                                                                                                                                                                                                           |
| New client secret, no app key                                            | Refused with `409` (choose an app key first): the fallback below is whatever key an admin marks _Default_ or creates last, and where client secrets rest is a super admin's call.                                                                                                                                                                   |
| New TOTP secret or supporter key, no app key                             | Falls back to a key that loads by itself at startup (`self_loading` on the key, in `GetEncryptionKey` and `ListEncryptionKeys`): the default key if it does, otherwise the most recently created active key that does. Memory keys are skipped, and so are External keys whose provider chain ends at a Memory key or runs through an archived one. |
| No app key and no such fallback (a Memory-only instance)                 | Refused with `400`.                                                                                                                                                                                                                                                                                                                                 |
| The picked key awaits initialization                                     | Refused with `409`: a new secret never lands on another key than the one picked.                                                                                                                                                                                                                                                                    |
| The picked key cannot be loaded (a missing key file, an unreachable KMS) | Refused with `503`.                                                                                                                                                                                                                                                                                                                                 |
| A provider saved with its client secret unchanged                        | The secret stays where it is.                                                                                                                                                                                                                                                                                                                       |
| A TOTP login while the key holding the secret cannot be loaded           | TOTP codes are refused with `503` and the reason. The user stays enrolled, so the second factor is still required, and everything else about the account keeps working, including logging in with a recovery code.                                                                                                                                  |
| A startup while the key holding the supporter key cannot be loaded       | The supporter key is ignored with a warning until the next start, so the badge does not show. Core starts anyway.                                                                                                                                                                                                                                   |

[Trusted issuers](./setup/authentication.mdx#trusted-issuers) store nothing secret, and the recovery codes shown at TOTP enrollment are stored as bcrypt hashes, not encrypted.

:::warning
The app key can be any kind, Memory included, but a **Memory** app key, or an External one whose provider chain ends at a Memory key, is a deliberate trade-off: after every restart, until it is initialized, enrolled users (the admin initializing it included) pass the second factor only with a recovery code, and stored login providers show as disabled, as they do the moment it is uninitialized. Keep a way in that needs no key, such as a password login without TOTP, an admin's API key, or a login provider from the Core config. The key page warns when the app key does not load by itself after a restart, and before a bulk move carries app secrets onto a key that does not (the move is allowed).
:::

<details>
<summary>Partial moves and unrotated_app_secrets</summary>

- A move that fails part way, for example on a secret whose current key cannot load, leaves the rest on their previous keys, and the key keeps the flag.
- `UpdateEncryptionKey` then returns the error, saying how many moved of how many.
- `CreateEncryptionKey` still succeeds and only logs a warning, since its response carries the only copy of a new Memory key's material. The record it returns has no count, so read the key back with `GetEncryptionKey`.
- How many are left shows as `unrotated_app_secrets` on `GetEncryptionKey` and on the app key's page; nonzero marks the app key unhealthy.
- Setting the flag again once the cause is fixed moves the remainder: the page's _Finish Move_ button, or `UpdateEncryptionKey` with the key's `id` and `app: true`.
- [Terraform](./ecosystem/terraform.md) sends `app` only when it changes, so re-applying does not finish a move.

</details>

<details>
<summary>Guarding keys and who may change them</summary>

- A key's page lists the users and login providers whose secrets it holds (`GetEncryptionKeyUsage`), the key counts as in use while it does, and a [bulk move](#rotation) carries them along, onto a key of any kind.
- A bulk move off the app key takes the _App Key_ flag to the target as well, before any secret moves, so app secrets written during the move land on the target.
- Bulk moving off the app key or off a key holding a login provider's client secret, archiving the app key and uninitializing it are super admin only.
- A key _guards_ the login providers' client secrets when it is the app key, when a client secret still rests under it (left behind by an app flag change or a move that did not finish), or when either of those loads through it: it bootstraps the credential of a key provider on their load chain.
- Uninitializing a guarding key and bulk moving off it take a super admin (as moving any key to another key provider does), and so do changes to a key provider a guarding key loads through, except a rename: its connection and credential fields, `UpdateKeyProviderEncryptionKey` and `RotateKeyProviderEnvelopeKey`. A plain admin gets `403`.
- A bulk move checks again as it writes: a plain admin's move never carries a client secret, nor a TOTP secret off a key that became the app key after the move was checked. Those stay on the source key, everything else moves, and the move answers `403`.
- Uninitializing the app key disables TOTP (recovery codes still work) and every stored login provider for everyone until the key loads again, which a Memory key only does once initialized.

</details>

## Ciphers

Every key encrypts with one of two AEAD ciphers, chosen per key as `cipher` (at create, or changed later with `UpdateEncryptionKey`, the key page, or Terraform). Both use the same 32-byte master key, so switching cipher never touches the key material.

| `cipher`                      | Notes                                                                                                                                                                                                                                                                                                                      |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `XChaCha20Poly1305` (default) | 192-bit random nonces, fast in software on every CPU.                                                                                                                                                                                                                                                                      |
| `Aes256Gcm`                   | AES-256-GCM, hardware accelerated where AES-NI is available. Its 96-bit random nonces bound one key to roughly 2^32 encryptions, and every file, secret and checkpoint is one wrap of the master key, so rotate the master key (`RotateEncryptionKey` onto a fresh key) before a single key approaches billions of writes. |

Every ciphertext carries a **format marker** naming the cipher it was produced with (`$aes256gcm$…` before the base64 payload), and decryption follows the marker, not the key's current setting. Changing a key's cipher therefore applies to new writes only: existing data keeps decrypting as is. The per-item envelope rotations (`RotateNodeEnvelopeKey`, `RotateSecretEnvelopeKey`, `RotateCheckpointEnvelopeKey`) re-encrypt an item's data under the new cipher, so run them for the items whose switch should be complete (the file and secret pages offer the first two as **Rotate Envelope**). The filesystem / environment wide rotations and `RotateEncryptionKey` only rewrap the data keys (under the target key's cipher): the data keeps the cipher it was written with.

## Bound ciphertexts

Every ciphertext is encrypted with the id of the row holding it as associated data, so it only decrypts where it was written. A ciphertext copied onto another row by someone with write access to the database, say an old checkpoint over a secret's current value, fails to decrypt instead of serving the old value.

| Ciphertext                                                                    | Bound to                                                                                                                                                                                                       |
| ----------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A file's contents                                                             | The file's id                                                                                                                                                                                                  |
| A secret's value                                                              | The secret's id                                                                                                                                                                                                |
| A checkpoint's data                                                           | The checkpoint's own id, not its file's or secret's. Each checkpoint is encrypted on its own, never a copy of the live ciphertext, so neither can stand in for the other, and neither can another checkpoint's |
| A provider credential, a login provider's client secret, a user's TOTP secret | The provider's or user's id                                                                                                                                                                                    |
| The supporter key                                                             | Its own purpose (a single row)                                                                                                                                                                                 |

A rollback stays a decrypt and a write: [restoring a checkpoint](./checkpoints.md) reads it back under its own id and writes the value to the file or secret, encrypted for that row. Rotations rewrap a data key under the associated data it was wrapped with, so moving keys never changes what a ciphertext is bound to.

## Key material in memory

Loaded master keys, unwrapped data keys, decrypted contents, provider credentials and values fetched from remote stores are all held in buffers **wiped when dropped** (via `zeroize`), and never appear in logs.

- **One buffer per master key** for the whole process, shared by reference: uninitializing it or archiving its key wipes the material as soon as the last request using it completes. Plaintext stays wrapped through interpolation and env file assembly, unwrapped only where it becomes an API response body.
- **Periphery does the same** for what it holds long term: the merged secrets kept in memory for an environment mount, and the contents snapshot behind each open file on a FUSE mount (one per file, shared by its open descriptors), are wiped when refreshed, closed or dropped. What Periphery has written to a tmpfs, and what the kernel keeps in its page cache, are the host's to protect.
- **The limit.** This protects against secrets lingering in freed memory on the Core and Periphery hosts, not against a process image taken while a request is in flight. Keep swap encrypted or disabled and core dumps off, exactly as for any process that decrypts data.

## Rotation

Rotating a resource to a different key re-encrypts only the wrapped data keys, not the data, so rotation is cheap. Checkpoints rotate with their resource, so history is never stranded on an old key, and both keys must be initialized to rotate.

```bash
# Move everything encrypted with `from` onto `to`, archived items included.
curl -X POST https://cicada.example.com/write/RotateEncryptionKey \
  -H "X-Api-Key: $CICADA_API_KEY" -H "X-Api-Secret: $CICADA_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "from": "enckey_...", "to": "enckey_..." }'
# => { "filesystems": 2, "environments": 3, "nodes": 41, "secrets": 17, "checkpoints": 120,
#      "secret_providers": 1, "filesystem_providers": 0, "key_providers": 1,
#      "login_providers": 1, "users": 4, "supporter_key": 1, ... }
```

- **Per filesystem.** Changing a filesystem's key rotates every file on it, archived and checkpoints included. A rotation that fails part way leaves the rest on their previous keys and flags the filesystem unhealthy with the unrotated count, and saving the key again rotates the remainder (Terraform does so on the next apply; see [Filesystems](./filesystems.md#encryption-key)).
- **Bulk move.** A key's page (`GetEncryptionKeyUsage`) shows everything encrypted with it: filesystems using it, files, secrets, checkpoints, secret / filesystem provider credentials, the KMS credentials of key providers it bootstraps, the [app secrets](#app-secrets) it holds (login provider client secrets, users' TOTP secrets, the supporter key), and archived items still holding ciphertext. From there admins move everything between keys in either direction, via `RotateEncryptionKey`.
- **Flags.** The _Default_ flag stays on the source key, while a move off the app key takes the _App Key_ flag along and needs a super admin, as does a move carrying a login provider's client secret or off a key the app secrets load through (see [App secrets](#app-secrets)).

In [Terraform](./ecosystem/terraform.md), `lifecycle { create_before_destroy = true }` on every `cicada_encryption_key` makes a replacement (`tofu apply -replace=...`) create the new key, re-point every `encryption_key` reference and delete the old key last.

<details>
<summary>Refused targets, partial moves and what counts as a change</summary>

- An archived target key is refused (`400`).
- **Contents stay put.** A rotated file or secret keeps its `updated_at` (a mounted file's mtime): devices don't fetch it again and environment fingerprints hold still. Only the per-item envelope rotations (`RotateNodeEnvelopeKey`, `RotateSecretEnvelopeKey`), which re-encrypt the data, count as a change.
- **Partial moves.** A move that fails part way leaves the already-moved items on the new key, and re-running it moves the rest. A move whose target loads through one of the key providers the source bootstraps is refused with `400` before anything moves (see [Key providers](#key-providers)).

</details>

## Deleting is archiving

Deleting a key is blocked while any **active** resource references it, a checkpoint of an active file or secret included, so bulk move everything onto another key (or delete it) first. Deleting a key no active resource references archives it, so a `tofu destroy` that archives everything encrypted under a key archives the key too. Deleting an **archived** key removes it permanently, once nothing references it anymore.

| Key state    | Loaded                                                                    | Flags                                                                                                                            | Resources under it                                                                                                                                                                                                       | The next delete                                                                                                                             |
| ------------ | ------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------- |
| **Active**   | Yes (a Memory key once initialized)                                       | All                                                                                                                              | Read and written as usual                                                                                                                                                                                                | Archives the key. Refused while an active resource, or a checkpoint of one, references it.                                                  |
| **Archived** | No: skipped at startup, hidden from listings, unusable until **restored** | _Default_ and _App Key_ cleared; the [`kms` flag](#serving-as-a-kms) survives, wrap and unwrap answering `409` until the restore | Archived resources keep referencing it. Reading their contents (an old version of a soft-deleted secret on the [Vault API](./ecosystem/vault-api.md)) and restoring them answer `409`: restore the encryption key first. | Purges the key. Refused (`400`) while archived resources still reference it: purge them from the [archive](./checkpoints.md#archive) first. |
| **Purged**   | Gone                                                                      | Gone                                                                                                                             | Were purged before it                                                                                                                                                                                                    | None                                                                                                                                        |

- The record is kept while archived, including any KMS-wrapped blob or remote secret ref, so archiving is a clean way to retire, say, an OVH KMS key without Core contacting the KMS on every boot.
- Archiving the app key needs a super admin, and so do archiving and purging a key holding the [`kms` flag](#serving-as-a-kms).
- Restoring initializes the key on the spot, except Memory kinds, which always need their material submitted.

<details>
<summary>A failed load on restore, and the dependency order for restoring and purging</summary>

- A self-loading key whose load fails (an unreachable KMS) still restores: check `initialized` on the response, the key retries on first use or takes the backed up material through Initialize.
- An archived key still pins its provider: the provider can be archived too, but not permanently deleted until the key is purged.
- The key cannot be restored while its provider is archived: restore the provider first.
- Restore the key before the resources: restoring a resource whose key is archived answers `409`, including a folder holding a file on the key and a file or secret with a checkpoint on it.
- Purge in the opposite order: the archived resources (files, secrets, checkpoints), then the key, then its provider.

</details>
