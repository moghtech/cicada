# Encryption Keys

All secret values and file contents are stored in the database **encrypted at rest**, using envelope encryption with XChaCha20-Poly1305. Every secret, file, and checkpoint gets its own data key, and that data key is wrapped by a named **encryption key** — the master key — identified on the resource.

Encryption keys are managed by admins in the UI or over the API. You can run everything under a single key, or point different filesystems and environments at different keys — for example, a separate key for the `prod` secret environment that only production operators ever initialize. The key is **entity-wide**: every file encrypts under its filesystem's key (see [Filesystems](./filesystems.md#encryption-key)), and every secret under its environment's key, managed on the environment (see [Secrets](./secrets.md#environments)). Changing the key rotates every item onto it; stragglers from an interrupted rotation surface as an unrotated count on the record, finished by saving the key again.

When something is encrypted without an explicit key choice, Cicada uses the **default key**: the key marked *Default* (at most one key can hold the flag — a key's page has a *Make Default* action, and setting it takes the flag off the previous holder), or the most recently created active key when none is marked. Archiving a key clears its default flag.

## Memory keys

The 32-byte master key is **never persisted anywhere**: when you create a Memory key, Cicada generates it (or accepts one you supply) and returns it **once**, in the create response. Store it somewhere safe — a password manager, a KMS, a hardware token. It cannot be retrieved from Cicada again.

Because the key lives only in Core's process memory, it must be **initialized after every Core restart**: an admin submits the key material via the UI's Initialize prompt or the `InitializeEncryptionKey` API call. Until then, the key shows an *Uninitialized* badge, data bound to it cannot be read or written, and devices mounting affected filesystems receive no contents.

Cicada verifies submitted key material against an encrypted verification blob stored at creation time, so a wrong key is rejected outright rather than silently decrypting garbage. Keys can also be explicitly **uninitialized**, dropping them from Core's memory without a restart — useful for sealing off sensitive data on demand.

:::warning
Anyone with database access sees only ciphertext, and a stolen database backup is useless without the Memory key material. The flip side: **if you lose the key material itself, the data it protects is gone.** Treat the create-response key like the root secret it is, and factor it into your [backup story](./setup/backup.md).
:::

## Disk keys

Disk keys point at a base64-encoded key file on the **Core host's local disk**, at a path you choose when creating the key. If the file already exists, its key is used; otherwise Cicada generates a key (or takes one you supply) and writes it to the path, readable only by the Core process user. The key loads automatically — no initialization step after restarts — and is checked against the verification blob every time it is loaded, so a swapped or corrupted file is rejected rather than silently encrypting new data under the wrong key.

Because the key never touches the database, Disk keys avoid key / data colocation whenever Core runs on a different system than the database: a stolen database or backup alone is not enough to decrypt. Anyone with filesystem access to the Core host still gets the key, though — for stronger isolation use Memory keys.

## Key providers

**External** keys keep the master key **outside Cicada**, in an external KMS: OVH KMS, OpenStack Key Manager (Barbican), Vault / OpenBao, or Bitwarden / Vaultwarden. The connection to that KMS is a **Key Provider**: the endpoint and one credential, managed on the *Providers* tab of the Encryption page. An External key has a single kind, `External`, and is created *on* a provider — the provider's kind decides which KMS holds the key and what its settings mean (listed under each KMS below). The key carries only its own location on the provider (the wrapped blob, the secret ref, the KV path, or the vault item id), so one credential serves any number of keys on the same KMS: rotating to a fresh key against the same KMS, or rotating the KMS credential itself, touches one record. A key can be moved to another provider of the same kind (say, the same Vault reached through a different token); its location on the KMS stays.

A key provider is configured with the connection settings of its kind (listed under each kind below) and a credential, supplied exactly one of two ways. Endpoints are plain base URLs: one carrying credentials in the URL itself (`https://user:password@kms.example.com`) is refused with `400` — credentials belong in the credential field, where they are encrypted and kept out of logs and error messages. The same applies to [secret and filesystem providers](./secrets.md#secret-providers).

- **Encrypted on the database** (the default in the UI): the credential is envelope encrypted under a local **bootstrap key** of `Disk` or `Memory` kind and stored on the provider's row. It is write-only over the API — reads only report that a credential is stored, and which bootstrap key wraps it. The key provider's page moves a stored credential between bootstrap keys in place.
- **Files on the Core host** (`token_path` / `certificate_path`): read on use, so they can be rotated externally — for example by a mounted Kubernetes secret — without touching the Cicada API.

Database storage changes what a **host-only breach** yields. With credential files, a stolen Core host disk hands the attacker a live KMS credential — and for Vault providers, the master key material it can fetch, which revocation cannot un-leak. With database storage, the host disk holds only a bootstrap key with no ciphertext to apply it to, and the database holds only ciphertext: an attacker needs both, while the KMS-side credential stays revocable for damage control.

The hierarchy is exactly two levels: bootstrap keys are self-loading local kinds and never go through a provider themselves (`Database` kind is rejected as a bootstrap — it would put the credential and its wrapping key in the same place; External keys are rejected because they would recurse). At startup, local keys load first, then External keys resolve their provider's credential and load.

A **Memory bootstrap key** gives an unseal posture: after every Core restart, the External keys on the providers it bootstraps stay unloadable until the Memory key's material is submitted through **Initialize** — nothing on the Core host can decrypt anything on its own. A **Disk bootstrap key** trades that for fully automatic startup while still protecting against offline disk theft.

Creating a Vault, Barbican or Bitwarden provider verifies the credential against the KMS first, and the **Test Provider** action re-checks connectivity any time (for OVH KMS by unwrapping one of the provider's keys, so it needs a key on the provider). Provider changes apply the next time a key loads: keys already cached in Core memory keep working until Core restarts or they are **uninitialized**. A bootstrap key counts as in-use by the providers it wraps: it cannot be archived while they reference it, and bulk moves of a bootstrap key's items only accept another `Disk` / `Memory` key as the target when provider credentials are among them.

Deleting a provider is refused while any *active* encryption key lives on it: delete the keys first. Like the other entities, deleting moves the provider to the [archive](./checkpoints.md#archive), from which it can be restored or permanently deleted. Archived keys keep referencing their provider — they cannot be restored while it is archived, and the provider cannot be permanently deleted until they are purged.

## OVH KMS keys

External keys on an OvhKms provider combine the automatic loading of Disk keys with the off-host security of Memory keys, by anchoring the key to a service key held in an [OVHcloud KMS](https://www.ovhcloud.com/en/identity-security-operations/key-management-service/). At creation, the 32-byte master key is generated inside the KMS and returned **wrapped** (encrypted) by your service key — Cicada stores only the wrapped blob in the database. On first use after each Core restart, the blob is unwrapped through the KMS REST API, checked against the verification blob, and cached in Core memory — no initialization step, and a stolen database or backup is useless without access to your KMS.

Because the key is born inside the KMS, supplying a pre-existing key is not supported on this provider kind. To move existing data onto an OVH KMS key, create it fresh and use [rotation](#rotation).

An OvhKms **key provider** is configured with:

- **Endpoint** — the regional KMS REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`.
- **KMS ID** — the KMS (okms) domain id (UUID). Fixed at creation: the wrapped keys are bound to the domain.
- Credentials: a **bearer token** ([Personal Access Token or service account access token](https://docs.ovhcloud.com/en/guides/manage-and-operate/kms/okms-authentication-methods)), or a KMS **access certificate** and its **private key** (PEM) for mTLS — supplied inline (stored encrypted under a bootstrap key) or as file paths on the **Core host**. One of token / certificate is required. The identity behind it needs an IAM policy on the KMS domain granting the two actions below.

An External **key** on it is configured with:

- **Service Key ID** — the id (UUID) of the service key that wraps the master key. Use a symmetric (AES 256) key with the **wrapKey / unwrapKey** operations enabled. Several keys on one provider may use different service keys.

Cicada calls exactly two endpoints on the KMS — `datakey` to generate the wrapped master key, and `datakey/decrypt` to unwrap it — so the [IAM policy](https://docs.ovhcloud.com/en/guides/account-and-service-management/account-information/iam-policy-ui) on the KMS domain needs only their two actions:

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

Mind the channel and the capitalization: these are `okms:apikms` (**regional data plane**) actions with a capital K in `dataKey`, not the `okms:apiovh:serviceKey/datakey` / `datakeyDecrypt` pair listed for the OVHcloud API — Cicada calls the regional endpoint directly. `dataKey/create` is only exercised when a key is created or rotated: a Core that just loads existing keys runs on `dataKey/decrypt` alone. The **wrapKey / unwrapKey** operations above are a property of the service key itself, set when you create it in OVHcloud, and are not IAM actions.

Cicada never lists or reads key metadata, so no `serviceKey/get` grant is needed — and with none, there is no permission-free call to probe with: a provider is verified through its keys, so creating the first key is what exercises the KMS, and **Test Provider** unwraps one of the provider's existing keys.

The create response returns the raw key **once**, like a Memory key — save it as a disaster-recovery backup. If the KMS (or your access to it) ever goes away, submit that backup through the key's **Initialize** action: it is verified against the verification blob and loaded into Core memory, bringing the key online without the KMS. Creating the key also proves the KMS config and credentials work before anything is encrypted under it.

Only one KMS round trip is made per key per Core process lifetime, so read and write performance is identical to the other kinds. Keys are loaded at Core startup, so an unreachable KMS or bad credentials show up in the startup logs; a key that fails to load shows *Uninitialized* and retries automatically on first use. **Uninitialize** drops the cached key, forcing a fresh unwrap (and so a fresh KMS permission check) on next use. Revoking the credential or service key in OVHcloud prevents the key from loading on the next restart or uninitialize — a running Core keeps its cached copy until then.

:::warning
Deleting or deactivating the service key in the OVHcloud KMS makes the wrapped master key permanently unrecoverable — every Cicada key wrapped by it dies with it, after the cached copy drops. Treat the KMS service key's lifecycle as part of your [backup story](./setup/backup.md).
:::

## OpenStack Key Manager (Barbican) keys

External keys on a Barbican provider store the master key as a secret in an [OpenStack Key Manager](https://docs.openstack.org/barbican/latest/) — no key material ever touches Cicada's database, which holds only the secret ref. On first use after each Core restart, the key is fetched through the Key Manager REST API, checked against the verification blob, and cached in Core memory — no initialization step, and a stolen database or backup is useless without access to your OpenStack project.

A Barbican **key provider** is configured with:

- **Key Manager Endpoint** — eg. `https://keymanager.example.com:9311`.
- **Keystone Auth Endpoint** — the identity endpoint used to authenticate, eg. `https://keystone.example.com:5000`.
- **Application Credential ID** — the id (UUID) of a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) with access to the Key Manager.
- The **application credential secret** — supplied inline (stored encrypted under a bootstrap key) or as a file path on the **Core host**.

An External key on it needs no configuration beyond the provider: the secret is created in the Key Manager under the key's name, and only its ref is stored.

Unlike on OVH KMS, you may supply a pre-existing key at creation — Barbican stores whatever Cicada gives it. Either way the create response returns the raw key **once**; save it as a disaster-recovery backup, which can be submitted through the key's **Initialize** action if Key Manager access is ever lost. Creating the key stores the secret immediately, proving the config and credentials work before anything is encrypted under it.

Startup loading, *Uninitialized* handling, Initialize / Uninitialize, archiving, and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the secret in the Key Manager (or losing the OpenStack project holding it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the Cicada key never touches the Barbican secret — clean it up in OpenStack when the key is permanently deleted.
:::

## Vault / OpenBao keys

External keys on a Vault provider store the master key as a KV version 2 secret in a [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) (identical API) — no key material ever touches Cicada's database, which holds only the KV location. On first use after each Core restart, the key is fetched through the Vault REST API, checked against the verification blob, and cached in Core memory — no initialization step, and a stolen database or backup is useless without access to your Vault.

A Vault **key provider** is configured with:

- **Vault Address** — eg. `https://vault.example.com:8200`.
- A **Vault token** permitted to read (and, at key creation, write) the keys' KV locations — supplied inline (stored encrypted under a bootstrap key) or as a file path on the **Core host**.
- **AppRole Role ID** (optional) — set it to authenticate via [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) (`auth/approle/login`) instead of a static token; the credential then holds the **secret id**.

An External **key** on it is configured with:

- **KV Path** — the KV v2 location to hold the key, as `mount/sub/path`, eg. `secret/cicada/master-key`.

Like Disk key files, an existing key secret at the location is the source of truth: if the KV path already holds a secret with a `key` field, that key is loaded (and checked against a supplied pre-existing key); otherwise the generated or supplied key is written there. Either way the create response returns the raw key **once**; save it as a disaster-recovery backup, which can be submitted through the key's **Initialize** action if Vault access is ever lost. Creating the key reads or stores the secret immediately, proving the config and credentials work before anything is encrypted under it.

Startup loading, *Uninitialized* handling, Initialize / Uninitialize, archiving, and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the KV secret (or the token losing read access to it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the Cicada key never touches the Vault secret — clean it up in Vault when the key is permanently deleted.
:::

## Bitwarden / Vaultwarden keys

External keys on a Bitwarden provider store the master key as the password of a login item in a [Bitwarden](https://bitwarden.com/) Password Manager vault — Bitwarden cloud (US `vault.bitwarden.com`, EU `vault.bitwarden.eu`) or a self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) (identical API) — so no key material ever touches Cicada's database, which holds only the item id. The vault is end-to-end encrypted: the server only ever sees ciphertext, so on first use after each Core restart Core logs in with the account's API key, derives the master key from the master password (PBKDF2 or Argon2id, per the account's KDF settings), unlocks the vault and decrypts the item client-side, checks the key against the verification blob, and caches it in Core memory — no initialization step, and a stolen database or backup is useless without the Bitwarden account.

A Bitwarden **key provider** is configured with:

- **Server Address** — the base address serving `/api` and `/identity`: your Vaultwarden address, or `https://vault.bitwarden.com` / `https://vault.bitwarden.eu`.
- **Identity Address** (optional) — the identity server base address when it differs from `{server}/identity`, eg. `https://identity.bitwarden.com`.
- **API Key Client ID** — the account's personal API key `client_id` (`user.<uuid>`), from *Settings → Security → Keys* in the web vault. API-key login bypasses two-factor and new-device verification, which is what lets a headless Core log in.
- The **API Key Client Secret** and the account **Master Password** — the two parts of the credential. Supplied inline (both stored encrypted under a bootstrap key), or as a `token_path` JSON file on the **Core host** holding both: `{"client_secret": "...", "password": "..."}`.

An External **key** on it is configured with:

- **Item** — the name of the login item to hold the key, or `id:<uuid>` for an existing item. The record stores the item id, so renaming the item in Bitwarden afterwards is safe.

Like Disk key files, an existing item is the source of truth: if an item with that exact name exists (personal vault or a shared collection), the key is loaded from its password (login item) or notes (secure note) and checked against a supplied pre-existing key — a mismatch is refused with `400`; otherwise a login item of that name is created in the personal vault, with the note `Cicada encryption key '<name>'. Do not edit or delete.`. Either way the create response returns the raw key **once**; save it as a disaster-recovery backup, which can be submitted through the key's **Initialize** action if vault access is ever lost. Creating the key reads or stores the item immediately, proving the config and credentials work before anything is encrypted under it. Two or more items sharing the name is an error — pick one with `id:<uuid>`.

Accounts on Bitwarden's new **v2 encryption** (COSE / XChaCha20) are not supported yet: Core detects them at login and fails with a clear error rather than misreading the vault. Every Vaultwarden account and the vast majority of Bitwarden cloud accounts use the legacy scheme.

Startup loading, *Uninitialized* handling, Initialize / Uninitialize, archiving, and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the item (or moving it to the trash, editing its password, or the account losing access to the collection sharing it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the Cicada key never touches the Bitwarden item — clean it up in the vault when the key is permanently deleted.
:::

## Database keys

Database keys store the base64-encoded master key in the database row itself and load it automatically — no initialization step after restarts.

:::danger
Database keys are an **unsafe development convenience, not for production**. The master key sits next to the data it encrypts, so database access means plaintext access.
:::

## Ciphers

Every key encrypts with one of two AEAD ciphers, chosen per key as `cipher` (create, or change later with `UpdateEncryptionKey`, the key page, or terraform):

| `cipher` | Notes |
|---|---|
| `XChaCha20Poly1305` (default) | 192-bit random nonces, fast in software on every CPU. |
| `Aes256Gcm` | AES-256-GCM, hardware accelerated where AES-NI is available. Its 96-bit random nonces bound one key to roughly 2^32 encryptions; every file, secret and checkpoint is one wrap of the master key, so rotate the master key (`RotateEncryptionKey` onto a fresh key) before a single key approaches billions of writes. |

Both use the same 32-byte master key, so switching cipher never touches the key material. Every ciphertext Cicada writes carries a **format marker** naming the cipher it was produced with (`$aes256gcm$…` in front of the base64 payload), and decryption follows the marker, not the key's current setting. Changing a key's cipher therefore applies to new writes only: existing files, secrets, checkpoints and provider credentials keep decrypting as they are, and the envelope key rotations (`RotateNodeEnvelopeKey`, `RotateSecretEnvelopeKey`, the filesystem / environment wide rotations, and `RotateEncryptionKey` for the wrapping layer) re-encrypt them under the new cipher when you want the switch to be complete. Ciphertexts written before markers existed carry none and are read as XChaCha20-Poly1305.

## Key material in memory

Loaded master keys, unwrapped data keys, decrypted file and secret contents, provider credentials and the values fetched from remote stores are all held in buffers that are **wiped when they are dropped** (via `zeroize`), and never appear in log output. A master key lives in exactly one buffer for the whole process, shared by reference, so uninitializing it (or archiving its key) wipes the material as soon as the last request using it completes. Plaintext stays wrapped through interpolation and env file assembly, and is only handed over unwrapped where it becomes an API response body.

Periphery does the same for what it holds long term: the merged secrets kept in memory for an environment mount, env file or secret directory (to repair the files without a fetch) and the contents snapshot behind each open file on a FUSE mount are wiped when refreshed, closed or dropped. What Periphery has already written to a tmpfs, and what the kernel keeps in its page cache after a read, are the host's to protect.

This protects against secrets lingering in freed memory on the Core and Periphery hosts. It does not protect a process image taken while a request is in flight: keep swap encrypted or disabled and core dumps off, exactly as you would for any process that decrypts data.

## Rotation

Rotating a resource to a different encryption key re-encrypts only the wrapped data keys, not the data itself, so rotation is cheap. A resource's checkpoints are rotated along with it, so history is never stranded on an old key. Both the old and new key must be initialized to rotate.

Files rotate per filesystem: changing a filesystem's encryption key rotates every file on it (archived included, checkpoints too) onto the new key. A rotation that fails part way leaves the remaining files on their previous keys — the filesystem is flagged unhealthy with the count of unrotated files — and saving the filesystem's key again rotates the remainder (see [Filesystems](./filesystems.md#encryption-key)).

An encryption key's page shows everything encrypted with it — filesystems using it as their key, files, secrets, checkpoints, secret / filesystem provider credentials, and the KMS credentials of key providers it bootstraps, including archived items still holding ciphertext. From there admins can **bulk move** everything between keys (in either direction) in one operation, via the `RotateEncryptionKey` API. A bulk move that fails part way leaves already-moved items on the new key; re-running it moves the remainder.

## Deleting is archiving

Deleting an encryption key is blocked while any resource still references it — bulk move everything onto another key first. Deleting an unreferenced key moves it to the [archive](./checkpoints.md#archive): the key record (including any KMS-wrapped blob or remote secret ref) is kept, but the key is hidden from listings, skipped at startup, and cannot be used or initialized until **restored**. This makes archiving a clean way to retire, say, an OVH KMS key without Core contacting the KMS on every boot — restore it whenever it is needed again (an archived key still pins its key provider: the provider can be archived too, but not permanently deleted until the key is purged, and the key cannot be restored while its provider is archived). Restoring initializes the key on the spot (except Memory kinds, which always need their key material submitted), so a restored key is immediately ready for use. Deleting an **archived** key removes it permanently.
