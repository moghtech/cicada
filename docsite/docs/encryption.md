# Encryption Keys

All secret values and file contents are stored in the database **encrypted at rest**, using envelope encryption with XChaCha20-Poly1305 or AES-256-GCM. Every secret, file, and checkpoint gets its own data key, and that data key is wrapped by a named **encryption key**, the master key, identified on the resource.

Encryption keys are managed by admins in the UI or over the API. Run everything under one key, or point different filesystems and environments at different keys, for example a separate key for `prod` that only production operators initialize. The key is **entity-wide**. Every file encrypts under its filesystem's key (see [Filesystems](./filesystems.md#encryption-key)), every secret under its environment's (see [Secrets](./secrets.md#environments)). Changing it rotates every item, and stragglers from an interrupted rotation surface as an unrotated count, finished by saving the key again.

Without an explicit key choice, Cicada uses the **default key**, meaning the one marked *Default* (at most one can hold the flag, and turning on a key's *Default Key* switch takes it off the previous holder), or the most recently created active key when none is marked. A separate *App Key* flag, also held by at most one key, picks the key the [app secrets](#app-secrets) rest under (users' TOTP secrets, login provider client secrets). Archiving a key clears both flags, and an archived key can hold neither: setting a flag on a key that a concurrent request archives first is refused with `409`, so a restored key never comes back holding one.

## The first key

A new install has no encryption key, so Core creates one on its first start: a [Disk key](#disk-keys) named **Local**, holding both the *Default* and the *App Key* flag, with its key file generated at `first_key_path` (`CICADA_FIRST_KEY_PATH`, default `/config/keys/local.ec`, on the `keys` volume beside Core's own key pair). Everything can be stored, TOTP enrolled and a login provider's client secret kept from the first login on, without a key to create first. The creation is recorded in the [audit trail](./audit-logs.md) with Core itself as the actor (method `CreateFirstEncryptionKey`).

It is a regular key afterwards: rename it, move the flags to another key, [bulk move](#rotation) everything off it onto a Memory or KMS key when the material should never sit on the Core host, archive it. Core creates it only while the install has **no key at all**, archived ones included, so an install that has or had keys never gets a second one, and purging every key brings it back on the next start. Like every Disk key file, `local.ec` is the only copy of the material: back the `keys` volume up with the database (see [Backup](./setup/backup.md)). A database restored or wiped while the volume survived gets the Local key back with the same material, since an existing file at the path is adopted, as for any Disk key.

To start without it, set `skip_first_key_creation = true` (`CICADA_SKIP_FIRST_KEY_CREATION`). The install then has no encryption key until an admin creates one, and nothing can be stored before then (see [App secrets](#app-secrets) for what a missing app key refuses). A first key Core cannot create, for example at an unwritable path, is a warning in the startup log, never a failed start: the install is simply in that same state. Running Core outside Docker, point `first_key_path` at a directory Core can write, which it creates if missing.

## Memory keys

The 32-byte master key is **never persisted anywhere**. Cicada generates it (or accepts one you supply, base64url encoded with or without the trailing `=` padding) and returns it **once**, in the create response. Store it somewhere safe, a password manager, a KMS, a hardware token. It cannot be retrieved again.

Since the key lives only in Core's process memory, it must be **initialized after every Core restart**, by an admin submitting the material through the UI's Initialize prompt or `InitializeEncryptionKey`. Until then the key shows *Uninitialized*, data bound to it cannot be read or written, and devices mounting affected filesystems receive no contents.

Submitted material is verified against an encrypted blob stored at creation, so a wrong key is rejected rather than silently decrypting garbage. Keys can also be explicitly **uninitialized** by an admin (a key [guarding the login providers' client secrets](#app-secrets), the app key included, by a super admin), dropping them from Core's memory without a restart, to seal off sensitive data on demand.

:::warning
Anyone with database access sees only ciphertext, and a stolen database backup is useless without the Memory key material. The flip side is that **if you lose the key material itself, the data it protects is gone.** Treat the create-response key like the root secret it is, and factor it into your [backup story](./setup/backup.md).
:::

## Disk keys

Disk keys point at a base64url-encoded key file (padding optional) on the **Core host's local disk**, at a path you choose. An existing file is used as is, otherwise Cicada generates a key (or takes one you supply) and writes it there, readable only by the Core process user. It loads automatically with no initialization step, and is checked against the verification blob each time, so a swapped or corrupted file is rejected rather than silently encrypting under the wrong key.

Since the key never touches the database, Disk keys avoid key / data colocation when Core and the database are on different systems, so a stolen database alone is not enough. Anyone with filesystem access to the Core host still gets the key, so for stronger isolation use Memory keys.

The path names a file on the Core host, so creating a Disk key or changing its path takes a **super admin** (`403` for an admin). See [Paths on the Core host](./access-control.md#paths-on-the-core-host) for why.

## Key providers

**External** keys keep the master key **outside Cicada**, in OVH KMS, OpenStack Key Manager (Barbican), Vault / OpenBao, or another Cicada Core. The connection is a **Key Provider**, holding the endpoint and one credential, managed on the UI's *Key Providers* page. An External key is created *on* a provider, whose kind decides which KMS holds it and what its settings mean (listed below). The key carries only its own location there (the wrapped blob, secret ref, or KV path), so one credential serves any number of keys on that KMS, and rotating to a fresh key or rotating the credential touches one record. A key can move to another provider of the same kind, keeping its KMS location.

A key provider holds its kind's connection settings and a credential, supplied one of two ways. Endpoints are plain base URLs, and one carrying credentials (`https://user:password@kms.example.com`) is refused with `400`, since credentials belong in the credential field where they are encrypted and kept out of logs. The same applies to [secret and filesystem providers](./secrets.md#secret-providers).

- **Encrypted on the database**, the UI default. Envelope encrypted under a **bootstrap key** of any kind and stored on the provider's row. It is write-only, so reads report only that a credential exists and which bootstrap key wraps it. The provider's page moves it between bootstrap keys in place.
- **Files on the Core host** (`token_path` / `certificate_path` / `certificate_key_path`) are read on use, so they can be rotated externally, for example by a mounted Kubernetes secret, without touching the Cicada API. Setting or changing a path takes a **super admin**, since Core sends what it reads there to the provider's endpoint (see [Paths on the Core host](./access-control.md#paths-on-the-core-host)).

Database storage changes what a **host-only breach** yields. With credential files, a stolen host disk hands over a live KMS credential, and for Vault providers the master key material it can fetch, which revocation cannot un-leak. With database storage the host disk holds only a bootstrap key with no ciphertext to apply it to, so an attacker needs both, and the KMS-side credential stays revocable.

The bootstrap key's kind sets the posture, and the choice is yours:

- A **Memory bootstrap key** gives an unseal posture. After every restart, the External keys on the providers it bootstraps stay unloadable until its material is submitted through **Initialize**, so nothing on the host decrypts anything on its own.
- A **Disk bootstrap key** trades that for automatic startup while still protecting against offline disk theft.
- A **Database bootstrap key** puts the credential and its wrapping key in the same database, so a database breach alone yields the KMS credential. The KMS still adds revocation, its own audit trail, and destroying the key there to shred everything under it.
- An **External bootstrap key** chains the provider behind another provider, for example a Vault token wrapped by a key in OVH KMS. Chains can be any depth, and each key loads the chain behind it on first use.

A chain must end at a non-External key. A change that would make a key load through itself is refused with `400`, whether it moves a key to another provider, moves a provider's credential to another bootstrap key, or bulk moves a bootstrap key's items onto a key that loads through one of the providers it bootstraps. At startup Disk and Database keys load first, then External keys, each resolving its provider's credential (and any chain behind it) as it loads.

Creating a Vault, Barbican or Cicada provider verifies the credential first, and **Test Provider** re-checks any time (for OVH KMS by unwrapping one of its keys, so it needs a key). Provider changes apply the next time a key loads, so keys already cached keep working until Core restarts or they are **uninitialized**. A bootstrap key counts as in-use by the providers it wraps, so it cannot be archived while active ones reference it.

An update (`UpdateKeyProvider`) changes only the fields it sends. Sending a new credential switches the provider to database storage, and setting a file path (a super admin's write) switches it to files. An empty string clears a credential file path or one part of the stored credential. This lets an OvhKms provider drop its token and keep its certificate (or the other way round), or drop a separate private key file once the certificate PEM holds the key. What remains must still hold a credential for the kind: a token or a certificate for OvhKms, a token for Barbican and Vault, the API secret or signing key for Cicada. A certificate key path also needs its certificate path. An update that breaks either rule is refused with `400`, and so is one that would break them together with a concurrent update. An update that keeps a stored credential part is refused with `409` when the stored credential changed after the update read it, so a concurrent credential change is never silently reverted. Retry the update in that case.

Changing the `endpoint`, or a Barbican provider's `auth_endpoint`, needs the credential again in the same update, since Core never sends a stored credential to a new endpoint. Sending the stored value back (compared trimmed) is no change. Send the credential inline, as `credential` or, for OvhKms, a complete credential on its own (the token as `credential`, or a `certificate` with its private key), plus a bootstrap `encryption_key` when the provider was on files. With the endpoint moving, an OvhKms update does not merge the stored parts back in: the parts sent replace the stored credential, so a token sent alone drops a stored certificate. Or, as a super admin, send the credential file paths again, even unchanged. Every path the provider stores (`token_path`, `certificate_path`, `certificate_key_path`) must be sent again or cleared with an empty string, since one left out would still be read and sent to the new endpoint. Anything else is refused with `400`, which does not name a missing path (see [Changing a provider's endpoint](./access-control.md#changing-a-providers-endpoint)). An OvhKms update that sends the `endpoint` while keeping a stored part is refused with `409` when a concurrent update moved the endpoint after it read the provider, since the kept part would otherwise reach an endpoint it was never entered for. Retry it in that case. A Cicada provider's `credential_id`, choosing its auth mode, follows the same rule, and every update changing its endpoint, credential or `credential_id` is verified against the remote before it is stored, as for [Cicada secret providers](./secrets.md#cicada-secrets). A provider that the app key or another key [guarding the login providers' client secrets](#app-secrets) loads through takes a super admin for every change but a rename on top of that.

Deleting a provider is refused while any *active* encryption key lives on it, so delete the keys first. Like the other entities, deleting moves the provider to the [archive](./checkpoints.md#archive), from which it can be restored or permanently deleted. Archived keys keep referencing their provider, so they cannot be restored while it is archived, and the provider cannot be permanently deleted until they are purged.

## OVH KMS keys

External keys on an OvhKms provider combine the automatic loading of Disk keys with the off-host security of Memory keys, anchoring to a service key in an [OVHcloud KMS](https://www.ovhcloud.com/en/identity-security-operations/key-management-service/). At creation the 32-byte master key is generated inside the KMS and returned **wrapped** by your service key, and Cicada stores only that blob. On first use after each restart it is unwrapped through the KMS REST API, checked against the verification blob, and cached in memory. No initialization step, and a stolen database is useless without access to your KMS.

Because the key is born inside the KMS, supplying a pre-existing key is not supported on this provider kind. To move existing data onto an OVH KMS key, create it fresh and use [rotation](#rotation).

An OvhKms **key provider** is configured with the following settings.

- **Endpoint** is the regional KMS REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`.
- **KMS ID** is the KMS (okms) domain id (UUID). It is fixed at creation, since the wrapped keys are bound to the domain.
- The **credentials** are either a **bearer token** ([Personal Access Token or service account access token](https://docs.ovhcloud.com/en/guides/manage-and-operate/kms/okms-authentication-methods)), or a KMS **access certificate** and its **private key** (PEM) for mTLS, supplied inline (stored encrypted under a bootstrap key) or as file paths on the **Core host**. One of token or certificate is required. The identity behind it needs an IAM policy on the KMS domain granting the two actions below.

An External **key** on it is configured with one setting.

- **Service Key ID** is the id (UUID) of the service key that wraps the master key. Use a symmetric (AES 256) key with the **wrapKey / unwrapKey** operations enabled. Several keys on one provider may use different service keys.

Cicada calls exactly two endpoints on the KMS, `datakey` to generate the wrapped master key and `datakey/decrypt` to unwrap it, so the [IAM policy](https://docs.ovhcloud.com/en/guides/account-and-service-management/account-information/iam-policy-ui) on the KMS domain needs only their two actions.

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

Mind the channel and the capitalization. These are `okms:apikms` (**regional data plane**) actions with a capital K in `dataKey`, not the `okms:apiovh:serviceKey/datakey` / `datakeyDecrypt` pair listed for the OVHcloud API, since Cicada calls the regional endpoint directly. `dataKey/create` is exercised only on key creation or rotation, so a Core that just loads existing keys runs on `dataKey/decrypt` alone. **wrapKey / unwrapKey** are a property of the service key itself, set when you create it in OVHcloud, not IAM actions.

Cicada never lists or reads key metadata, so no `serviceKey/get` grant is needed. That leaves no permission-free call to probe with, so a provider is verified through its keys. Creating the first key exercises the KMS, and **Test Provider** unwraps an existing one.

The create response returns the raw key **once**, like a Memory key, so save it as a disaster-recovery backup. If the KMS or your access to it goes away, submit that backup through **Initialize**, which verifies and loads it into memory, bringing the key online without the KMS. Creating the key also proves the config and credentials work before anything is encrypted under it.

One KMS round trip is made per key per Core process, so read and write performance matches the other kinds. Keys load at startup, so an unreachable KMS or bad credentials show in the startup logs, and a key that fails shows *Uninitialized* and retries on first use. **Uninitialize** drops the cached key, forcing a fresh unwrap and permission check next use. Revoking the credential or service key prevents loading on the next restart or uninitialize, and a running Core keeps its cached copy until then.

:::warning
Deleting or deactivating the service key in the OVHcloud KMS makes the wrapped master key permanently unrecoverable, since every Cicada key wrapped by it dies with it, after the cached copy drops. Treat the KMS service key's lifecycle as part of your [backup story](./setup/backup.md).
:::

## OpenStack Key Manager (Barbican) keys

External keys on a Barbican provider store the master key as a secret in an [OpenStack Key Manager](https://docs.openstack.org/barbican/latest/), so no key material touches Cicada's database, which holds only the secret ref. On first use after each restart it is fetched through the Key Manager REST API, checked against the verification blob, and cached in memory. No initialization step, and a stolen database is useless without access to your OpenStack project.

A Barbican **key provider** is configured with the following settings.

- **Key Manager Endpoint** is the Key Manager address, eg. `https://keymanager.example.com:9311`.
- **Keystone Auth Endpoint** is the identity endpoint used to authenticate, eg. `https://keystone.example.com:5000`.
- **Application Credential ID** is the id (UUID) of a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) with access to the Key Manager.
- The **application credential secret** is supplied inline (stored encrypted under a bootstrap key) or as a file path on the **Core host**.

An External key on it needs no configuration beyond the provider. The secret is created in the Key Manager under the key's name, and only its ref is stored.

Unlike on OVH KMS, you may supply a pre-existing key at creation, since Barbican stores whatever Cicada gives it. Either way the create response returns the raw key **once**, so save it as a disaster-recovery backup for **Initialize** if Key Manager access is lost. Creating the key stores the secret immediately, proving the config works before anything is encrypted under it.

Startup loading, *Uninitialized* handling, Initialize / Uninitialize, archiving, and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the secret in the Key Manager (or losing the OpenStack project holding it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada never touches the Barbican secret, so clean it up in OpenStack when the key is permanently deleted.
:::

## Vault / OpenBao keys

External keys on a Vault provider store the master key as a KV version 2 secret in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) (identical API), so no key material touches Cicada's database, which holds only the KV location. On first use after each restart it is fetched through the Vault REST API, checked against the verification blob, and cached in memory. No initialization step, and a stolen database is useless without access to your Vault.

A Vault **key provider** is configured with the following settings.

- **Vault Address** is the server address, eg. `https://vault.example.com:8200`.
- A **Vault token** permitted to read (and, at key creation, write) the keys' KV locations is supplied inline (stored encrypted under a bootstrap key) or as a file path on the **Core host**.
- **AppRole Role ID** is optional. Set it to authenticate via [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) (`auth/approle/login`) instead of a static token, and the credential then holds the **secret id**.

An External **key** on it is configured with one setting.

- **KV Path** is the KV v2 location to hold the key, as `mount/sub/path`, eg. `secret/cicada/master-key`.

Like Disk key files, an existing secret at the location is the source of truth. If the KV path already holds a secret with a `key` field, that key is loaded and checked against any supplied key, otherwise the generated or supplied key is written there. Either way the create response returns the raw key **once**, so save it as a disaster-recovery backup for **Initialize** if Vault access is lost. Creating the key reads or stores the secret immediately, proving the config works before anything is encrypted under it.

Startup loading, *Uninitialized* handling, Initialize / Uninitialize, archiving, and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys).

:::warning
Deleting the KV secret (or the token losing read access to it) makes the key unrecoverable without the backed up create-response key. Archiving or deleting the key in Cicada never touches the Vault secret, so clean it up in Vault when the key is permanently deleted.
:::

## Cicada keys

External keys on a Cicada provider anchor to an encryption key on **another Cicada Core**, which acts as the KMS through its [WrapKey / UnwrapKey API](#serving-as-a-kms). At creation the master key is wrapped by that remote key, and Cicada stores only the wrapped blob, as on OVH KMS. On first use after each restart the blob is unwrapped at the remote Core, checked against the verification blob, and cached in memory. No initialization step, and a stolen database is useless without access to the remote Core.

A Cicada **key provider** is configured with the following settings.

- **Cicada Core Address** (`endpoint`) is the remote Core's base URL, eg. `https://cicada.example.com` (`http://` is allowed, but mind the warning below). It must be another Core: an address reaching this Core itself is refused with `400`.
- **Auth** chooses between the two modes every [Cicada provider](./secrets.md#cicada-secrets) has. **API Key** mode sets **API Key** (`credential_id`) to an API key (`K_…_K`) of the remote user, and the credential is its secret (`S_…_S`), exchanged at the remote for short-lived API tokens. **Signing Key** mode leaves `credential_id` empty, and the credential is the private key of one of the remote user's [signing keys](./ecosystem/api.md#signing-keys), which never leaves this Core. `auth_endpoint`, `kms_id` and the certificate fields do not apply.
- The **API Secret** or the **Signing Key**'s private key, supplied inline (stored encrypted under a bootstrap key) or as a `token_path` file on the **Core host**, like the other kinds' credentials.

The provider acts on the remote as one of that Core's users, so give it a dedicated user with a key per consuming Core and a [source IP whitelist](./access-control.md#source-ip-whitelists), as for any [remote Cicada identity](./access-control.md#remote-cicada-identities). The user needs **no policy grants**: the remote key's [`kms` flag](#serving-as-a-kms) is what opens its wrap / unwrap API. The credential is checked against its mode before anything is sent, and signing key mode's host, clock and proxy notes are the [secret provider's](./secrets.md#cicada-secrets).

:::warning
Prefer `https://`. Over plain `http://` the **key material crosses the network unencrypted on every wrap and unwrap**, and a signing key does not change that: it keeps the credential off the wire, but here the payload itself is what is sensitive. Core logs a warning for a Cicada key provider on `http://`, and the UI shows one.
:::

An External **key** on it is configured with one setting.

- **Remote Encryption Key** (`key_id`) names the encryption key on the remote Core, by id or name, whose WrapKey wraps the master key. It must hold the [`kms` flag](#serving-as-a-kms) there. `path` does not apply.

Unlike on OVH KMS, you may supply a pre-existing key at creation, and it round-trips exactly, since the remote wraps whatever this Core sends. Either way the create response returns the raw key **once**, so save it as a disaster-recovery backup for **Initialize** if the remote Core (or your access to it) goes away. Creating the key wraps it immediately, proving the config and credentials work before anything is encrypted under it, and every wrap and unwrap lands in the remote's [audit trail](./audit-logs.md) against its key, so the remote sees each time this key loads.

Startup loading, *Uninitialized* handling, Initialize / Uninitialize, archiving, and restore all behave exactly as for [OVH KMS keys](#ovh-kms-keys). The blob only unwraps at the remote key that wrapped it, so the key can move to another Cicada provider when that provider reaches the **same remote Core**, say as another user or through another address. Cores can also chain, the remote key being External on a third Core in turn, and a wrap or unwrap crossing more than 3 Cores is refused like a [secret mapping loop](./secrets.md#cicada-secrets), so Cores keying each other in a cycle fail fast instead of recursing.

:::warning
Deleting the wrapping key on the remote Core, or unsetting its `kms` flag there, makes this key unloadable and, without the backed up create-response key, unrecoverable. Archiving it only pauses wrap and unwrap (`409`) until it is restored, and archiving or deleting the key here never touches the remote one. Treat the remote key's lifecycle as part of your [backup story](./setup/backup.md).
:::

## Serving as a KMS

The other side of a [Cicada key](#cicada-keys): any Core serves as a KMS with an encryption key holding the **`kms` flag**, wrapping other Cores' master keys so only wrapped blobs rest on them. A **super admin** sets the flag (`kms` on `CreateEncryptionKey` / `UpdateEncryptionKey`), and unsetting it is a super admin's move too, since it cuts off every Core wrapped under the key: their keys stop loading. Any number of keys can hold the flag, and nothing on this Core lists what rests under one (the [audit trail](./audit-logs.md) is where its use shows), so unset it as deliberately as you set it.

The flag opens two [API](./ecosystem/api.md#other-requests-worth-knowing) read requests against the key.

- **WrapKey** takes the flagged `key` (id or name), the `plaintext` to wrap (standard base64, decoding to 1 to 512 bytes: it wraps key material, not bulk data) and an optional `context` (at most 256 bytes), and returns the wrapped `blob`, an opaque `ck1:…` string of at most 8 KiB. The plaintext is never stored here; the blob is the caller's to keep.
- **UnwrapKey** takes the `key`, the `blob` and the `context`, and returns the `plaintext`. The context binds the blob: only the same context, byte for byte, unwraps it.

**The flag is the whole grant.** Any enabled user may call both requests against a flagged key, policies play no part, and every call is recorded in the [audit trail](./audit-logs.md) against the key, refused ones included, by id or by name exactly as the request referenced it. A key without the flag answers `403`, and one awaiting initialization `409`. The flag survives the archive, unlike *Default* and *App Key*: an archived key answers `409` by id (by name it is a `404`, since names address active keys), and wrap and unwrap resume on restore, so archiving pauses the Cores wrapped under the key without cutting them off. Oversized or malformed input answers `400` naming the field or limit; a blob that does not unwrap answers `400` too ("wrong key, blob or context", deliberately no more specific).

Dedicate a key to the purpose. Serving other Cores from the [app key](#app-secrets) or a key your own data rests under ties their fate together, while a dedicated key can be archived, rotated or retired on its own terms. And as with the other Cicada provider kinds, give each consuming Core a [remote user of its own](./access-control.md#remote-cicada-identities) with an API key or signing key and a [source IP whitelist](./access-control.md#source-ip-whitelists), so one Core can be rotated or cut off without touching another, and the audit trail says which Core wrapped what.

## Database keys

Database keys store the base64-encoded master key in the database row itself and load it automatically, with no initialization step after restarts.

:::danger
Database keys are an **unsafe development convenience, not for production**. The master key sits next to the data it encrypts, so database access means plaintext access.
:::

## App secrets

**App secrets** are the secrets a login reads: users' TOTP two-factor secrets and the client secrets of [stored login providers](./setup/advanced.mdx#stored-login-providers). They are envelope encrypted like everything else, bound to their user or provider. [Trusted issuers](./setup/advanced.mdx#workload-identity) store nothing secret, and the recovery codes shown at TOTP enrollment are stored as bcrypt hashes, not encrypted.

Every app secret follows the **app key**, the key with the *App Key* flag. It decides whether anyone can log in with TOTP or a stored provider, so only super admins set or clear it: on the key's page, with `app` on `CreateEncryptionKey` / `UpdateEncryptionKey`, or in Terraform. A new install's [first key](#the-first-key) holds the flag from the start. Choosing a key moves every app secret under another key onto it, re-encrypting only the wrapped data keys. The key must be loaded for that, so choosing one that awaits initialization is refused with `409` until it is initialized. A move that fails part way, for example on a secret whose current key cannot load, leaves the rest on their previous keys, and the key keeps the flag. `UpdateEncryptionKey` then returns the error, saying how many moved of how many. `CreateEncryptionKey` still succeeds and only logs a warning, since its response carries the only copy of a new Memory key's material; the record it returns has no count, so read the key back with `GetEncryptionKey`. How many are left shows as `unrotated_app_secrets` on `GetEncryptionKey` and on the app key's page, and setting the flag again once the cause is fixed moves the remainder: the page's *Finish Move* button, or `UpdateEncryptionKey` with the key's `id` and `app: true`. [Terraform](./ecosystem/terraform.md) sends `app` only when it changes, so re-applying does not finish a move. Turning the flag off moves nothing. There is no per-user or per-provider key choice.

New app secrets (a TOTP enrollment, a client secret entered for a new or existing stored provider) are sealed under the app key. A login provider's client secret takes only a chosen app key: while no key holds the flag, storing one is refused with `409` (choose an app key first), since the fallback below is whatever key an admin marks *Default* or creates last, and where client secrets rest is a super admin's call. When no key holds the flag, a TOTP secret falls back to a key that loads by itself at startup (`self_loading` on the key, in `GetEncryptionKey` and `ListEncryptionKeys`): the default key if it does, otherwise the most recently created active key that does. Memory keys are skipped, and so are External keys whose provider chain ends at a Memory key or runs through an archived one. With neither an app key nor such a fallback (a Memory-only instance), the write is refused with `400`. A new secret never lands on another key than the one picked: the write is refused with `409` while that key awaits initialization, and with `503` while it cannot be loaded (a missing key file, an unreachable KMS). Saving a provider with its client secret unchanged leaves the secret where it is.

The app key can be any kind, Memory included. A **Memory** app key, or an External one whose provider chain ends at a Memory key, is a deliberate trade-off. After every restart, until it is initialized, enrolled users (the admin initializing it included) pass the second factor only with a recovery code, and stored login providers show as disabled, as they do the moment it is uninitialized. Keep a way in that needs no key, such as a password login without TOTP, an admin's API key, or a login provider from the Core config. The key page warns when the app key does not load by itself after a restart, and before a bulk move carries app secrets onto a key that does not (the move is allowed).

If the key holding a TOTP secret cannot be loaded at login, TOTP codes are refused with `503` and the reason. The user stays enrolled, so the second factor is still required, and everything else about the account keeps working, including logging in with a recovery code. A key's page lists the users and login providers whose secrets it holds, the key counts as in use while it does, and a [bulk move](#rotation) carries them along, onto a key of any kind. A bulk move off the app key takes the *App Key* flag to the target as well, before any secret moves, so app secrets written during the move land on the target. Bulk moving off the app key or off a key holding a login provider's client secret, archiving the app key and uninitializing it are super admin only.

The same goes for everything deciding whether the login providers' client secrets can be read. A key *guards* them when it is the app key, when a client secret still rests under it (left behind by an app flag change or a move that did not finish), or when either of those loads through it: it bootstraps the credential of a key provider on their load chain. Uninitializing a guarding key, bulk moving off it, and moving it to another key provider take a super admin, and so do changes to a key provider a guarding key loads through, except a rename: its connection and credential fields, `UpdateKeyProviderEncryptionKey` and `RotateKeyProviderEnvelopeKey`. A plain admin gets `403`. A bulk move checks again as it writes: a plain admin's move never carries a client secret, nor a TOTP secret off a key that became the app key after the move was checked. Those stay on the source key, everything else moves, and the move answers `403`. Uninitializing the app key disables TOTP (recovery codes still work) and every stored login provider for everyone until the key loads again, which a Memory key only does once initialized.

## Ciphers

Every key encrypts with one of two AEAD ciphers, chosen per key as `cipher` (create, or change later with `UpdateEncryptionKey`, the key page, or terraform).

| `cipher` | Notes |
|---|---|
| `XChaCha20Poly1305` (default) | 192-bit random nonces, fast in software on every CPU. |
| `Aes256Gcm` | AES-256-GCM, hardware accelerated where AES-NI is available. Its 96-bit random nonces bound one key to roughly 2^32 encryptions, and every file, secret and checkpoint is one wrap of the master key, so rotate the master key (`RotateEncryptionKey` onto a fresh key) before a single key approaches billions of writes. |

Both use the same 32-byte master key, so switching cipher never touches the key material. Every ciphertext carries a **format marker** naming the cipher it was produced with (`$aes256gcm$…` before the base64 payload), and decryption follows the marker, not the key's current setting. Changing a key's cipher therefore applies to new writes only. Existing data keeps decrypting as is, and the envelope rotations (`RotateNodeEnvelopeKey`, `RotateSecretEnvelopeKey`, the filesystem / environment wide rotations, and `RotateEncryptionKey`) re-encrypt under the new cipher when you want the switch complete. Ciphertexts written before markers existed carry none and are read as XChaCha20-Poly1305.

## Key material in memory

Loaded master keys, unwrapped data keys, decrypted contents, provider credentials and values fetched from remote stores are all held in buffers **wiped when dropped** (via `zeroize`), and never appear in logs. A master key lives in exactly one buffer for the whole process, shared by reference, so uninitializing it or archiving its key wipes the material as soon as the last request using it completes. Plaintext stays wrapped through interpolation and env file assembly, unwrapped only where it becomes an API response body.

Periphery does the same for what it holds long term. The merged secrets kept in memory for an environment mount, and the contents snapshot behind each open file on a FUSE mount, are wiped when refreshed, closed or dropped. What Periphery has written to a tmpfs, and what the kernel keeps in its page cache, are the host's to protect.

This protects against secrets lingering in freed memory on the Core and Periphery hosts. It does not protect a process image taken while a request is in flight. Keep swap encrypted or disabled and core dumps off, exactly as you would for any process that decrypts data.

## Rotation

Rotating a resource to a different key re-encrypts only the wrapped data keys, not the data, so rotation is cheap. Checkpoints rotate with their resource, so history is never stranded on an old key. Both keys must be initialized to rotate.

Files rotate per filesystem. Changing a filesystem's key rotates every file on it, archived and checkpoints included. A rotation that fails part way leaves the rest on their previous keys and flags the filesystem unhealthy with the unrotated count, and saving the key again rotates the remainder (see [Filesystems](./filesystems.md#encryption-key)).

A key's page shows everything encrypted with it, including filesystems using it, files, secrets, checkpoints, secret / filesystem provider credentials, the KMS credentials of key providers it bootstraps, the [app secrets](#app-secrets) it holds (login provider client secrets, users' TOTP secrets), and archived items still holding ciphertext. From there admins **bulk move** everything between keys in either direction, via `RotateEncryptionKey`. The *Default* flag stays on the source key, while a move off the app key takes the *App Key* flag along and needs a super admin, as does a move carrying a login provider's client secret or off a key the app secrets load through (see [App secrets](#app-secrets)). A move that fails part way leaves the already-moved items on the new key, and re-running it moves the rest.

## Deleting is archiving

Deleting a key is blocked while any **active** resource references it, a checkpoint of an active file or secret included, so bulk move everything onto another key (or delete it) first. Deleting a key no active resource references archives it, so a `tofu destroy` that archives everything encrypted under a key archives the key too. Archiving clears the key's *Default* and *App Key* flags (the [`kms` flag](#serving-as-a-kms) survives, wrap and unwrap answering `409` until the key is restored), and archiving the app key needs a super admin. The record, including any KMS-wrapped blob or remote secret ref, is kept, but the key is hidden from listings, skipped at startup, and unusable until **restored**. That makes archiving a clean way to retire, say, an OVH KMS key without Core contacting the KMS on every boot. An archived key still pins its provider, which can be archived too but not permanently deleted until the key is purged, and the key cannot be restored while its provider is archived. Restoring initializes it on the spot, except Memory kinds, which always need their material submitted.

Archived resources keep referencing their key. While it is archived, reading their contents (such as an old version of a soft-deleted secret on the [Vault API](./ecosystem/vault-api.md)) answers `409` (restore the encryption key first), and so does restoring one, including a folder holding a file on the key and a file or secret with a checkpoint on it. Restore the key, then the resources. Deleting an **archived** key removes it permanently, once nothing references it anymore: while archived resources still do, it is refused (`400`), so purge them from the [archive](./checkpoints.md#archive) first.
