# Encryption Keys

All secret values and file contents are stored in the database **encrypted at rest**, using envelope encryption with XChaCha20-Poly1305. Every secret, file, and checkpoint gets its own data key, and that data key is wrapped by a named **encryption key** — the master key — identified on the resource.

Encryption keys are managed by admins in the UI or over the API. You can run everything under a single key, or point different filesystems, files, and secrets at different keys — for example, a separate key for the `prod` secret environment that only production operators ever initialize.

## Memory keys

The recommended kind. The 32-byte master key is **never persisted anywhere**: when you create a Memory key, Cicada generates it (or accepts one you supply) and returns it **once**, in the create response. Store it somewhere safe — a password manager, a KMS, a hardware token. It cannot be retrieved from Cicada again.

Because the key lives only in Core's process memory, it must be **initialized after every Core restart**: an admin submits the key material via the UI's Initialize prompt or the `InitializeEncryptionKey` API call. Until then, the key shows an *Uninitialized* badge, data bound to it cannot be read or written, and devices mounting affected filesystems receive no contents.

Cicada verifies submitted key material against an encrypted verification blob stored at creation time, so a wrong key is rejected outright rather than silently decrypting garbage. Keys can also be explicitly **uninitialized**, dropping them from Core's memory without a restart — useful for sealing off sensitive data on demand.

:::warning
Anyone with database access sees only ciphertext, and a stolen database backup is useless without the Memory key material. The flip side: **if you lose the key material itself, the data it protects is gone.** Treat the create-response key like the root secret it is, and factor it into your [backup story](./setup/backup.md).
:::

## Disk keys

Disk keys point at a base64-encoded key file on the **Core host's local disk**, at a path you choose when creating the key. If the file already exists, its key is used; otherwise Cicada generates a key (or takes one you supply) and writes it to the path, readable only by the Core process user. The key loads automatically — no initialization step after restarts — and is checked against the verification blob every time it is loaded, so a swapped or corrupted file is rejected rather than silently encrypting new data under the wrong key.

Because the key never touches the database, Disk keys avoid key / data colocation whenever Core runs on a different system than the database: a stolen database or backup alone is not enough to decrypt. Anyone with filesystem access to the Core host still gets the key, though — for stronger isolation use Memory keys.

## Database keys

Database keys store the base64-encoded master key in the database row itself and load it automatically — no initialization step after restarts.

:::danger
Database keys are an **unsafe development convenience, not for production**. The master key sits next to the data it encrypts, so database access means plaintext access.
:::

## Rotation

Rotating a resource to a different encryption key re-encrypts only the wrapped data keys, not the data itself, so rotation is cheap. A resource's checkpoints are rotated along with it, so history is never stranded on an old key. Both the old and new key must be initialized to rotate.

An encryption key's page shows everything encrypted with it — filesystems using it as their default key, files, secrets, and checkpoints, including archived items still holding ciphertext. From there admins can **bulk move** everything between keys (in either direction) in one operation, via the `RotateEncryptionKey` API. A bulk move that fails part way leaves already-moved items on the new key; re-running it moves the remainder.

Deleting an encryption key is blocked while any resource still references it.
