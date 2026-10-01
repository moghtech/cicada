# Backup

A complete Cicada backup has three parts, and only two of them are files on the server.

## 1. The database

All state lives in Postgres (filesystems, files, secrets, users, policies, checkpoints), with sensitive data encrypted at rest. Back it up with standard tooling.

```bash
set -o pipefail
docker compose -p cicada -f cicada/core.compose.yaml exec -T cicada-database \
  pg_dump -U cicada -d cicada | gzip > cicada-backup.sql.gz
```

Without `pipefail`, the exit status is gzip's, which hides a failed dump.

Restore into a fresh database **before Core starts on it**. Core migrates an empty database on startup, and the dump's tables would then collide with the ones it created. Start only the database service and load the dump, then start Core as the [recovery order](#recovery-in-order) describes.

```bash
docker compose -p cicada -f cicada/core.compose.yaml up -d --wait cicada-database
gunzip -c cicada-backup.sql.gz | docker compose -p cicada -f cicada/core.compose.yaml \
  exec -T cicada-database psql -U cicada -d cicada -v ON_ERROR_STOP=1
```

## 2. Core's config and device keys

Back up your Core config file, if you use one, alongside the database. Core's `keys` volume (`/config/keys`) needs no backup. It holds Core's own key pair, which only identifies a Core to other Cores (see [Core key pair](./advanced.mdx#core-key-pair)): no device or other client uses it, and Core generates a new pair on start when it is missing.

Each device's Periphery `keys` volume is worth backing up, since the device's identity *is* its keypair. A device restored without its key cannot onboard again under the same name, since Core reports the name taken. Give it a [recovery key](./connect-devices.mdx#recovery-keys), or delete the device so it onboards anew.

## 3. Memory encryption key material

:::warning
This is the part backups can't capture. [Memory encryption keys](../encryption.md) are never persisted, in the database or on disk. A backup holds only ciphertext, and after a restore you initialize them just like after a restart, **using the key material you saved when the keys were created**.

If that material is lost, no backup brings the encrypted data back. Store it in a password manager or KMS with the same care as the backups themselves, remembering that whoever holds both can decrypt everything.
:::

## Recovery, in order

1. Restore the Postgres dump, with only the database service running.
2. Restore your Core config file, if you use one. Core's `keys` volume can be left out: Core generates a new key pair, which no device or other client depends on.
3. Start Core (`docker compose -p cicada -f cicada/core.compose.yaml up -d`), log in, and initialize each Memory encryption key.
4. Devices whose keys the restored database still knows reconnect and resume syncing on their own. A device whose own key was lost needs a [recovery key](./connect-devices.mdx#recovery-keys), or deleting so it onboards anew. So does a device that rotated its key after the dump was taken, since the restored database only knows its retired key.
