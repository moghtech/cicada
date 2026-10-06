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

## 2. Core's config and key files

Back up your Core config file, if you use one, alongside the database.

Core's `keys` volume (`/config/keys`) holds the key file of the **Local** encryption key Core creates on a new install (`local.ec`, see [The first key](../encryption.md#the-first-key)), and the key file of any other [Disk key](../encryption.md#disk-keys) you pointed there. Back it up with the database: a Disk key's file is the only copy of its material, and everything encrypted under the key is unreadable without it. The same goes for a Disk key file at any other path on the Core host. The volume also holds Core's own key pair, which needs no backup. It only identifies a Core to other Cores (see [Core key pair](./advanced.mdx#core-key-pair)): no device or other client uses it, and Core generates a new pair on start when it is missing.

Each device's Periphery `keys` volume is worth backing up, since the device's identity *is* its keypair. A device restored without its key cannot onboard again under the same name, since Core reports the name taken. Give it a [recovery key](./connect-devices.mdx#recovery-keys), or delete the device so it onboards anew.

## 3. Memory encryption key material

:::warning
This is the part backups can't capture. [Memory encryption keys](../encryption.md) are never persisted, in the database or on disk. A backup holds only ciphertext, and after a restore you initialize them just like after a restart, **using the key material you saved when the keys were created**.

If that material is lost, no backup brings the encrypted data back. Store it in a password manager or KMS with the same care as the backups themselves, remembering that whoever holds both can decrypt everything.
:::

## Recovery, in order

1. Restore the Postgres dump, with only the database service running.
2. Restore your Core config file, if you use one, and the `keys` volume, or at least the Disk key files on it (`local.ec` and any you added). Core's own key pair can be left out: Core generates a new one, which no device or other client depends on.
3. Start Core (`docker compose -p cicada -f cicada/core.compose.yaml up -d`), log in, and initialize each Memory encryption key. Disk keys load from their files on their own. One whose file is missing is reported in the startup log, and reads and writes under it fail with the reason until the file is back.
4. Devices whose keys the restored database still knows reconnect and resume syncing on their own. A device whose own key was lost needs a [recovery key](./connect-devices.mdx#recovery-keys), or deleting so it onboards anew. So does a device that rotated its key after the dump was taken, since the restored database only knows its retired key.
