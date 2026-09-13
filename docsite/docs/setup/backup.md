# Backup

A complete Cicada backup has three parts, and only two of them are files on the server.

## 1. The database

All state lives in Postgres (filesystems, files, secrets, users, policies, checkpoints), with sensitive data encrypted at rest. Back it up with standard tooling.

```bash
docker exec cicada-database pg_dump -U cicada -d cicada | gzip > cicada-backup.sql.gz
```

Restore into a fresh database and Core picks it up on next start.

```bash
gunzip -c cicada-backup.sql.gz | docker exec -i cicada-database psql -U cicada -d cicada
```

## 2. Core's keys and config

The `keys` volume holds Core's X25519 private key (`/config/keys`). Devices pin Core's public key for the Noise handshake, so restoring with a *different* key means every device fails to authenticate until its `core_public_key` is updated or refetched. Back the volume up alongside the database, with your config file if you use one.

The same applies to each device's Periphery `keys` volume, since the device's identity *is* its keypair. A device restored without its key re-onboards.

## 3. Memory encryption key material

:::warning
This is the part backups can't capture. [Memory encryption keys](../encryption.md) are never persisted, in the database or on disk. A backup holds only ciphertext, and after a restore you initialize them just like after a restart, **using the key material you saved when the keys were created**.

If that material is lost, no backup brings the encrypted data back. Store it in a password manager or KMS with the same care as the backups themselves, remembering that whoever holds both can decrypt everything.
:::

## Recovery, in order

1. Restore the Postgres dump.
2. Restore the `keys` volume (or accept re-onboarding every device).
3. Start Core, log in, and initialize each Memory encryption key.
4. Devices reconnect and resume syncing on their own.
