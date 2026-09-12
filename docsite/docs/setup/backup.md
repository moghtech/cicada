# Backup

A complete Cicada backup has three parts, and only two of them are files on the server.

## 1. The database

All state lives in Postgres, including filesystems, files, secrets, users, policies, and checkpoints, with sensitive data encrypted at rest. Back it up with standard tooling.

```bash
docker exec cicada-database pg_dump -U cicada -d cicada | gzip > cicada-backup.sql.gz
```

Restore into a fresh database and Core picks it up on next start.

```bash
gunzip -c cicada-backup.sql.gz | docker exec -i cicada-database psql -U cicada -d cicada
```

## 2. Core's keys and config

The `keys` volume holds Core's X25519 private key (`/config/keys`). Devices pin Core's public key for the Noise handshake, so restoring with a *different* Core key means every device fails to authenticate until its configured `core_public_key` is updated (or refetched). Back the volume up alongside the database, together with your config file if you use one.

The same applies to each device's Periphery `keys` volume, where the device's identity *is* its keypair. A device restored without its key must simply re-onboard.

## 3. Memory encryption key material

:::warning
This is the part backups can't capture. [Memory encryption keys](../encryption.md) are never persisted, neither in the database nor on disk. A database backup contains only ciphertext, and after a restore you initialize the Memory keys just like after a restart, **using the key material you saved when the keys were created**.

If that key material is lost, no backup will bring the encrypted data back. Store it in a password manager or KMS and treat it with the same care as the backups themselves. Note that whoever holds both a database backup and the key material can decrypt everything.
:::

## Recovery, in order

1. Restore the Postgres dump.
2. Restore the `keys` volume (or accept re-onboarding every device).
3. Start Core, log in, and initialize each Memory encryption key.
4. Devices reconnect and resume syncing on their own.
