# Backup

A complete Cicada backup has three parts:

| Part                                                     | What it holds                                                                                                                              | How to back it up                                                        |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------ |
| [The database](#the-database)                            | All state: secrets, filesystems, files, users, policies, checkpoints. Sensitive data is encrypted at rest.                                 | `pg_dump`                                                                |
| [Config and key files](#cicadas-config-and-key-files)    | Cicada's config file, the `keys` volume with the **Local** key file and any other Disk key file, and each device's Periphery `keys` volume | Copy the files and volumes alongside the dump                            |
| [Memory encryption key](#memory-encryption-key-material) | Nothing on disk: a backup holds only ciphertext                                                                                            | Save the material in a password manager or external KMS at creation time |

## The database

All state lives in Postgres (secrets, filesystems, files, users, policies, checkpoints), with sensitive data encrypted at rest. Back it up with standard tooling.

```bash
set -o pipefail
docker compose -p cicada -f cicada/core.compose.yaml exec -T cicada-database \
  pg_dump -U cicada -d cicada | gzip > cicada-backup.sql.gz
```

Without `pipefail`, the exit status is gzip's, which hides a failed dump.

Restore into a fresh database **before starting Cicada**. Cicada migrates an empty database on startup, and the dump's tables would then collide with the ones it created. Start only the database service and load the dump, then start Cicada as the [recovery order](#restoring-a-backup) describes.

```bash
docker compose -p cicada -f cicada/core.compose.yaml up -d --wait cicada-database
gunzip -c cicada-backup.sql.gz | docker compose -p cicada -f cicada/core.compose.yaml \
  exec -T cicada-database psql -U cicada -d cicada -v ON_ERROR_STOP=1
```

### Before an upgrade

Backup the database before upgrading to a new Cicada version. Cicada may run migrations on the database which only run forward. 

The previous version still starts on the migrated database in most cases, but can refuse to start when the upgrade changed the data in a way it would misread. [Downgrades](./advanced.mdx#downgrades) describes the steps back.

## Cicada's config and key files

Back up your Cicada config file, if you use one, alongside the database. The `keys` volume (`/config/keys`) and the Periphery volumes hold the rest.

| File                                                                                                                             | What it is                                                                                                                         | Back up?                                                                                                                                    |
| -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| Cicada config file                                                                                                               | Your configuration, if you use one                                                                                                 | Yes                                                                                                                                         |
| `/config/keys/Local.ec` on the `keys` volume                                                                                     | The key file of the **Local** encryption key Cicada creates on a new install (see [The first key](../encryption.md#the-first-key)) | Yes, with the database: a Disk key's file is the only copy of its material, and everything encrypted under the key is unreadable without it |
| Other [Disk key](../encryption.md#disk-keys) files, in the key directory on the volume or at an absolute path on the Cicada host | The only copy of that key's material                                                                                               | Yes, for the same reason                                                                                                                    |
| Each device's Periphery `keys` volume                                                                                            | The device's identity _is_ its key pair                                                                                            | Worth it: a device restored without its key cannot onboard again under the same name, since Cicada reports the name taken                   |

A device restored without its key needs a [recovery key](./connect-devices.mdx#recovery-keys), or must be deleted so it can onboard again.

## Memory encryption key material

:::warning
This is the part backups can't capture. [Memory encryption keys](../encryption.md) are never persisted. Without the encryption key, a backup holds only useless ciphertext.

If the key material is lost, no backup brings the encrypted data back. Make sure to store it safely in a password manager or KMS with the same care as the backups themselves, remembering that whoever holds both the database and the encryption keys can decrypt everything.
:::

## Split encryption keys

A [split key](../encryption.md#split-keys) has no key material of its own. Its shares rest encrypted on the database under their parent encryption keys. Back up the parent key material instead.

:::warning
Losing any one part loses everything under the split key. Keep each part's backup with a different custodian. Backups of every part in one place hold the whole key which defeats the purpose of a split key.
:::

## Restoring a backup

1. Restore the Postgres dump (shown above), with only the database service running.
2. Restore your Cicada config file, if you use one, and the `keys` volume (or at least the Disk key files on it, `Local.ec` and any you added). The restored files must belong to `65532:65532` (`chown -R 65532:65532`, see [Container user](./advanced.mdx#container-user)).
3. Start Cicada (`docker compose -p cicada -f cicada/core.compose.yaml up -d`), log in, and initialize each Memory encryption key. Disk keys load from their files on their own. If any are missing, it is reported in the startup log. Reads and writes under missing keys will fail until the key is initialized.
4. Devices with restored keys reconnect and resume syncing automatically. A device with a lost key needs a [recovery key](./connect-devices.mdx#recovery-keys), or deleted and re-onboarded. So does a device that rotated its key after the backup was taken, since the restored database won't recognize the new key.
