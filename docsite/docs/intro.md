---
slug: /intro
---

# What is Cicada?

Cicada is an application for managing encrypted secrets and configuration files, and delivering them to your servers, services, and containers.

- [**Secret store and connector**](./secrets.md). Store secrets in environments like `app1-dev` and `app1-prod`, and layer environments to override values per deployment. Environments can also delegate secret storage to [external secret stores](./secrets.md#secret-providers), like Vault / OpenBao,
and still handle delivery to applications.
- [**Define config centrally**](./filesystems.md). Create virtual filesystems of folders and files and mount them on any number of devices.
- [**Template your files**](./templates.md). Reference secrets inline (`[[SECRET_NAME]]`), and Cicada interpolates them into the delivered files.
- [**Deliver in memory**](./mounts.md). Files are mounted on devices via RAM-backed tmpfs (or live over FUSE), so raw secrets never touch any disk.
- [**Control access centrally**](./access-control.md). Policies grant groups of users and devices access to specific filesystems and secret environments, read-only or read-write.
- [**Encrypt everything at rest**](./encryption.md). Secrets and file contents are encrypted with named encryption keys, which are held in memory, on disk, or anchored to an external KMS (OVHcloud KMS, OpenStack Barbican, or Vault / OpenBao).
- [**Checkpoint and roll back**](./checkpoints.md). Files and secrets keep version history via checkpoints, and deletes archive rather than destroy.

There is no limit to the number of devices you can connect, and there never will be.

## Architecture

Cicada is composed of two components, **Core** and **Periphery**.

| Component | Role |
|---|---|
| **Core** | Web server hosting the API and browser UI, backed by Postgres. Stores all filesystems and secrets encrypted at rest. |
| **Periphery** | Small, stateless agent running on each connected device. Holds a realtime websocket to Core and mounts filesystems and secrets locally. Core pushes change notifications, and contents are delivered with secrets interpolated at delivery time. |

Periphery authenticates to Core with an X25519 keypair over a Noise handshake. New devices can self-register using an [**onboarding key**](./setup/connect-devices.mdx#create-an-onboarding-key).

## Secret files for containers, in memory

Suppose an `app1` filesystem in Cicada contains a `config.yaml` with secret references.

```yaml
database:
  url: postgres://app:[[DB_PASSWORD]]@db:5432/app
api:
  stripe_key: [[STRIPE_KEY]]
```

On the device, Periphery is configured to mount the filesystem and select which secret environments to interpolate from.

```toml
default_mount_root = "/run/cicada"
filesystems = [
  "app1|env=base,prod",
]
```

Periphery syncs the rendered files to a tmpfs under `/run/cicada/app1`, which is RAM only, so nothing is written to disk. From there it's a plain directory, so delivering the secrets to a container is just a bind mount.

```yaml
services:
  app:
    image: your-org/app
    volumes:
      - /run/cicada/app1/config.yaml:/etc/app/config.yaml:ro
```

The tmpfs lifecycle is independent of Periphery, so mounts survive agent restarts without breaking running containers, and file contents are cleared on shutdown by default. A single mount can also target one file rather than a directory, and `uid=` / `gid=` / file `perm` control exactly which local users can read what.

For files that must always be current, `kind=fuse` serves the filesystem live over FUSE, so every read hits Core directly.

## One template, many environments

Secret names are unique **within an environment**, so the same template works everywhere. Environments listed in the mount spec are applied in order, and the later environment wins.

```toml
# staging device
filesystems = ["app1|env=base,staging"]

# production device
filesystems = ["app1|env=base,prod"]
```

Common values live once in `base`, and `staging` and `prod` override only what differs. Rotating a secret is a single update in Cicada. The change is pushed to devices over Periphery's realtime websocket and typically lands within a second, with a full reconcile sync additionally running every `300s` by default (configurable per mount).

## Central access control

Access is granted through **policies**, which tie together three things.

- **Groups** are what users and devices both belong to.
- **Filesystems** decide which file trees the groups can access, read-only or read-write (`filesystem_write`).
- **Secret environments** decide which environments the groups can interpolate secrets from, and optionally manage (`secret_write`).

This keeps duties cleanly separated. A production device can resolve secrets from the `prod` environment without being able to modify them, or to see any other environment. A developer can manage `dev` secrets while never having access to `prod` values. Disabling a device instantly cuts off all of its file access. See [Access Control](./access-control.md).

User sign-on supports **username/password** and **OAuth (GitHub, Google, and generic OIDC)**, with optional passkey and TOTP two-factor. See [Core Setup](./setup/index.mdx).

## Encryption and history

Secret and file data is encrypted at rest with named **encryption keys**. Data keys are themselves wrapped by a master key. These are held in memory (API initialized), on disk, or in an external KMS for no-touch Cicada restarts. Keys are assigned per filesystem and per secret environment, so different filesystems and environments can use different keys. Easily re-encrypt your data at any time by moving to another encryption key.

**Checkpoints** capture named versions of any file or secret, so config changes can be reviewed and rolled back. Deleting a resource moves it to the archive rather than destroying it.

## API

Everything in Cicada is available over a typed HTTP API, with interactive OpenAPI docs served by Core itself at `/docs`. See [API](./ecosystem/api.md). Client libraries are available for several ecosystems.

- [**Rust crate**](https://crates.io/crates/cicada_client)
- [**NPM package**](https://www.npmjs.com/package/cicada_client)
- [**Terraform provider**](./ecosystem/terraform.md) for managing filesystems, secrets, and policies as code.
