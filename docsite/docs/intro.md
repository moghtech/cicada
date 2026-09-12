---
slug: /intro
---

# What is Cicada?

Cicada is an application for managing encrypted secrets and configuration files, and delivering them to your servers, services, and containers.

- [**Secret store and connector**](./secrets.md). Put secrets in environments like `dev` and `prod`, and layer environments to override values per deployment. Environments can also delegate secret storage to [external secret stores](./secrets.md#secret-providers), like Vault / OpenBao,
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

## Deliver secrets

Suppose a `grafana` environment in Cicada holds `ADMIN_PASSWORD` and `SECRET_KEY`. The Cicada periphery service mounts the environment as a directory in tmpfs containing a file for each secret.

```yaml
services:

  grafana:
    image: grafana/grafana:13
    restart: unless-stopped
    # start only once every mount has finished its first sync
    depends_on:
      cperiphery:
        condition: service_healthy
    environment:
      GF_SECURITY_ADMIN_PASSWORD__FILE: /run/secrets/ADMIN_PASSWORD
      GF_SECURITY_SECRET_KEY__FILE: /run/secrets/SECRET_KEY
    volumes:
      - /run/cicada/grafana:/run/secrets:ro
      - grafana-data:/var/lib/grafana

  cperiphery:
    image: ghcr.io/moghtech/cicada-periphery:0
    restart: unless-stopped
    volumes:
      # Authenticate using private key file
      - keys:/config/keys
      # /run is already a tmpfs, so no extra privileges are needed
      - /run/cicada:/run/cicada
    environment:
      CICADA_CORE_ADDRESS: https://cicada.example.com
      # Syncs one file per secret under /run/cicada/grafana.
      # 0444 so the image's uid 472 can read them.
      CICADA_ENVIRONMENTS: "grafana|kind=dir|mode=0444"

volumes:
  keys:
  grafana-data:
```

Periphery writes `/run/cicada/grafana/ADMIN_PASSWORD` and `/run/cicada/grafana/SECRET_KEY` into RAM-backed tmpfs, each file holding its value verbatim. That is the layout docker secrets and Kubernetes secret volumes already use, so Grafana's entrypoint picks both up through the `__FILE` suffix it supports natively, and neither value is written to any disk or committed to the compose file.

A secret directory suits exactly this shape, a consumer that takes its credentials from environment variables or from a path and has no config file worth templating. Rotating either value is one edit in Cicada, and since the entrypoint reads the files on every start, the new value applies on the container's next restart with nothing to rebuild or re-provision.

The secrets only ever exist in memory. Delivered files are owned by the Periphery user and readable only by it by default, which is why the spec above sets `mode=0444` for a container running as uid 472, and `uid=` hands them to one specific user instead. See [Secret directory mounts](./mounts.md#secret-directory-mounts).

## Deliver config files

Suppose a `prometheus` filesystem in Cicada holds the scrape config, with both the target it scrapes and the credential it needs referenced by name rather than written into it.

```yaml
# prometheus/prometheus.yml in Cicada
scrape_configs:
  - job_name: app
    basic_auth:
      username: prometheus
      password: "[[SCRAPE_PASSWORD]]"
    static_configs:
      - targets: ["[[SCRAPE_TARGET]]"]
```

Two environments hold whatever differs between deployments. Not every value has to be a secret, and the target host rides the same mechanism as the password.

| Environment | `SCRAPE_TARGET` | `SCRAPE_PASSWORD` |
|---|---|---|
| `dev` | `app.dev.internal:8080` | `dev-scrape-password` |
| `prod` | `app.prod.internal:8080` | `prod-scrape-password` |

The periphery service mounts that filesystem and names the environment to interpolate from. It renders the file to a tmpfs under `/run/cicada/prometheus`, which is RAM only, so the resolved password never touches disk. From there it's a plain directory, so handing the config to Prometheus is just a bind mount.

```yaml
services:

  prometheus:
    image: prom/prometheus:v3
    restart: unless-stopped
    # start only once every mount has finished its first sync
    depends_on:
      cperiphery:
        condition: service_healthy
    volumes:
      - /run/cicada/prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - metrics:/prometheus

  cperiphery:
    image: ghcr.io/moghtech/cicada-periphery:0
    restart: unless-stopped
    volumes:
      # Authenticate using private key file
      - keys:/config/keys
      # /run is already a tmpfs, so no extra privileges are needed
      - /run/cicada:/run/cicada
    environment:
      CICADA_CORE_ADDRESS: https://cicada.example.com
      # Renders prometheus under /run/cicada/prometheus.
      # The prod host is identical but replaced with 'prod'.
      CICADA_FILESYSTEMS: "prometheus|env=dev"

volumes:
  keys:
  metrics:
```

That last line is the only difference between the two deployments. Secret names are unique **within an environment**, so `SCRAPE_TARGET` and `SCRAPE_PASSWORD` mean different things in `dev` and `prod`, and one stored file renders a dev Prometheus that scrapes the dev target with the dev credential, and a prod one that scrapes prod. Nothing deployment-specific is committed anywhere.

What Cicada stores is the template, so the password exists in full only in memory on the device. Editing either the config or a secret re-renders the file within a second, and Prometheus applies it on its next reload.

The tmpfs lifecycle is independent of Periphery, so mounts survive agent restarts without breaking running containers, and file contents are cleared on shutdown by default. A single mount can also target one file rather than a directory, and `uid=` / `gid=` / file `perm` control exactly which local users can read what.

## Short-lived jobs

A job needs its credentials for a minute rather than for the life of a service, and Periphery can be scoped to match. Certificate renewal is the shape. [lego](https://go-acme.github.io/lego/) needs a DNS provider token to answer the ACME challenge, writes out the certificate it is issued, and exits.

```yaml
services:

  lego:
    image: goacme/lego
    # run only once the token has been synced
    depends_on:
      cperiphery:
        condition: service_healthy
    environment:
      # lego reads any provider credential from a *_FILE variable
      CLOUDFLARE_DNS_API_TOKEN_FILE: /run/secrets/CLOUDFLARE_DNS_API_TOKEN
    volumes:
      - /run/cicada/lego:/run/secrets:ro
      - /run/cicada/certificates:/certs
    command: >
      --accept-tos --email ops@example.com
      --dns cloudflare --domains example.com
      --path /certs run

  cperiphery:
    image: ghcr.io/moghtech/cicada-periphery:0
    volumes:
      # Authenticate using private key file
      - keys:/config/keys
      # /run is already a tmpfs, so no extra privileges are needed
      - /run/cicada:/run/cicada
    environment:
      CICADA_CORE_ADDRESS: https://cicada.example.com
      # The DNS token, one file under /run/cicada/lego
      CICADA_ENVIRONMENTS: "lego|kind=dir"
      # Writable, so whatever lego writes lands back in Cicada
      CICADA_FILESYSTEMS: "certificates|rw=true"
      # Leave once the renewal has had time to finish
      CICADA_AUTO_SHUTDOWN: 10m

volumes:
  keys:
```

The token arrives as a file, lego reads it to answer the challenge, and it is never written to disk. The `certificates` mount is **writable**, so this one runs in both directions. Periphery watches it and pushes what lego leaves behind, the certificate, its private key, and the ACME account data, back into Cicada within a second, encrypted at rest like any other file. Every other device can then mount those read-only, so a renewal on one host reaches each reverse proxy that serves the certificate without anything being copied around by hand.

`CICADA_AUTO_SHUTDOWN` bounds how long any of it stays on the host. The countdown starts the moment every mount has finished its first sync, which is the same moment the healthcheck turns healthy and releases lego to run, so a slow first sync never eats into the job's own window. Periphery then exits exactly as it would on `SIGTERM`, flushing pending writes back to Core before truncating the tmpfs. Give it a duration that comfortably outlasts the job rather than one that races it, and pair it with `restart: on-failure`, since a clean exit would loop under `unless-stopped`.

The same shape fits any job that should hold a credential only while it runs, such as an Ansible playbook handed the SSH key it needs for the length of a play.

## Direct application loading

Cicada delivers plain files, so anything that reads a dotenv file, a config file, or a credential from a path works with the mounts above and nothing to integrate. But specifically integrated applications can go further and read their config out of Cicada directly, with no agent on the host at all.

### Loading Komodo configuration from Cicada

[Komodo](https://komo.do/) (and Cicada itself) implements the `mogh_config` library for configuration loading.  Keep Komodo's `core.config.toml` in a Cicada filesystem and load it directly into memory.

```toml
# komodo/core.config.toml in Cicada
title = "Komodo"
host = "https://komodo.example.com"
local_auth = true

jwt_secret = "[[KOMODO_JWT_SECRET]]"
webhook_secret = "[[KOMODO_WEBHOOK_SECRET]]"

database.address = "mongo:27017"
database.username = "[[KOMODO_DB_USERNAME]]"
database.password = "[[KOMODO_DB_PASSWORD]]"
```

Then point Komodo at it and tell it how to reach Cicada Core.

```yaml
services:

  komodo-core:
    image: ghcr.io/moghtech/komodo-core:2
    restart: unless-stopped
    environment:
      KOMODO_CONFIG_PATHS: cicada://komodo/core.config.toml?env=komodo
      CICADA_CORE_ADDRESS: https://cicada.example.com
      # The variables below are only needed once to onboard
      CICADA_ONBOARDING_KEY: O_XXXXXXXXXXXXXXXXXXXXXXXXXXXX_O
      CICADA_DEVICE_NAME: komodo
    volumes:
      # Komodo mounts this already, and the Cicada device key joins it at 'cperiphery.key'
      - keys:/config/keys
```

Komodo Core fetches that file at startup, and Cicada resolves `[[KOMODO_JWT_SECRET]]` and the rest from the `komodo` environment. In the path, the first component names the filesystem and the rest is the file inside it. `?env=` chooses the environments to interpolate with. Multiple environments can be layered as usual, separated by `+` (`?env=base+prod`).

The process authenticates as a Cicada **device**, with an X25519 key pair it generates on first use (`/config/keys/cperiphery.key` by default) and an onboarding key it presents only until Core knows it. From there it is a device like any other, granted its filesystem and environment by [policy](./access-control.md), listed in the UI, cut off by disabling it, and recorded in the [audit log](./audit-logs.md) each time it reads.

A config source that fails to load is reported and skipped rather than aborting startup, so an unreachable Core leaves Komodo coming up on whatever other sources it has. Watch the startup logs.

Anything built on the same config library integrates the same way, taking a `cicada://` path wherever it accepts config file paths.

## Central access control

Access is granted through **policies**, which give groups access to environments and filesystems.

- **Groups** are what users and devices both belong to.
- **Environments** give the groups access to secrets in those environments.
- **Filesystems** decide which file trees the groups can access, read-only or read-write.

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
