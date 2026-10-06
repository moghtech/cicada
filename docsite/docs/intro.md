---
slug: /intro
---

# What is Cicada?

Cicada is an application for managing encrypted secrets and configuration files, and delivering them to your servers, services, and containers.

- [**Secret store and connector**](./secrets.md): environments like `dev` and `prod`, layered per deployment, or delegated to [external stores](./secrets.md#secret-providers) (Vault / OpenBao, another Cicada Core) with delivery still handled.
- [**Define config centrally**](./filesystems.md): virtual filesystems of folders and files, or [synced](./filesystems.md#filesystem-providers) from git or another Cicada Core, mounted on any number of devices.
- [**Template your files**](./templates.md): reference secrets inline (`[[SECRET_NAME]]`) and Cicada interpolates them into the delivered files.
- [**Deliver in memory**](./mounts.md): files land in RAM-backed tmpfs (or live over FUSE), so raw secrets never touch any disk.
- [**Control access centrally**](./access-control.md): policies grant groups of users and devices specific filesystems and secret environments, read-only or read-write.
- [**Encrypt everything at rest**](./encryption.md): named keys held in memory, on disk, or anchored to an external KMS (OVHcloud KMS, OpenStack Barbican, or Vault / OpenBao).
- [**Checkpoint and roll back**](./checkpoints.md): version history for files and secrets via checkpoints, and deletes archive rather than destroy.

There is no limit to the number of devices you can connect, and there never will be.

## Architecture

Cicada is composed of two components, **Core** and **Periphery**.

| Component | Role |
|---|---|
| **Core** | Web server hosting the API and browser UI, backed by Postgres. Stores all filesystems and secrets encrypted at rest. |
| **Periphery** | Small, stateless agent on each device. Holds a realtime websocket to Core and mounts filesystems and secrets locally, with secrets interpolated at delivery time. |

```mermaid
flowchart LR
  Clients["Browser / API clients / Terraform"] -->|HTTPS| Core
  Core <-->|encrypted at rest| PG[("Postgres")]
  Core <-->|websocket| Periphery
  Periphery -->|interpolated files| Mount["tmpfs or FUSE"]
  Mount --> Apps["Containers and services"]
  Core -->|providers| Ext["Vault / OpenBao, Barbican, OVH KMS, git, other Cores"]
```

Periphery authenticates to Core by signing each request with its own Ed25519 key pair. New devices can self-register using an [**onboarding key**](./setup/connect-devices.mdx#create-an-onboarding-key).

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
      # Syncs one file per secret under /run/cicada/grafana,
      # owned by the image's uid 472 and readable by it alone.
      CICADA_ENVIRONMENTS: "grafana|kind=dir|uid=472"

volumes:
  keys:
  grafana-data:
```

Each secret lands in its own tmpfs file holding the value verbatim, the layout docker secrets and Kubernetes secret volumes use, so Grafana's entrypoint picks both up through its `__FILE` suffix and neither value touches disk or the compose file. Secret directories suit consumers that take credentials from environment variables or a path, with no config file worth templating. Rotating is one edit in Cicada, applied on the container's next restart since the entrypoint re-reads the files each start.

- `depends_on` with `condition: service_healthy` holds Grafana until every mount finished its first sync: the Periphery image's healthcheck turns healthy at that moment.
- Delivered files are owned by the Periphery user and readable only by it by default. `uid=` hands them to the consuming user instead, so nothing else on the host can read them; `mode=0444` opens them to everyone, docker-secrets style, when the consumer's uid is not fixed. See [Secret directory mounts](./mounts.md#secret-directory-mounts).

## Deliver config files

Suppose a `prometheus` filesystem holds the scrape config, with the target and the credential referenced by name rather than written in.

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

Two environments hold what differs between deployments. Not every value has to be secret, and the target rides the same mechanism as the password.

| Environment | `SCRAPE_TARGET` | `SCRAPE_PASSWORD` |
|---|---|---|
| `prometheus/dev` | `app.dev.internal:8080` | `dev-scrape-password` |
| `prometheus/prod` | `app.prod.internal:8080` | `prod-scrape-password` |

Periphery mounts the filesystem, names the environment to interpolate from, and renders the file to tmpfs under `/run/cicada/prometheus`, so the resolved password never touches disk. From there it's a plain directory, so handing it to Prometheus is a bind mount.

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
      # The prod host is identical, with 'dev' replaced by 'prod'.
      CICADA_FILESYSTEMS: "prometheus|env=prometheus/dev"

volumes:
  keys:
  metrics:
```

That last line is the only difference between the deployments. Secret names are unique **within an environment**, so `SCRAPE_TARGET` and `SCRAPE_PASSWORD` mean different things in `dev` and `prod`, and one stored file renders both. Nothing deployment-specific is committed anywhere.

- Cicada stores the template, so the password exists in full only in memory on the device; editing the config or a secret re-renders within a second, applied on Prometheus's next reload.
- The tmpfs lifecycle is independent of Periphery. Mounts to containers survive agent restarts without breaking, and contents clear on shutdown by default.

## Short-lived jobs

A job needs credentials for a minute, not for the life of a service. [lego](https://go-acme.github.io/lego/) takes a DNS provider token to answer the ACME challenge, writes out the certificate, and exits.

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
      # Writable, so whatever lego writes lands back in the Cicada filesystem
      # and syncs immediately to other devices (such as proxies) using the certificates.
      CICADA_FILESYSTEMS: "certificates|rw=true"
      # Stop sync and clear local files after the renewal has had time to finish
      CICADA_AUTO_SHUTDOWN: 5m

volumes:
  keys:
```

The token arrives as a file and never touches disk. The `certificates` mount is **writable**, so it runs both ways: Periphery watches it and pushes what lego leaves (the certificate, its private key, the ACME account data) back into Cicada within a second, encrypted at rest. Other devices mount those read-only, so a renewal on one host reaches every reverse proxy serving it. The same shape fits any job holding a credential only while it runs, such as an Ansible playbook handed an SSH key.

`CICADA_AUTO_SHUTDOWN` bounds how long any of it stays on the host.

- The countdown starts when every mount finishes its first sync, the same moment the healthcheck turns healthy and releases lego, so a slow sync never eats into the job's window.
- Periphery then exits as it would on `SIGTERM`, flushing pending writes before truncating the tmpfs.
- Give it a duration that outlasts the job, and leave `restart` unset or `on-failure`: a clean exit loops under `unless-stopped`.

## Direct application loading

Cicada delivers plain files, so anything reading a dotenv file, config file, or credential from a path works with the mounts above. Integrated applications can go further and read their config out of Cicada directly, with no agent on the host.

### Loading Komodo configuration from Cicada

[Komodo](https://komo.do/) loads its configuration with the `mogh_config` library, whose `cicada` feature accepts `cicada://` config paths. Keep Komodo's `core.config.toml` in a Cicada filesystem and load it directly into memory.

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

# ...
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
      # Optional: rotate the device key monthly, and restart when the
      # loaded config changes in Cicada (needs compose service `restart` set)
      CICADA_KEY_ROTATION_INTERVAL: 30d
      CICADA_EXIT_ON_CHANGE: "true"
      # The variables below are only needed once to onboard
      CICADA_ONBOARDING_KEY: O_XXXXXXXXXXXXXXXXXXXXXXXXXXXX_O
      CICADA_DEVICE_NAME: komodo
    volumes:
      # Komodo mounts this already, and the Cicada device key joins it at 'cperiphery.key'
      - keys:/config/keys
```

Komodo Core fetches the file at startup and Cicada resolves the placeholders from the `komodo` environment. The first path component names the filesystem, the rest is the file inside it, and `?env=` picks the environments to interpolate with (`?env=app/prod`; a child environment inherits its parents, and `+` layers several). Content loaded from Cicada is taken as is: the config library's `${VAR}` and `$(command)` interpolation does not run over it.

The process authenticates as a Cicada **device**, and from there it is a device like any other.

- Authenticates with an Ed25519 key pair generated on first use, and support the onboarding key flow.
- Granted access by [policy](./access-control.md), listed in the UI with the files it loaded, cut off by disabling it, recorded in the [audit log](./audit-logs.md).
- Rotates its key on the interval or from the device page, and recovers with a [recovery key](./setup/connect-devices.mdx#recovery-keys).
- With the background thread enabled (`CICADA_BACKGROUND`, `CICADA_EXIT_ON_CHANGE` or `CICADA_KEY_ROTATION_INTERVAL` enable it), Komodo gets notified when the configuration changes.

See [Application Loader](./setup/application-loader.md) for the full reference.

:::info
A `cicada://` source that fails to load is an error, not skipped like a local file that fails to open: a Core briefly unreachable at an exit-on-change restart must not start Komodo on its defaults. The container exits and its `restart` policy retries.
:::

Anything built on the same config library integrates the same way, taking a `cicada://` path wherever it accepts config file paths. Rust applications can also use the [loader crate](./setup/application-loader.md) directly, loading files or whole secret environments.

## Centralized access control

Access is granted through **policies**, which give groups access to environments and filesystems.

- **Groups** are what users and devices both belong to.
- **Environments** let the groups read the secrets in those environments, values included, and optionally manage them.
- **Filesystems** decide which file trees the groups can access, read-only or read-write.

This keeps duties separated: a production device resolves `prod` secrets without being able to modify them or see any other environment, and a developer manages `dev` secrets with no access to `prod`. Disabling a device cuts off all of its file access. See [Access Control](./access-control.md).

User sign-on supports **username/password** and **OAuth (GitHub, Google, and generic OIDC)**, with optional passkey and TOTP two-factor. See [Core Setup](./setup/index.mdx).

## Encryption and history

Secret and file data is encrypted at rest with named **encryption keys**, and every change is kept.

| Mechanism | What it gives you |
|---|---|
| [**Encryption keys**](./encryption.md) | Each data key is wrapped by a master key held in memory (API initialized), on disk, or in an external KMS for no-touch restarts. Assigned per filesystem and per environment; moving to another key re-encrypts at any time. |
| [**Checkpoints**](./checkpoints.md) | Named versions of any file or secret, so config changes can be reviewed and rolled back. |
| [**Archive**](./checkpoints.md#archive) | Deleting a resource moves it to the archive rather than destroying it. |

## API

Everything is available over a typed HTTP API, with interactive OpenAPI docs served by Core at `/docs`. See [API](./ecosystem/api.md). Client libraries are available.

- [**Rust crate**](https://crates.io/crates/cicada_client)
- [**NPM package**](https://www.npmjs.com/package/cicada_client)
- [**Terraform provider**](./ecosystem/terraform.md) for managing filesystems, secrets, and policies as code.
