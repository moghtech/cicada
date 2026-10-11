---
slug: /intro
---

# What is Cicada?

Cicada is an application for managing encrypted secrets and configuration files, and delivering them to your servers, services, and containers.

- [**Secret store and connector**](./environments.md): Put secrets in environments like `app1/dev` and `app1/prod`. Connect environments with [external stores](./environments.md#secret-providers) (Vault / OpenBao, OpenStack Barbican, another Cicada Core).
- [**Files and Templates**](./filesystems.md): Manage virtual folders and files locally, or [sync](./filesystems.md#filesystem-providers) them from git. Reference secrets inline (`[[SECRET_NAME]]`) and Cicada interpolates them into the delivered files.
- [**Checkpoint and roll back**](./checkpoints.md): Version history for files and secrets via checkpoints. Deletes archive rather than destroy.
- [**Encrypt everything at rest**](./encryption.md): Manage encryption keys held in memory, on disk, or anchored to an external KMS (OVHcloud KMS, OpenStack Barbican, Vault / OpenBao, or another Cicada Core).
- [**Deliver in memory**](./mounts.md): Files are delivered to applications through RAM-backed tmpfs (or live over FUSE), so raw secrets never touch any disk.
- [**Manage access centrally**](./access-control.md): Groups of users and devices read the filesystem and secret environment of their own name, and policies grant them any others, read-only or read-write. All sensitive reads and writes are available for audit from the logs.

## Architecture

Cicada is composed of two components, **Core** and **Periphery**.

| Component     | Role                                                                                       |
| ------------- | ------------------------------------------------------------------------------------------ |
| **Core**      | Web server hosting the API and browser UI, with Postgres for storage.                      |
| **Periphery** | Stateless agent deployed alongside applications. Syncs secrets and configs to local tmpfs. |

```mermaid
flowchart LR
  PG[("Postgres")] -->|Encrypted at rest| Core
  Ext["Vault, OpenBao, Barbican, git"] -->|Providers| Core
  Core <-->|HTTPS| Clients["Browser / API clients / Terraform"]
  Core <-->|Files and Secrets| Periphery
  Periphery --> Mount["tmpfs"]
  Mount --> Apps["Containers and services"]
```

Periphery authenticates to Core by signing each request with its own Ed25519 key pair. New devices can self-register using an [**onboarding key**](./setup/connect-devices.mdx#create-an-onboarding-key).

## Deliver secrets

Suppose a `grafana` environment in Cicada holds `ADMIN_PASSWORD` and `SECRET_KEY`. The Cicada periphery service can mount the environment as a directory in tmpfs, with a named file for each secret.
This directory is mounted into the grafana container and used to source secrets through its environment `__FILE` syntax.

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
    init: true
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

Each secret lands in its own named tmpfs file holding the value. This is the same layout docker secrets and Kubernetes secret volumes use, making loading through the filesystem straightforward for many applications. Grafana's entrypoint picks both up through its `__FILE` suffix. Neither value touches the disk, compose file, or actual container environment. Secret directories suit consumers that take credentials from a path, with no config file worth templating. Rotating is one edit in Cicada, which is synced to the host immediately and applied on the next container restart.

- `depends_on` with `condition: service_healthy` prevents Grafana from starting until every mount finished its first sync using the Periphery image's built-in healthcheck.
- Delivered files are owned and readable only by the Periphery user by default. Using `uid=` gives ownership to this user instead, so grafana can read them. See [secret directory mounts](./mounts.md#secret-directory-mounts) for more information on the available options.

## Deliver config files

A `prometheus` filesystem holds the scrape config, with the target and the credential referenced by name rather than written in.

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

Two environments hold what differs between deployments. Not every value need to be secret, it is also a convenient way to handle deployment-specific urls and other flags.

| Environment       | `SCRAPE_TARGET`          | `SCRAPE_PASSWORD`      |
| ----------------- | ------------------------ | ---------------------- |
| `prometheus/dev`  | `app.dev.internal:8080`  | `dev-scrape-password`  |
| `prometheus/prod` | `app.prod.internal:8080` | `prod-scrape-password` |

Periphery then renders the file to tmpfs under `/run/cicada/prometheus`. From there it's a plain directory, so handing it to Prometheus is normal a bind mount, and a Periphery [change hook](./mounts.md#change-hooks) (`CICADA_HOOKS`) restarts the container whenever the rendered file changes.

```yaml
services:
  prometheus:
    image: prom/prometheus:v3
    # the name the hook below restarts
    container_name: prometheus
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
    init: true
    volumes:
      # Authenticate using private key file
      - keys:/config/keys
      # /run is already a tmpfs, so no extra privileges are needed
      - /run/cicada:/run/cicada
      # Lets the hook reach the Docker Engine API
      - /var/run/docker.sock:/var/run/docker.sock:ro
    environment:
      CICADA_CORE_ADDRESS: https://cicada.example.com
      # Renders prometheus under /run/cicada/prometheus, readable by
      # the image's user (nobody, 65534) alone.
      # The prod host is identical, with 'dev' replaced by 'prod'.
      CICADA_FILESYSTEMS: "prometheus|env=prometheus/dev|uid=65534"
      # Restarts the 'prometheus' container once the rendered file changed
      CICADA_HOOKS: "prometheus|docker=prometheus"

volumes:
  keys:
  metrics:
```

The `env=` parameter is the only difference between the deployments. Secret names are only unique **within an environment**, so `SCRAPE_TARGET` and `SCRAPE_PASSWORD` resolve as expected in `dev` and `prod`.

- Editing the config or a secret re-renders within a second, and the hook restarts Prometheus automatically.
- The hook fires only when the bytes on disk actually changed, so a Periphery restart or upgrade leaves Prometheus running.
- Prometheus can also reload over API call instead. The hook can use `http=http://prometheus:9090/-/reload` with `--web.enable-lifecycle`, which needs no Docker socket. See [change hooks](./mounts.md#change-hooks) for more information.
- The tmpfs lifecycle is independent of Periphery. Mounts to containers survive agent restarts without breaking, and contents clear on shutdown by default.

## Short-lived jobs

A job needs credentials for a minute, not for the life of a service. One example is automatic certificate renewal.

The ACME client [lego](https://go-acme.github.io/lego/) is used here to renew TLS certificates using a DNS-01 challenge.
This example loads a DNS provider token from a Cicada environment and writes the certificates back to a Cicada filesystem.
Your reverse proxies can then load the certificates using Cicada Periphery on any host,
and restart automatically using [change hooks](./mounts.md#change-hooks), closing the certificate renewal loop.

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
    init: true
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

The DNS provider token arrives as a file readable by `lego`. The `certificates` mount is **writable**, so Periphery watches it and pushes everything lego writes back into Cicada in realtime, encrypted at rest. Other devices mount the certificates read-only, so a renewal on one host reaches every reverse proxy serving it.

The same shape fits many jobs holding credentials only while they run, such as an Ansible playbook handed an SSH key.

After the `CICADA_AUTO_SHUTDOWN` interval elapses, all contents are cleared from the local tmpfs, bounding how long credentials stay available on specific hosts.

:::info
Make sure to give `CICADA_AUTO_SHUTDOWN` a duration that outlasts the job, and leave `restart` as unset or `on-failure`.
:::

## Direct application loading

Cicada Periphery delivers plain files, so anything reading a dotenv file, config file, or credential from a path works with the mounts above. Integrated applications can go further and read their config out of Cicada directly, with no agent on the host.

### Loading Komodo configuration from Cicada

[Komodo](https://komo.do/) loads its configuration with the `mogh_config` library, so it can load configuration from `cicada://` config paths. Keep Komodo's `core.config.toml` in a Cicada filesystem and load it directly into application memory.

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

Then tell Komodo how to reach Cicada.

```yaml
services:
  komodo-core:
    image: ghcr.io/moghtech/komodo-core:2
    restart: unless-stopped
    environment:
      KOMODO_CONFIG_PATHS: cicada://komodo/core.config.toml?env=komodo
      CICADA_CORE_ADDRESS: https://cicada.example.com
      # Optional: rotate the device key monthly
      CICADA_KEY_ROTATION_INTERVAL: 30d
      # Optional: restart when the config changes in Cicada.
      # Relies on 'restart' enabled to bring Komodo up again.
      CICADA_EXIT_ON_CHANGE: "true"
      # The variables below are only needed once to onboard
      CICADA_ONBOARDING_KEY: O_XXXXXXXXXXXXXXXXXXXXXXXXXXXX_O
      CICADA_DEVICE_NAME: komodo
    volumes:
      # Komodo mounts this already, and the Cicada device key joins it at 'cicada.key'
      - keys:/config/keys
```

Komodo Core fetches the file at startup and Cicada resolves the placeholders from the `komodo` environment. The path component names the filesystem and file subpath, and `?env=` picks the environments to interpolate. [See the full path spec here.](./application-loader#paths)

Komodo (or whatever application) connects to Cicada as a **device**, just like Periphery.

- Authenticates with an Ed25519 key pair generated on first use, and supports the onboarding key flow.
- Granted access through its groups: in the group `komodo` (from its onboarding key, say) it reads the `komodo` filesystem and environment with no policy ([implied access](./access-control.md#implied-access)).
- Listed in the UI with its mounts, can be cut off by disabling it, and all activity is recorded in the [audit log](./audit-logs.md) next to other devices.
- Rotates its key on the interval or from the device page, and recovers with a [recovery key](./setup/connect-devices.mdx#recovery-keys).
- With the background thread enabled (by using `CICADA_EXIT_ON_CHANGE`), Komodo gets notified when the configuration changes.

Anything built on the same `mogh_config` library integrates the same way, taking a `cicada://` path wherever it accepts config file paths. Rust applications can also use the [loader crate](./application-loader.md) directly, loading files or whole secret environments.

See [Application Loader](./application-loader.md) for the full reference.

## Centralized access control

Access is granted through **policies**, which give groups access to environments and filesystems, and through the groups' own names: a group reads the environment and the filesystem named like it without a policy ([implied access](./access-control.md#implied-access)).

- **Groups** are what users and devices both belong to.
- **Environments** let the groups read the secrets in those environments, values included, and optionally manage them.
- **Filesystems** decide which file trees the groups can access, read-only or read-write.

This keeps duties separated: a production device resolves `prod` secrets without being able to modify them or see any other environment, and a developer manages `dev` secrets with no access to `prod`. Disabling a device cuts off all of its file access. See [Access Control](./access-control.md).

User sign-on supports **username/password** and **OAuth (GitHub, Google, and OIDC w/ group mapping)**, with optional passkey and TOTP two-factor. See [Core Setup](./setup/index.mdx).

## Encryption and history

Secret and file data is encrypted at rest with named **encryption keys**, and every change is kept.

| Mechanism                               | What it gives you                                                                                                                                                                                                            |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [**Encryption keys**](./encryption.md)  | Each data key is wrapped by a master key held in memory (API initialized), on disk, or in an external KMS for no-touch restarts. Assigned per filesystem and per environment; moving to another key re-encrypts at any time. |
| [**Checkpoints**](./checkpoints.md)     | Named versions of any file or secret, so config changes can be reviewed and rolled back.                                                                                                                                     |
| [**Archive**](./checkpoints.md#archive) | Deleting a resource moves it to the archive rather than destroying it.                                                                                                                                                       |

## API

Everything is available over a typed HTTP API, with interactive OpenAPI docs served by Core at `/docs`. See [API](./ecosystem/api.md). Client libraries are available.

- [**Rust crate**](https://crates.io/crates/cicada_client)
- [**NPM package**](https://www.npmjs.com/package/cicada_client)
- [**Terraform provider**](./ecosystem/terraform.md) for managing filesystems, secrets, and policies as code.
