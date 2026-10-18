---
slug: /intro
---

# What is Cicada?

Cicada is an application for managing encrypted secrets and configuration files, and delivering them to your servers, services, and containers.

- [**Secret store and connector**](./environments.md): Store secrets seperated into environments like `app1/dev` and `app1/prod`. Connect environments with [external stores](./environments.md#external-secret-providers) (like Vault / OpenBao) to inherit their secrets.
- [**Files and Templates**](./filesystems.md): Manage virtual folders and files locally, or [sync](./filesystems.md#filesystem-providers) them from git. Reference secrets inline (`[[SECRET_NAME]]`) and Cicada interpolates them into the delivered files.
- [**Checkpoint and roll back**](./checkpoints.md): Version history for files and secrets via checkpoints. Deletes archive rather than destroy.
- [**Encrypt everything at rest**](./encryption.md): Manage encryption keys held in memory, on disk, or anchored to an [external KMS](./encryption.md#key-providers) (OVHcloud KMS, OpenStack Barbican, Vault / OpenBao, or another Cicada Core).
- [**Deliver in memory**](./mounts.md): Files are delivered to applications through RAM-backed tmpfs (or live over FUSE), so raw secrets are never written to any disk.
- [**Manage access centrally**](./access-control.md): Users and devices are assigned groups. Group members implicitly can read the environment and filesystem with exactly the same name, and policies can grant groups more complex rules. All sensitive reads and writes are [recorded for auditing](./audit-logs.md).

While it works well alongside [Komodo](https://komo.do) for container management, it also has first-class [support for Kubernetes](./kubernetes.md), as well as for non-containerized workloads like [systemd services](./systemd.md).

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
  Core <-->|Files and Secrets| P1["Periphery (1)"]
  P1 --> M1["tmpfs (/run/cicada/app1)"]
  M1 --> A1["App 1"]
  Core <-->|Files and Secrets| P2["Periphery (2)"]
  P2 --> M2["tmpfs (/run/cicada/app2)"]
  M2 --> A2["App 2"]
```

Periphery authenticates to Core by signing each request with its own Ed25519 key pair. New devices can self-register using an [**onboarding key**](./setup/connect-devices.mdx#onboard-with-an-onboarding-key).

## Example 1: Deliver secrets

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
    volumes:
      - grafana-data:/var/lib/grafana
      # Mount the cicada-managed secret directory
      - /run/cicada/grafana:/run/secrets:ro
    environment:
      # Read variables from the files
      GF_SECURITY_ADMIN_PASSWORD__FILE: /run/secrets/ADMIN_PASSWORD
      GF_SECURITY_SECRET_KEY__FILE: /run/secrets/SECRET_KEY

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

Each secret will land in its own named tmpfs file holding the value. This is the same layout docker secrets and Kubernetes secret volumes use, making loading through the filesystem straightforward for many applications.

In this example, Grafana reads both variables from the files using the environment `__FILE` suffix, with the files made available through the container bind mount. Neither value touches the disk, compose file, or actual container environment. In general, secret directories suit consumers that take credentials from a path, with no config file worth templating. Rotating is one edit in Cicada, which is synced to the host immediately and applied on the next container restart.

### Additional notes

- `depends_on` with `condition: service_healthy` prevents Grafana from starting until every mount finished its first sync using the Periphery image's built-in healthcheck.
- Using `uid=` gives ownership to the grafana user, important so grafana can read them. See [secret directory mounts](./mounts.md#secret-directory-mounts) for more information on the available options.

## Example 2: Deliver config files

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

Two prometheus environments hold values for dev and prod:

| Environment       | `SCRAPE_TARGET`          | `SCRAPE_PASSWORD`      |
| ----------------- | ------------------------ | ---------------------- |
| `prometheus/dev`  | `app.dev.internal:8080`  | `dev-scrape-password`  |
| `prometheus/prod` | `app.prod.internal:8080` | `prod-scrape-password` |

In the example below, Periphery will render the file to tmpfs under `/run/cicada/prometheus`, and from there the file is passed to Prometheus through a bind mount. A Periphery [change hook](./mounts.md#change-hooks) (`CICADA_HOOKS`) triggers a restart whenever the rendered file changes. The `env=` parameter is the only difference between dev and prod deployments.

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
      CICADA_HOOKS: "prometheus|container=prometheus"

volumes:
  keys:
  metrics:
```

### Additional notes

- Editing the config or a secret re-renders within a second, and the change hook restarts Prometheus automatically.
- The hook fires only when the bytes on disk actually changed, so a Periphery restart or upgrade doesn't affect the Prometheus container.
- Prometheus can also reload over API call instead of through docker restart. Replace the `docker` component with `http=http://prometheus:9090/-/reload` and remove the docker socket mount. Note that Prometheus needs `--web.enable-lifecycle` for this capability. See [change hooks](./mounts.md#change-hooks) for more information.
- The tmpfs lifecycle is independent of Periphery. Mounts to containers survive agent restarts without breaking, and contents clear on shutdown by default.

## Example 3: Short-lived jobs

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

### Additional notes

- The `certificates` mount is **writable** (`rw=true`), so Periphery watches it and pushes everything written back into Cicada in realtime, encrypted at rest.
- After the `CICADA_AUTO_SHUTDOWN` interval elapses, all contents are cleared from the local tmpfs, bounding how long credentials stay available on specific hosts. Make sure to give it a duration that outlasts the job, and leave `restart` as unset or `on-failure`.
- The same shape fits many jobs holding credentials only while they run, such as an Ansible playbook runner temporarily handed an SSH key.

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

| Mechanism                               | Description                                                                                                                                          |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| [**Encryption keys**](./encryption.md)  | Each data key is wrapped by a master key and assigned per environment and filesystem. These can be rotated to another key to re-encrypt at any time. |
| [**Checkpoints**](./checkpoints.md)     | Records all changes to files and secrets, so they can be reviewed and rolled back.                                                                   |
| [**Archive**](./checkpoints.md#archive) | Deleting a resource moves it to the archive rather than destroying it.                                                                               |

## API

Everything is available over a typed HTTP API, with interactive OpenAPI docs served by Core at `/docs`. See [API](./ecosystem/api.md). Client libraries are available in Rust and Typescript.

- [**Rust crate**](https://crates.io/crates/cicada_client)
- [**NPM package**](https://www.npmjs.com/package/cicada_client)
- [**Terraform provider**](./ecosystem/terraform.md)
