# Systemd services

Some software is deliberately kept out of containers. It drives a kernel interface, owns the host's network, or has to be up before any container runtime. These services live under systemd, read their configuration from `/etc`, and are reloaded with a signal or a `systemctl` call. With Periphery [running on the host](./setup/connect-devices.mdx#run-the-binary-directly) as its own unit, Cicada delivers their secret-bearing files through tmpfs or FUSE and reloads them when the files change.

```mermaid
flowchart LR
  Core -->|websocket push| P["cperiphery.service"]
  P -->|tmpfs mount| F["/etc/wireguard/wg0.conf"]
  P -->|exec or process hook| S["wg-quick@wg0.service"]
  F --> S
```

## Systemd service examples

Each example below pairs a Terraform snippet for the Cicada side, plus the Periphery config and the unit file for the application. They all share one some common pieces:

| Piece                            | What it does                                                                                                                                                                                  |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Environment](./environments.md) | Holds the secrets, with a parent for anything shared across hosts and a child per host or site.                                                                                               |
| [Filesystem](./filesystems.md)   | Holds the configuration files as [templates](./templates.md), referencing the secrets by name.                                                                                                |
| [Groups](./access-control.md)    | The onboarding key's groups name the filesystem and the device's environment. This gives devices read grants to these resources through [implied access](./access-control.md#implied-access). |
| [Mount](./mounts.md)             | Delivers the files to the configured path, owned by its user through `uid=`. [Environment mounts](./mounts.md#environment-file-mounts) can be consumed using `EnvironmentFile=`.              |
| [Hook](./mounts.md#change-hooks) | Reloads or restarts the unit through [`exec=`](./mounts.md#exec-run-a-command), or signals the process with [`process=`](./mounts.md#process-signal-a-process-in-a-shared-pid-namespace).     |
| `[Unit]` ordering                | Adds `Wants=cperiphery.service` and `After=cperiphery.service` to service files, so the application waits for Periphery to complete its first sync.                                           |

:::info
The Periphery systemd unit itself, including ready marker configuration and the `ExecStartPost=` healthcheck, is available on under [Connect devices](./setup/connect-devices.mdx#systemd-service). Everything here assumes it is already installed.
:::

### WireGuard

A WireGuard configuration configuration includes the interface's private key and the peers' preshared keys in `wg0.conf`. The example keeps the preshared keys in a parent environment so they end up on all hosts, plus per-gateway child environments containing the private keys.

```hcl title="main.tf"
resource "cicada_environment" "wireguard" {
  name = "wireguard"
}

resource "cicada_environment" "gw1" {
  name   = "gw1"
  parent = cicada_environment.wireguard.id
}

# Shared by both ends of the tunnel, held once in the parent
resource "cicada_secret" "office_psk" {
  name        = "OFFICE_PSK"
  environment = cicada_environment.wireguard.id
  data        = var.office_psk
}

# Differs per gateway, held in the child
resource "cicada_secret" "gw1_private_key" {
  name        = "PRIVATE_KEY"
  environment = cicada_environment.gw1.id
  data        = var.gw1_private_key
}

resource "cicada_filesystem" "wireguard" {
  name = "wireguard"
}

resource "cicada_filesystem_folder" "wireguard" {
  filesystem = cicada_filesystem.wireguard.id
  files = {
    "wg0.conf" = <<-EOT
      [Interface]
      Address    = 10.8.0.1/24
      ListenPort = 51820
      PrivateKey = [[PRIVATE_KEY]]

      [Peer]
      # office
      PublicKey    = 7XQ9...
      PresharedKey = [[OFFICE_PSK]]
      AllowedIPs   = 10.8.0.2/32, 192.168.10.0/24
    EOT
  }
}

# The group "wireguard" gives onboarded devices access to
# the shared filesystem and parent environment, while
# "wireguard/gw1" specifically to the gateway's child environment.
# Each gateway device gets "wireguard" and "wireguard/gw*".
resource "cicada_onboarding_key" "gw1" {
  name   = "wireguard-gw1"
  groups = ["wireguard", "wireguard/gw1"]
}
```

Periphery writes the interpolated file to a tmpfs mounted over `/etc/wireguard`. Both Periphery and Wireguard run as root, so no `uid=` is needed. The default `0400` mode on the file satisfies `wg-quick`'s world-readable check. The change hook reloads wireguard without taking the interface down using `wg syncconf`, so already established tunnels stay connected.

```toml title="/etc/cicada/periphery.config.toml"
core_address = "https://cicada.example.com"
onboarding_key = "O_XXXXXXXXXXXXXXXXXXXXXXXXXXXX_O"
device_name = "$(hostname)" # works because Periphery is systemd service

filesystems = [
  "wireguard|local=/etc/wireguard|env=wireguard/gw1",
]
hooks = [
  # Apply the new keys and peers without taking the interface down
  "wireguard|exec=bash -c 'wg syncconf wg0 <(wg-quick strip wg0)'",
]
```

The stock `wg-quick@.service` just needs a dependency on Periphery, so config is synced before Wireguard starts:

```ini title="/etc/systemd/system/wg-quick@wg0.service.d/cicada.conf"
[Unit]
Wants=cperiphery.service
After=cperiphery.service
```

Then reload and enable the services.

```bash
systemctl daemon-reload
systemctl enable --now cperiphery wg-quick@wg0
wg show wg0          # Show the interface up with the peers from Cicada
```

#### Additional notes

- Rotating `PRIVATE_KEY` or `OFFICE_PSK` in Cicada updates `wg0.conf` moments later and the hook applies it, with the tunnels re-handshaking on the new keys.
- `wg syncconf` only applies changes to the `[Interface]` key, the listen port, and the peers. Auto applying changed `Address`, `MTU`, `DNS`, or `PostUp` requires a full restart hook: `exec=systemctl restart wg-quick@wg0`.
- The `[Peer]` sections can also vary per gateway, either by moving `wg0.conf` into folders on the filesystem (mounted with `path=gw1`), or by [templating](./templates.md) the peers section and adding more secrets in the child environment.

### Vector

Many log aggregators like [Vector](https://vector.dev) work by tailing `journald` and `/var/log` on the host, and are thus often deployed outside of a container using systemd.

Vector's configuration file, `vector.yaml`, names the log sinks and their credentials. In this case its a Loki basic auth password, an S3 access key, and a Datadog API key. Vector reloads its configuration on `SIGHUP`, and the packaged unit runs it as the `vector` user, so the mount uses a corresponding `uid=`. The change hook [signals the process directly](./mounts.md#process-signal-a-process-in-a-shared-pid-namespace) to reload configuration.

```hcl title="main.tf"
resource "cicada_environment" "logging" {
  name = "logging"
}

resource "cicada_secret" "loki_password" {
  name        = "LOKI_PASSWORD"
  environment = cicada_environment.logging.id
  data        = var.loki_password
}

resource "cicada_secret" "s3_secret_key" {
  name        = "S3_SECRET_ACCESS_KEY"
  environment = cicada_environment.logging.id
  data        = var.s3_secret_access_key
}

resource "cicada_filesystem" "vector" {
  name = "vector"
}

resource "cicada_filesystem_folder" "vector" {
  filesystem = cicada_filesystem.vector.id
  files = {
    "vector.yaml" = <<-EOT
      sources:
        journald:
          type: journald
        syslog:
          type: file
          include: ["/var/log/*.log"]
      sinks:
        loki:
          type: loki
          inputs: [journald, syslog]
          endpoint: https://loki.example.com
          encoding: { codec: json }
          labels: { host: "{{ host }}" }
          auth:
            strategy: basic
            user: vector
            password: [[LOKI_PASSWORD]]
        archive:
          type: aws_s3
          inputs: [journald]
          bucket: logs-archive
          region: eu-west-1
          encoding: { codec: json }
          auth:
            access_key_id: AKIA...
            secret_access_key: [[S3_SECRET_ACCESS_KEY]]
    EOT
  }
}

# These groups can read the above environment and the filesystem
# through implied access.
resource "cicada_onboarding_key" "logging_hosts" {
  name   = "logging-hosts"
  groups = ["logging", "vector"]
}
```

Vector's own `{{ host }}` templating uses curly brackets, so the filesystem stays on the default `[[Brackets]]` [interpolation mode](./templates.md#interpolation-modes) so the two never collide. The mount is owned by the `vector` user, and the hook sends `HUP` to the `vector` process by name with `process=vector|signal=HUP`. The hook could just as well use `exec=systemctl reload vector`.

```toml title="/etc/cicada/periphery.config.toml"
core_address = "https://cicada.example.com"
onboarding_key = "O_XXXXXXXXXXXXXXXXXXXXXXXXXXXX_O"
device_name = "$(hostname)" # works because Periphery is systemd service

filesystems = [
  # uid of the vector user, see `id -u vector`
  "vector|local=/etc/vector|uid=997",
]
hooks = [
  "vector|process=vector|signal=HUP",
]
```

The stock `vector.service` just needs a dependency on Periphery:

```ini title="/etc/systemd/system/vector.service.d/cicada.conf"
[Unit]
Wants=cperiphery.service
After=cperiphery.service
```

Then reload and enable the services.

```bash
systemctl daemon-reload
systemctl enable --now cperiphery vector
journalctl -u vector -f    # See "Reloaded config" after each change in Cicada
```

#### Additional notes

- A broken configuration is refused by Vector on reload, opting to keep the previous one active instead. Vector logs the error, and the next change in Cicada (to fix the files) will trigger another attempt.
- Several hosts share the one filesystem and environment in this setup. A host-specific label or sink belongs in a child environment per host, mounted with `env=logging/log-host-1`. Make sure the device also gets a group to access to this environment.

### Nomad and Consul

Nomad clients run directly on the host to drive tasks, often with Consul agents running alongside them. Their configuration carries a gossip encryption key, agent tokens, and TLS material.

One filesystem can hold both Nomad and Consul configuration in their own folders, with each mounted over their canonical host directories (`/etc/nomad.d`, `/etc/consul.d`) with `remote=` and `local=`. An [exec change hook](./mounts.md#exec-run-a-command) per mountpoint runs the corresponding reload command for each.

```hcl title="main.tf"
resource "cicada_environment" "hashistack" {
  name = "hashistack"
}

resource "cicada_environment" "dc1" {
  name   = "dc1"
  parent = cicada_environment.hashistack.id
}

resource "cicada_secret" "consul_gossip_key" {
  name        = "CONSUL_GOSSIP_KEY"
  environment = cicada_environment.dc1.id
  data        = var.consul_gossip_key
}

resource "cicada_secret" "consul_agent_token" {
  name        = "CONSUL_AGENT_TOKEN"
  environment = cicada_environment.dc1.id
  data        = var.consul_agent_token
}

resource "cicada_secret" "nomad_consul_token" {
  name        = "NOMAD_CONSUL_TOKEN"
  environment = cicada_environment.dc1.id
  data        = var.nomad_consul_token
}

resource "cicada_filesystem" "hashistack" {
  name = "hashistack"
}

resource "cicada_filesystem_folder" "consul" {
  filesystem = cicada_filesystem.hashistack.id
  path       = "consul"
  files = {
    "consul.hcl" = <<-EOT
      datacenter = "dc1"
      data_dir   = "/opt/consul"
      retry_join = ["consul.service.dc1.example.com"]
      encrypt    = "[[CONSUL_GOSSIP_KEY]]"

      acl {
        enabled        = true
        default_policy = "deny"
        tokens {
          agent = "[[CONSUL_AGENT_TOKEN]]"
        }
      }
    EOT
  }
}

resource "cicada_filesystem_folder" "nomad" {
  filesystem = cicada_filesystem.hashistack.id
  path       = "nomad"
  files = {
    "nomad.hcl" = <<-EOT
      datacenter = "dc1"
      data_dir   = "/opt/nomad"

      client {
        enabled = true
      }

      consul {
        address = "127.0.0.1:8500"
        token   = "[[NOMAD_CONSUL_TOKEN]]"
      }
    EOT
  }
}

# "hashistack" reads the filesystem, "hashistack/dc1" the environment
resource "cicada_onboarding_key" "nomad_clients" {
  name   = "nomad-clients"
  groups = ["hashistack", "hashistack/dc1"]
}
```

The HCL files use `"..."` and `{ }` but never `[[...]]`, so the default `[[Brackets]]` [interpolation mode](./templates.md#interpolation-modes) is safe. Consul runs as the `consul` user and needs a restart for a new gossip key or agent token. Nomad runs as root, and a restart of the client leaves its tasks running (they are reattached when the agent comes back online).

```toml title="/etc/cicada/periphery.config.toml"
core_address = "https://cicada.example.com"
onboarding_key = "O_XXXXXXXXXXXXXXXXXXXXXXXXXXXX_O"
device_name = "nomad-client-1"

filesystems = [
  # uid of the consul user, see `id -u consul`
  "hashistack|remote=consul|local=/etc/consul.d|env=hashistack/dc1|uid=998",
  "hashistack|remote=nomad|local=/etc/nomad.d|env=hashistack/dc1",
]
hooks = [
  # Two mounts of the same filesystem, so select them by mountpoint
  "/etc/consul.d|exec=systemctl restart consul",
  "/etc/nomad.d|exec=systemctl restart nomad",
]
```

Both service's systemd units get the cperiphery service dependency. Nomad additionally waits for Consul.

```ini title="/etc/systemd/system/consul.service.d/cicada.conf"
[Unit]
Wants=cperiphery.service
After=cperiphery.service
```

```ini title="/etc/systemd/system/nomad.service.d/cicada.conf"
[Unit]
Wants=cperiphery.service consul.service
After=cperiphery.service consul.service
```

Then reload and enable the services.

```bash
systemctl daemon-reload
systemctl enable --now cperiphery consul nomad
consul members              # Show the agent joined with the key from Cicada
nomad node status -self     # Show the client is ready
```

#### Additional notes

- A rotated `NOMAD_CONSUL_TOKEN` changes only `/etc/nomad.d/nomad.hcl`, so only the Nomad hook runs. Likewise, a rotated `CONSUL_GOSSIP_KEY` only restarts Consul.
- Consul's `data_dir` and Nomad's `data_dir` are outside the mounts. Cicada is only used to provide the configuration files.
- Server nodes hold the same gossip key, but need another child environment `hashistack/dc1-servers` holding a management token in place of the client tokens. They also need a separate filesystem folder with `server { enabled = true }`.

See [Filesystem mounts](./mounts.md#filesystem-mounts), [Templates](./templates.md), and [Change hooks](./mounts.md#change-hooks) for more information.
