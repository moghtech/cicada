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

:::warning
Secret values end up in Terraform state, so [protect it accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data).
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

A Nomad cluster consists of a few server nodes and any number of client nodes, with a Consul agent beside every Nomad agent. Consul servers are run on the server nodes, with Consul clients on the rest. Their configuration carries two gossip encryption keys and the Consul ACL tokens. This example contains the setup for both servers and clients.

The parent `hashistack` environment holds the shared keys and tokens. This environment is used by clients directly. Meanwhile, a child `hashistack/servers` environment adds the server-only `NOMAD_GOSSIP_KEY` and `NOMAD_CONSUL_TOKEN` (the latter overrides the token in the parent `hashistack` environment). A single filesystem holds each agents configuration split by folder. Server and client nodes mount their respective folders directly over the canonical `/etc/consul.d` and `/etc/nomad.d` paths. Each onboarding key is given the groups required to read the filesystem and their respective environments, which only servers able to access the `hashistack/servers` environment.

```hcl title="main.tf"
# Shared by every node
resource "cicada_environment" "hashistack" {
  name = "hashistack"
}

resource "cicada_secret" "consul_gossip_key" {
  name        = "CONSUL_GOSSIP_KEY"
  environment = cicada_environment.hashistack.id
  data        = var.consul_gossip_key # consul keygen
}

resource "cicada_secret" "consul_agent_token" {
  name        = "CONSUL_AGENT_TOKEN"
  environment = cicada_environment.hashistack.id
  data        = var.consul_agent_token
}

resource "cicada_secret" "nomad_consul_token" {
  name        = "NOMAD_CONSUL_TOKEN"
  environment = cicada_environment.hashistack.id
  data        = var.nomad_client_consul_token
}

# The server nodes: Nomad's own gossip key, and a Consul token
# with the wider server policy in place of the clients'
resource "cicada_environment" "servers" {
  name   = "servers"
  parent = cicada_environment.hashistack.id
}

resource "cicada_secret" "nomad_gossip_key" {
  name        = "NOMAD_GOSSIP_KEY"
  environment = cicada_environment.servers.id
  data        = var.nomad_gossip_key # nomad operator gossip keyring generate
}

resource "cicada_secret" "nomad_server_consul_token" {
  name        = "NOMAD_CONSUL_TOKEN"
  environment = cicada_environment.servers.id
  data        = var.nomad_server_consul_token
}

locals {
  consul_hcl = <<-EOT
    datacenter = "dc1"
    data_dir   = "/opt/consul"
    encrypt    = "[[CONSUL_GOSSIP_KEY]]"
    retry_join = ["10.0.0.11", "10.0.0.12", "10.0.0.13"]

    acl {
      enabled        = true
      default_policy = "deny"
      tokens {
        agent = "[[CONSUL_AGENT_TOKEN]]"
      }
    }
  EOT

  nomad_hcl = <<-EOT
    datacenter = "dc1"
    data_dir   = "/opt/nomad"

    consul {
      token = "[[NOMAD_CONSUL_TOKEN]]"
    }
  EOT
}

resource "cicada_filesystem" "hashistack" {
  name = "hashistack"
}

# Each agent loads every file in its directory: the shared file,
# plus one naming the role
resource "cicada_filesystem_folder" "consul_server" {
  filesystem = cicada_filesystem.hashistack.id
  path       = "consul-server"
  files = {
    "consul.hcl" = local.consul_hcl
    "server.hcl" = <<-EOT
      server           = true
      bootstrap_expect = 3
    EOT
  }
}

resource "cicada_filesystem_folder" "consul_client" {
  filesystem = cicada_filesystem.hashistack.id
  path       = "consul-client"
  files = {
    "consul.hcl" = local.consul_hcl
  }
}

resource "cicada_filesystem_folder" "nomad_server" {
  filesystem = cicada_filesystem.hashistack.id
  path       = "nomad-server"
  files = {
    "nomad.hcl"  = local.nomad_hcl
    "server.hcl" = <<-EOT
      server {
        enabled          = true
        bootstrap_expect = 3
        encrypt          = "[[NOMAD_GOSSIP_KEY]]"
      }
    EOT
  }
}

resource "cicada_filesystem_folder" "nomad_client" {
  filesystem = cicada_filesystem.hashistack.id
  path       = "nomad-client"
  files = {
    "nomad.hcl"  = local.nomad_hcl
    "client.hcl" = <<-EOT
      client {
        enabled = true
      }
    EOT
  }
}

# "hashistack" reads the environment and the filesystem of that
# name, "hashistack/servers" reads the server-only child environment
resource "cicada_onboarding_key" "servers" {
  name   = "hashistack-servers"
  groups = ["hashistack", "hashistack/servers"]
}

resource "cicada_onboarding_key" "clients" {
  name   = "hashistack-clients"
  groups = ["hashistack"]
}
```

The HCL files use `"..."` and `{ }` but never `[[...]]`, so the default `[[Brackets]]` [interpolation mode](./templates.md#interpolation-modes) is safe. Consul runs as the `consul` user and needs a restart for a new agent token. Nomad runs as root, and a restart of a client leaves its tasks running (they are reattached when the agent comes back online). [Change hooks](./mounts.md#exec-run-a-command) restart the relevent service if the mounted configuration changes.

```toml title="/etc/cicada/periphery.config.toml (server node)"
core_address = "https://cicada.example.com"
onboarding_key = "O_XXXXXXXXXXXXXXXXXXXXXXXXXXXX_O" # hashistack-servers
device_name = "hashi-server-1"

filesystems = [
  # uid of the consul user, see `id -u consul`
  "hashistack|remote=consul-server|local=/etc/consul.d|env=hashistack/servers|uid=998",
  "hashistack|remote=nomad-server|local=/etc/nomad.d|env=hashistack/servers",
]
hooks = [
  # Two mounts of the same filesystem, so they target the mountpoints
  "/etc/consul.d|exec=systemctl restart consul",
  "/etc/nomad.d|exec=systemctl restart nomad",
]
```

A client node onboards with the other key, mounts the client folders, and reads the parent environment alone. The hooks are the same.

```toml title="/etc/cicada/periphery.config.toml (client node)"
core_address = "https://cicada.example.com"
onboarding_key = "O_XXXXXXXXXXXXXXXXXXXXXXXXXXXX_O" # hashistack-clients
device_name = "hashi-client-1"

filesystems = [
  "hashistack|remote=consul-client|local=/etc/consul.d|env=hashistack|uid=998",
  "hashistack|remote=nomad-client|local=/etc/nomad.d|env=hashistack",
]
hooks = [
  "/etc/consul.d|exec=systemctl restart consul",
  "/etc/nomad.d|exec=systemctl restart nomad",
]
```

Both services' units get the Periphery dependency on every node. Nomad additionally waits for Consul.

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
consul members          # every node, joined with the gossip key from Cicada
nomad server members    # the three servers, gossiping with the key only they hold
nomad node status       # the clients, ready
```

#### Additional notes

- The `data_dir`s are outside the mounts. Cicada only provides the configuration files.
- The two gossip keys are read on an agent's first start only. From then on they live in the keyring under `data_dir`, and a rotation goes through `consul keyring` and `nomad operator gossip keyring` on the running cluster. **Update the corresponding secret in Cicada afterwards**, so nodes added later on join with the current key.
- Consul's ACL tokens exist only once `consul acl bootstrap` has run against a started Consul server, so the first start uses placeholder values. Create the tokens, set the three secrets, and from then on the hooks restart every agent on token rotations.
- A rotated `NOMAD_CONSUL_TOKEN` changes `/etc/nomad.d/nomad.hcl` alone, so only Nomad restarts.
- Nomad can run without Consul. Drop its folders, mounts and hook and the `consul` block, and give the Nomad agents a `server_join` block to find the servers.

See [Environments](./environments.md), [Filesystem mounts](./mounts.md#filesystem-mounts), [Templates](./templates.md), and [Change hooks](./mounts.md#change-hooks) for more information.
