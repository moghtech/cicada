# Cicada 🦗

Secure configuration distribution.

🦗 [See the docs](https://docs.mogh.tech/cicada)

🦗 [Setup Cicada Core](https://docs.mogh.tech/cicada/docs/setup)

🦗 [Connect your devices](https://docs.mogh.tech/cicada/docs/setup/connect-devices)

## About

At its simplest, you store secrets in an environment and your application loads them. Nothing else is required.

An application can load from Cicada directly, as [Komodo](https://docs.mogh.tech/komodo) does, with no agent on the host. To add this to your own application, see the [application loader](https://github.com/moghtech/cicada/blob/main/lib/loader/README.md). For applications that don't, the Periphery agent runs as a sidecar service in your application stack, and mounts the configuration as regular files on tmpfs. After the application loads from them, it can shutdown (and clear the files) until needed for the next deploy, or continue syncing to trigger application restarts on configuration changes.

For an application that needs a structured config file, you can store the contents in a Cicada filesystem. These files can reference secrets by name, and Cicada fills them in on delivery to devices. Secrets and files can either be stored locally in Cicada, or pulled from a remote application (Vault / OpenBao, OpenStack Barbican, git, another Cicada).

- **Secrets** live in environments like `app1/dev` and `app1/prod/v1`. Child environments (like `app1/prod/v1`) are nested under parents (`app1/prod`, `app1`) for inheritance. They can also pull from external secret stores like Vault / OpenBao or OpenStack Barbican.
- **Config files** live in virtual filesystems, edited in the UI or synced from git, and can reference secrets inline (`[[SECRET_NAME]]`).
- **Your apps** (along with Komodo and all Mogh apps) can load config directly from Cicada as a device, by using a cicada uri: `cicada://app1/config.yaml?env=shared+app1/prod`
- **Periphery** is a stateless agent run as a sidecar alongside applications. It connects to Cicada as a device, and mounts the requested environments and filesystems on tmpfs. This allows for broad compatibility with applications and runtimes.
- **Policies** grant groups (users / devices) access to specific environments and filesystems, and a group reads the environment and filesystem of its own name without one
- **Encryption keys** are held in memory, on disk, or anchored to an external KMS (OVHcloud KMS, OpenStack Barbican, Vault / OpenBao, or another Cicada Core). All data is tied to an encryption key, and can be rotated via the API or the UI.
- **Checkpoints** keep version history, deletes archive rather than destroy, and writes and secret reads land in the audit log.
- **Full API coverage**, with Rust and TypeScript clients, a Vault compatible KV API, and a Terraform / OpenTofu provider.

There is no limit to the number of devices you can connect, and there never will be.

## Disclaimer

Warning. This is open source software (GPL-V3), and while we make a best effort to ensure releases are stable and bug-free, there are no warranties. Use at your own risk.

## Links

- [core compose file](https://github.com/moghtech/cicada/blob/main/compose/core.compose.yaml)
- [periphery compose file](https://github.com/moghtech/cicada/blob/main/compose/periphery.compose.yaml)
- [terraform provider](https://github.com/moghtech/cicada/blob/main/terraform/README.md)
- [application loader](https://github.com/moghtech/cicada/blob/main/lib/loader/README.md)
- [rust client](https://crates.io/crates/cicada_client)

## Screenshots

### Light Theme

![Dashboard](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Light-Dashboard.png)
![Environment](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Light-Environment.png)
![Filesystem](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Light-Filesystem.png)
![File](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Light-File.png)
![Device](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Light-Device.png)
![Policy](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Light-Policy.png)
![Key](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Light-Key.png)
![Logs](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Light-Logs.png)

### Dark Theme

![Dashboard](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Dark-Dashboard.png)
![Environment](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Dark-Environment.png)
![Filesystem](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Dark-Filesystem.png)
![File](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Dark-File.png)
![Device](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Dark-Device.png)
![Policy](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Dark-Policy.png)
![Key](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Dark-Key.png)
![Logs](https://raw.githubusercontent.com/moghtech/cicada/main/screenshots/Dark-Logs.png)
