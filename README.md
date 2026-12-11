# Cicada 🦗

Secure configuration distribution.

🦗 [See the docs](https://docs.mogh.tech/cicada)

🦗 [Setup Cicada Core](https://docs.mogh.tech/cicada/docs/setup)

🦗 [Connect your devices](https://docs.mogh.tech/cicada/docs/setup/connect-devices)

## About

Cicada is an application for managing encrypted secrets and configuration files, and delivering them to your servers, services, and containers.

- [**Secret store and connector**](https://docs.mogh.tech/cicada/docs/environments): Store secrets in different environments like `app1/dev` and `app1/prod`. Connect environments with [external stores](https://docs.mogh.tech/cicada/docs/environments#external-secret-providers) (like Vault / OpenBao) to inherit their secrets.
- [**Files and Templates**](https://docs.mogh.tech/cicada/docs/filesystems): Manage virtual folders and files locally, or [sync](https://docs.mogh.tech/cicada/docs/filesystems#external-filesystem-providers) them from git. Reference secrets inline (`[[SECRET_NAME]]`) and Cicada interpolates them into the delivered files.
- [**Checkpoint and roll back**](https://docs.mogh.tech/cicada/docs/checkpoints): Version history for secrets and files via checkpoints. Data is always archived before destroyed.
- [**Encrypted at rest**](https://docs.mogh.tech/cicada/docs/encryption): Control how data is encrypted with named encryption keys. Manage encryption keys held only in memory or anchored to an [external KMS](https://docs.mogh.tech/cicada/docs/encryption#external-keys). [Split keys](https://docs.mogh.tech/cicada/docs/encryption#split-keys) require multiple parties to supply key parts first in order to access data.
- [**Deliver in memory**](https://docs.mogh.tech/cicada/docs/delivery/mounts): Files are delivered to applications through RAM-backed tmpfs (or live over FUSE), so raw secrets are never written to any disk.
- [**Manage access centrally**](https://docs.mogh.tech/cicada/docs/access-control): Granular control for client access and capabilities. All sensitive reads and writes are [recorded for auditing](https://docs.mogh.tech/cicada/docs/access-control/audit-logs).
- [**Supports SSO and workload authentication**](https://docs.mogh.tech/cicada/docs/setup/authentication): Users can sign in with **username/password** (including **2FA**), **OIDC and group mapping**, and **machine based login flows**.

It works well alongside [Komodo](https://komo.do) for container management, but can be used with a wide range of tooling, including first-class support for [systemd services](https://docs.mogh.tech/cicada/docs/delivery/systemd), [Kubernetes](https://docs.mogh.tech/cicada/docs/delivery/kubernetes), and [Docker Swarm](https://docs.mogh.tech/cicada/docs/delivery/swarm).

## License

Cicada is licensed under [GPL-3.0-or-later](https://github.com/moghtech/cicada/blob/main/LICENSE). The libraries that applications use are licensed under MPL-2.0: the [Rust client](https://github.com/moghtech/cicada/blob/main/client/rs/LICENSE), the [TypeScript client](https://github.com/moghtech/cicada/blob/main/client/ts/LICENSE), and the [application loader](https://github.com/moghtech/cicada/blob/main/lib/loader/LICENSE).

## Disclaimer

Warning. This is open source software, and while we make a best effort to ensure releases are stable and bug-free, there are no warranties. Use at your own risk.

## Links

- [core compose file](https://github.com/moghtech/cicada/blob/main/compose/core.compose.yaml)
- [periphery compose file](https://github.com/moghtech/cicada/blob/main/compose/periphery.compose.yaml)
- [terraform provider](https://github.com/moghtech/cicada/blob/main/terraform/README.md)
- [application loader](https://github.com/moghtech/cicada/blob/main/lib/loader/README.md)
- [rust client](https://crates.io/crates/cicada_client)

## Screenshots

### Light Theme

![Environments](./screenshots/environments-light.png)
![Environment](./screenshots/environment-light.png)
![Env File](./screenshots/env-file-light.png)
![Secret](./screenshots/secret-light.png)
![Filesystems](./screenshots/filesystems-light.png)
![Filesystem](./screenshots/filesystem-light.png)
![File](./screenshots/file-light.png)
![Encryption Keys](./screenshots/encryption-keys-light.png)
![Encryption Key](./screenshots/encryption-key-light.png)
![Policies](./screenshots/policies-light.png)
![Logs](./screenshots/logs-light.png)
![User](./screenshots/user-light.png)
![Profile](./screenshots/profile-light.png)

### Dark Theme

![Environments](./screenshots/environments-dark.png)
![Environment](./screenshots/environment-dark.png)
![Env File](./screenshots/env-file-dark.png)
![Secret](./screenshots/secret-dark.png)
![Filesystems](./screenshots/filesystems-dark.png)
![Filesystem](./screenshots/filesystem-dark.png)
![File](./screenshots/file-dark.png)
![Encryption Keys](./screenshots/encryption-keys-dark.png)
![Encryption Key](./screenshots/encryption-key-dark.png)
![Policies](./screenshots/policies-dark.png)
![Logs](./screenshots/logs-dark.png)
![User](./screenshots/user-dark.png)
![Profile](./screenshots/profile-dark.png)
