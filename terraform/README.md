# Cicada Terraform / OpenTofu provider

A [Terraform](https://www.terraform.io) / [OpenTofu](https://opentofu.org) provider for
[Cicada](https://mogh.tech/cicada), built on the Cicada Core
[read](https://docs.rs/cicada_client/latest/cicada_client/api/read/index.html) /
[write](https://docs.rs/cicada_client/latest/cicada_client/api/write/index.html) API.

It lets you declare your filesystems, files, secrets, policies, devices, keys, users,
login providers and trusted issuers alongside the rest of your infrastructure, eg. create a filesystem plus the onboarding key
a Periphery container uses to mount it, in the same apply as the container itself.

```hcl
terraform {
  required_providers {
    cicada = { source = "moghtech/cicada" }
  }
}

provider "cicada" {
  address    = "https://cicada.example.com"
  api_key    = var.cicada_api_key    # or CICADA_API_KEY
  api_secret = var.cicada_api_secret # or CICADA_API_SECRET
}

resource "cicada_filesystem" "app" {
  name          = "app"
  interpolation = "CurlyBrackets"
}

# Environments form a tree addressed by path: prod lives at "app/prod"
# and inherits app's secrets beneath its own.
resource "cicada_environment" "app" {
  name = "app"
}

resource "cicada_environment" "prod" {
  name   = "prod"
  parent = cicada_environment.app.id
}

resource "cicada_secret" "db_password" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.prod.id
  data        = var.db_password
}

resource "cicada_node" "env" {
  filesystem = cicada_filesystem.app.id
  name       = "app.env"
  kind       = "File"
  perm       = "0600"
  data       = "DB_PASSWORD={{DB_PASSWORD}}\n"
}

resource "cicada_policy" "app_servers" {
  name         = "app-servers"
  groups       = ["app-servers"]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_environment.prod.id]
}

resource "cicada_onboarding_key" "app_servers" {
  name   = "app-servers"
  groups = ["app-servers"]
}

# Pass to Periphery as CICADA_ONBOARDING_KEY
output "onboarding_key" {
  value     = cicada_onboarding_key.app_servers.private_key
  sensitive = true
}
```

See [examples/](examples/) for a complete configuration exercising every resource and data source.

## Authentication

The provider authenticates with an API key pair (create one on your user profile page)
or a JWT, never both. Every provider attribute falls back to an environment variable when it is
unset or empty (so `jwt = var.jwt` with an empty default reads as unset):

| Attribute    | Environment variable | Notes                                  |
| ------------ | -------------------- | -------------------------------------- |
| `address`    | `CICADA_ADDRESS`     | eg. `https://cicada.example.com`       |
| `api_key`    | `CICADA_API_KEY`     | `X-Api-Key`, used with `api_secret`    |
| `api_secret` | `CICADA_API_SECRET`  | `X-Api-Secret`                         |
| `jwt`        | `CICADA_JWT`         | `Authorization`, alternative to a key  |

The credential is picked as a unit: the kind set in the provider block wins over the other kind
from the environment (a `CICADA_JWT` exported for another tool does not replace a configured
`api_key` / `api_secret`, nor `CICADA_API_KEY` a configured `jwt`). A key pair and a JWT from the
same place (both in the block, or both only in the environment) are refused at plan time.

Most resources require an **admin** user. The credentials are verified at plan time.
Provider and encryption-key reads redact connection config for non-admin users, so
managing (or even refreshing) those resources with a non-admin key produces
spurious diffs — use an admin key.

`cicada_user` needs more than admin for elevation. A **super-admin** key is required to
create a user with `admin` or `super_admin` set, to flip either flag on an existing user,
and for any update or delete of a user who is a super admin — Cicada answers 403 otherwise.
An admin key manages plain users fine: the provider sends `admin` / `super_admin` on an
update only when the value actually changes, so renaming or regrouping an admin user does
not need the elevated key.

`cicada_encryption_key`'s `app` flag needs a super-admin key to change (setting it moves every app secret onto
the key), and so does destroying the app key; the provider sends `app` only when it changes, so other updates of
the key work with an admin key.

`cicada_login_provider` and `cicada_trusted_issuer` always need a super-admin key: a login
provider can sign users up and make them admins, a trusted issuer hands out tokens. They send
the auth api's own management requests (`/auth/manage/...`), which take an api key for these
alone; with `jwt` auth they only work within the reauthentication window of a fresh login.

## Resources

| Resource                 | Notes                                                                                                                   |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------- |
| `cicada_filesystem`      | Destroying archives it; purging it (Archive page, or a second delete through the API) deletes every node on it.          |
| `cicada_node`            | A file or folder. `parent` is an inode number (`1` = root, or `cicada_node.dir.inode`). Destroying a folder is recursive. Changing `filesystem` or `kind` replaces the node. |
| `cicada_environment`     | A secret environment: the container secrets live in, holding the environment-wide `encryption_key`. Environments form a tree: `parent` (an `env_...` id; paths are refused at plan time) nests one under another, `name` is the leaf name (unique among siblings) and the computed `path` (`app/prod`) is how interpolation, the Vault API and the data source lookups address it. A child inherits its parent's secrets: interpolation (`cicada_node` with `environments`), mounts and the Vault API reading `app/prod` see `app`'s secrets beneath its own, while the `cicada_secret` data source looks a secret up only in the environment that holds it. Renaming or reparenting moves the whole subtree in place, but the descendants' `path` in state only follows on the next refresh (they are not part of the apply): reference child environments by `id` where the value matters within the apply, and record the new paths with `tofu apply -refresh-only` (or the next apply) afterwards. Destroying archives it; destroying again deletes it with its secrets and mappings. Both are refused (409) while children remain, so destroy the children first. |
| `cicada_secret`          | `data` is sensitive. Secrets are unique by `name` + `environment` (an `env_...` id) and encrypt under the environment's key. `environment_name` reports the environment's path. The data source's name + environment lookup is local to that environment (no inheritance). |
| `cicada_environment_env_file` | Bulk manage an environment's local secrets from a `.env` file (`env_file = file("${path.module}/.env")`, keep it gitignored). `#` comments directly above an entry are the secret's description. Only changed secrets are written (and audit-logged). `delete_unlisted = true` makes the file authoritative for the whole environment; leave it `false` next to `cicada_secret` resources. Destroying deletes (archives) the secrets named in the file. Only the environment's own secrets are in scope: it reads the environment `local_only`, so entries inherited from parent environments are never part of it. When replacing existing `cicada_secret` resources with it, drop them from state (`removed` block with `destroy = false`, or `terraform state rm`) rather than letting Terraform destroy them in the same apply. Import by environment id. |
| `cicada_secret_provider` | The connection to an external secret manager (`Vault` / OpenBao or `Barbican`): endpoint + credential. The credential is supplied as `credential` (stored encrypted on the Cicada database, write-only) or `token_path` (file on the Core host), exactly one of the two. Creating verifies the credential against the remote store. Only `kind` forces a replacement. |
| `cicada_secret_mapping`  | One resolution rule on a secret provider (`secret_provider`): which remote location (`mode` + `path`) serves the `environment` (an `env_...` id), at `position` in its fallback chain. Names are unique per environment only. Creating verifies against the remote store. Destroying deletes it permanently. |
| `cicada_filesystem_provider` | A git host (`endpoint`, without a trailing slash, + credential) filesystems sync their content from; filesystems name the repository with their own `filesystem_provider` + `repo` (+ `git_ref` / `subpath`). The credential is supplied as `credential` (stored encrypted, write-only) or `token_path` (file on the Core host), or omitted for public repositories. Changing the endpoint or the credential syncs every sourced filesystem during the apply; other updates do not. Only `kind` forces a replacement. Destroying archives it; sourced filesystems keep their last synced content until it is permanently deleted. |
| `cicada_policy`          | `groups` / `filesystems` / `environments` are sets (of ids). `all_filesystems` / `all_environments` grant every filesystem / environment (current and future) and bypass the corresponding set, which is kept. Grants flow up the environment tree: granting `app/prod` brings what it inherits from `app` along, granting `app` grants nothing below it. |
| `cicada_device`          | Register a device with known public keys (`public_keys`, at least one; any of them authenticates it). Use the device's own key pair, never an onboarding key's public key: every holder of that private key would authenticate as the device. Devices are normally onboarded via an onboarding key instead. A Periphery rotating its own key changes the list server side, so add `lifecycle { ignore_changes = [public_keys] }` for such devices. `cidr_whitelist` restricts the source ips its requests are accepted from (CIDR ranges / bare ips; empty allows all). `key_max_age_secs` expires each public key that long after it was added (`0`, the default, never expires; otherwise 3600 up to 3153600000): the Periphery rotates its key on its own once a third of the lifetime is left (so this also calls for `ignore_changes = [public_keys]`), and the lifetime counts from the later of the key's creation and the last change of this value, so a change never expires a key at once. |
| `cicada_key_provider`    | The connection to an external KMS (`OvhKms`, `Barbican` or `Vault` / OpenBao) `External` kind encryption keys live in: endpoint + one credential, supplied as `credential` (stored encrypted on the Cicada database under an `encryption_key` bootstrap key of any kind, write-only; a chain looping back to the provider is refused) or `token_path` / `certificate_path` (files on the Core host). `Vault` / `Barbican` creation verifies the credential. Only `kind` and `kms_id` force a replacement. Removing a credential part (`credential` / `certificate`) or a path from the config clears it in place, eg. an `OvhKms` provider dropping `token_path` for mTLS only. An update sends the `OvhKms` inline credential as exactly the configured parts, so a stored part the config leaves out is cleared, including one stored before an import. Cannot be destroyed while active keys live on it. |
| `cicada_encryption_key`  | `Memory`, `Disk`, `Database` or `External`. `External` keys live in the KMS of the `cicada_key_provider` set as `key_provider`, whose kind decides the store: `OvhKms` generates the key inside the KMS, wrapped by the service key `key_id`; `Barbican` stores it as a secret; `Vault` holds it in the KV secret at `path` (fixed at creation, never read back). `cipher` picks `XChaCha20Poly1305` (default) or `Aes256Gcm` for new data under the key. Only `name`, `default`, `app`, `cipher`, `key_provider` (same provider kind) and (`Disk` kind) `path` update in place. `app` makes it the app key, the one users' TOTP secrets and login providers' client secrets rest under: setting it moves every app secret onto the key, and a move failing part way keeps the flag, leaving the remainder counted by `unrotated_app_secrets` (the apply warns when a create leaves some behind, and fails when an update does). A re-apply does **not** finish the move: `app` only goes out when it changes, and the flag is already set. Finish it once the cause is fixed by setting the app key again from the key's page in the UI, or with `UpdateEncryptionKey` `{ id, app: true }`. `unrotated_app_secrets` is unknown in the plan of every update of the key, since Cicada changes the count on its own. Set it on at most one managed key. `Memory` keys must be initialized after each Core restart (a `Memory` app key leaves TOTP to recovery codes and stored login providers disabled until then). Always set `create_before_destroy` (see below). |
| `cicada_onboarding_key`  | `private_key` is returned once at creation and kept in state (sensitive). `expires` cannot be changed. `cidr_whitelist` restricts the source ips the key may onboard devices from (CIDR ranges / bare ips; empty allows all); onboarded devices inherit it unless they declare their own. `device_key_max_age_secs` is the `key_max_age_secs` onboarded devices get (`0`, the default, never expires); changing it leaves devices already onboarded as they are. |
| `cicada_user`            | Local user. `password` is only set at creation; changing it replaces the user. `admin` / `super_admin` need a super-admin key (see [Authentication](#authentication)). `cidr_whitelist` restricts the source ips the user's logins and API calls are accepted from (CIDR ranges / bare ips; empty allows all); the provider's own user cannot whitelist itself out (400). |
| `cicada_login_provider`  | An external login provider users log in with (`kind` = `Oidc`, `Github` or `Google`; only `kind` forces a replacement), `enabled` by default, with `registration_disabled` to stop sign ups. `client_secret` is write-only, stored encrypted under the app key (reported as the computed `encryption_key`, which follows the app key); dropping it from the config clears the stored secret. `slug` names the provider in its urls: derived from `name` at creation unless set, then kept across renames; `redirect_uri` is the callback to register at the provider. The OIDC attributes (`provider_url`, `groups_claim`, `allowed_groups`, `admin_groups`, ...) only apply to `Oidc`; `token_exchange_*` lets CLIs exchange the provider's tokens. `id` is the auth id, `record_id` the `loginprov_...` id the audit log and the encryption key requests use; import takes either. Needs a **super-admin** key. Destroying deletes the provider and every user's link to it. |
| `cicada_trusted_issuer`  | A token issuer trusted for [workload identity](https://mogh.tech/cicada/docs/setup/advanced#workload-identity): `issuer_url`, `keys_source` (`Discovery`, `JwksUri` or `Static` with `keys`), `audiences` (1 to 16), `max_token_age_secs` and up to 64 `rules` (name, at least one `claims` pattern, `groups`, `admin`, `token_ttl_secs`, `enabled`). Rules keep their identity, and their user, by `name` across updates, so renaming a rule replaces its user. `id` is the auth id, `record_id` the `issuer_...` id the audit log uses; import takes either. Needs a **super-admin** key. Destroying deletes the issuer and the users of its rules. |

All resources support `import` by id, eg. `tofu import cicada_filesystem.app fs_01m0...`.
Importing a `cicada_secret` / `cicada_node` never adopts the stored `data` (the provider only tracks a value it
wrote), so a config that sets `data` plans one write of that value after the import.
The same goes for the write-only fields the API never returns: `credential` (and `certificate` /
`certificate_key`) on the secret, filesystem and key providers, `client_secret` on login providers, `key` on
encryption keys, `password` on users and `private_key` on onboarding keys. After an import the first plan shows them as additions: the providers
re-send their credential in place, while `key`, `password` and `private_key` cannot change after creation, so
a config setting them schedules a replacement — leave them out of an imported resource's config to keep it.

Archiving: destroying an archivable resource (filesystem, node, environment, secret, providers, keys) archives it
in Cicada. A resource archived outside Terraform reads as gone, so the next plan recreates it; data sources
refuse archived records ("not found (archived)").

Only active records keep an encryption key from archiving, so destroying a whole configuration (eg. `tofu destroy`
of [examples/](examples/)) archives the key along with everything encrypted under it. The archived records still
reference the key: restoring one needs the key restored first (409), and purging the key needs them purged first.

## Data sources

`cicada_filesystem` (id / name), `cicada_node` (id, or filesystem + path, optionally `interpolated`
with `environments` by id or path), `cicada_secret` (id, or name + environment by id or path — local to that
environment, inherited secrets are not found), `cicada_secret_provider` (id / name), `cicada_secret_mapping`
(id, or name plus an optional `environment` by id or path), `cicada_filesystem_provider` (id / name),
`cicada_policy` (id / name), `cicada_device` (id; `agent` tells a Periphery from a `cicada_loader`
application), `cicada_key_provider` (id / name), `cicada_encryption_key` (id / name),
`cicada_onboarding_key` (id), `cicada_user` (id / username), `cicada_environment` (id / path / name — `name`
only finds a root environment),
`cicada_login_provider` (id / slug / name), `cicada_trusted_issuer` (id / name) and `cicada_environments`.
A name lookup matching several records (mapping names are unique per environment only, login provider and
trusted issuer names not at all) is an error naming them, never an arbitrary pick: narrow it (`environment`,
`slug`) or look the record up by `id`.

`cicada_node` with `interpolated = true` is a handy way to render a file with secrets filled in
and hand the result to another provider:

```hcl
data "cicada_node" "env" {
  filesystem   = cicada_filesystem.app.id
  path         = "/app.env"
  interpolated = true
  # By id or path. A child environment brings its ancestors' secrets
  # along beneath its own.
  environments = ["app/prod"]
}
```

## Rotating encryption keys

Cicada refuses to delete an encryption key while anything active (filesystems, nodes, secrets, or their
checkpoints) still references it, so a rotation must happen as: create new key → re-point every
reference → delete old key. Terraform's default ordering deletes first and fails; setting
`create_before_destroy` on the key resource produces the correct order:

```hcl
resource "cicada_encryption_key" "main" {
  name = "main-key-v2" # bump the name on rotation: names are unique and both keys briefly coexist
  kind = "Memory"
  lifecycle { create_before_destroy = true }
}
```

With that in place, rotating is one apply that replaces the key under a new `name`. A `name` change
alone renames the key in place, so pair it with the replacement:
`tofu apply -replace=cicada_encryption_key.main` works for every kind (a `Disk` key also needs a new
`path`, since it loads an existing key file), and for a `Database` / `External` key that sets `key`, a new
`key` forces it too (`Memory` keys refuse `key`). Swapping references to a new key resource works as well.
Terraform creates the new key, updates every `encryption_key` reference (Cicada re-encrypts the data
envelopes and the entity's checkpoints under the new key), then deletes the old key last. The replacement of
an `app = true` key takes the app flag and moves the app secrets onto itself as it is created. A move failing
part way there only warns (the new key's `unrotated_app_secrets` counts the rest), and the old key's delete is
then refused while it still holds some: finish the move from the key's page or with `UpdateEncryptionKey`
`app: true`, then apply again.

## Notes

- Fresh Cicada instances have no encryption key. Create a `cicada_encryption_key` first and reference it
  from filesystems / environments (or let Cicada pick the default key once one exists).
- File `data` is stored un-interpolated and is **not** marked sensitive, so diffs are readable. Wrap the
  value in `sensitive()` if a template itself is secret.
- Folders and files default `checkpointing` / `interpolation` to `Inherit` (from the filesystem).
- Since `${...}` is HCL interpolation, write `EnvVar` style placeholders as `$${SECRET}`.

## Development

Requires Go 1.27+ (see `go.mod`) and Terraform or OpenTofu.

```sh
cd terraform
go build -o ~/go/bin/terraform-provider-cicada .
```

Point the CLI at the local build with a `dev_overrides` block (no `init` needed):

```hcl
# ~/.terraformrc or ~/.tofurc
provider_installation {
  dev_overrides {
    "moghtech/cicada" = "/home/you/go/bin"
  }
  direct {}
}
```

Then run against a Cicada instance:

```sh
export CICADA_ADDRESS=http://localhost:9220
export CICADA_API_KEY=... CICADA_API_SECRET=...
cd examples && tofu apply
```

Unit tests: `go test ./...`.

### Publishing

The Terraform / OpenTofu registries require the provider in its own repository named
`terraform-provider-cicada` with signed release binaries (the
[terraform-provider-scaffolding](https://github.com/hashicorp/terraform-provider-scaffolding-framework)
GoReleaser + GitHub Actions setup works as-is). This directory is that module
(`github.com/moghtech/terraform-provider-cicada`); until it is published, use `dev_overrides` as above.
