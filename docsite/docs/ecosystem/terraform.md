# Terraform Provider

The Cicada Terraform/OpenTofu provider manages Cicada resources as code, covering filesystems, files, environments and secrets, env files, secret providers and mappings, policies, devices, encryption keys, key providers, onboarding keys, users, login providers and trusted issuers. It lives in the [`terraform/` directory of the repo](https://github.com/moghtech/cicada/tree/main/terraform).

```hcl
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

output "onboarding_key" {
  value     = cicada_onboarding_key.app_servers.private_key
  sensitive = true
}
```

With that applied, any machine started with the onboarding key comes up in the `app-servers` group, is granted the `app` filesystem and `prod` secrets by policy, and mounts fully-resolved config.

The provider authenticates with an API key pair or JWT (most resources need an admin user), and **data sources** exist for every resource except `cicada_environment_env_file`, including `cicada_node` by filesystem + path with optional interpolation and `cicada_environments` to enumerate environments.

A few things are worth knowing.

- All resources support `import` by id (e.g. `tofu import cicada_filesystem.app fs_01m0...`).
- `cicada_policy` takes `filesystems` / `environments` as sets of ids, or `all_filesystems` / `all_environments` to grant every one, current and future, while keeping the sets for when the toggle goes back off. The data source also exposes `filesystem_names` / `environment_names`, resolved on every read so they follow renames.
- Environments form a tree. `cicada_environment.parent` (the parent's `id`) nests one under another; `name` is the leaf name, unique among siblings, and the computed `path` (`app/prod`) is how everything else addresses it: `cicada_node.environments`, the `cicada_secret` data source's `environment` and the `cicada_environment` data source's `path` lookup (`name` alone only finds a root). A child inherits its parent's secrets: a data source reading `app/prod` sees `app`'s secrets beneath it. Renaming or reparenting moves the whole subtree in place, `cicada_environment_env_file` only ever manages the environment's own secrets (never inherited ones), and Core refuses (409) to destroy an environment that still has children.
- `cicada_user` is the one resource an admin key is not always enough for. Creating a user with `admin` or `super_admin` set, flipping either flag, and any update or delete of a **super admin** need a super-admin key (403 otherwise). Plain users are fine with an admin key, and the provider sends those flags only when they change, so renaming or regrouping an admin user does not need the elevated key.
- `cidr_whitelist` (on `cicada_user`, `cicada_device` and `cicada_onboarding_key`) is validated at plan time, so each entry must be a CIDR range (`10.0.0.0/8`) or a bare ip (`10.0.0.1`), with no surrounding whitespace. See [Source IP whitelists](../access-control.md#source-ip-whitelists).
- `cicada_device.public_keys` is the device's full key list (at least one). A Periphery that [rotates its own key](../setup/connect-devices.mdx#key-rotation), on its interval or because of `key_max_age_secs`, changes the list on the server, so give such a device `lifecycle { ignore_changes = [public_keys] }`, or leave rotation off for Terraform-keyed devices.
- `cicada_device.key_max_age_secs` and `cicada_onboarding_key.device_key_max_age_secs` set [key expiry](../setup/connect-devices.mdx#key-expiry) and are validated at plan time (`0` for never, otherwise 3600 up to 100 years). [Recovery keys](../setup/connect-devices.mdx#recovery-keys) have no resource. They are single-use credentials that would otherwise sit in state, so create them on the device page.
- `cicada_onboarding_key.private_key` is returned only at creation and kept (sensitive) in state, and `expires` cannot be changed after creation.
- `cicada_encryption_key` updates only its name, `default`, `cipher` (`XChaCha20Poly1305` or `Aes256Gcm`, see [Ciphers](../encryption.md#ciphers)), a `Disk` key's `path`, and for `External` keys `key_provider`. `kind`, `key`, `key_id`, and an `External` key's `path` force a replacement, and Core refuses to delete a key still referenced by data, so use `create_before_destroy` when rotating. `External` keys live on a `cicada_key_provider`, whose kind decides which KMS holds them and which cannot be destroyed while keys remain on it.
- `cicada_filesystem_provider` is the git host (base URL + token), and a `cicada_filesystem` points at it with `filesystem_provider`, naming its repository with `repo` plus optional `git_ref` and `subpath`. Destroying a provider archives it, and the sources keep those filesystems locked until it is permanently deleted from the Archive page.
- `cicada_login_provider` and `cicada_trusted_issuer` manage the [stored login providers](../setup/advanced.mdx#stored-login-providers) and [trusted issuers](../setup/advanced.mdx#workload-identity), and always need a super-admin key. They send the auth API's own management requests (`/auth/manage/CreateExternalLoginProvider` ... `DeleteTrustedIssuer`), which take a super admin's API key for these alone (see [the API docs](./api.md#other-requests-worth-knowing)); with `jwt` auth they only work within the reauthentication window of a fresh login. A provider's `client_secret` is write-only and stored under `encryption_key`; its `slug` and `redirect_uri` are what to register at the provider. An issuer's rules keep their identity, and their user, by `name` across updates, so renaming a rule replaces its user.
- In `EnvVar` interpolation mode, write placeholders as `$${SECRET}` in HCL, since Terraform claims the `${...}` syntax for itself.

A full worked example covering every resource and data source is in [`terraform/examples/main.tf`](https://github.com/moghtech/cicada/blob/main/terraform/examples/main.tf).
