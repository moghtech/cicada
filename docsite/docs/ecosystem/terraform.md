# Terraform Provider

The Cicada Terraform/OpenTofu provider manages your Cicada resources as code — filesystems, files, secret environments and secrets, environment env files, secret providers and mappings, policies, devices, encryption keys, key providers, onboarding keys, and users. It lives in the [`terraform/` directory of the repo](https://github.com/moghtech/cicada/tree/main/terraform).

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

resource "cicada_environment" "prod" {
  name = "prod"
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

With that applied, any machine started with the onboarding key comes up in the `app-servers` group, is granted the `app` filesystem and `prod` secrets by policy, and can mount fully-resolved config — infrastructure-as-code end to end.

The provider authenticates with an API key pair or JWT (most resources require an admin user), and matching **data sources** exist for every resource except `cicada_environment_env_file` — including `cicada_node` looked up by filesystem + path with optional interpolation, and `cicada_environments` to enumerate secret environments.

A few things to know:

- All resources support `import` by id (e.g. `tofu import cicada_filesystem.app fs_01m0...`).
- `cicada_policy` takes `filesystems` / `environments` as sets of ids, or `all_filesystems = true` / `all_environments = true` to grant every filesystem / environment (current and future) while keeping the sets for when the toggle is switched back off.
- `cicada_onboarding_key.private_key` is returned only at creation and kept (sensitive) in state; `expires` cannot be changed after creation.
- `cicada_encryption_key` can only update its name, `default`, `cipher` (`XChaCha20Poly1305` or `Aes256Gcm`, see [Ciphers](../encryption.md#ciphers)), a `Disk` key's `path`, and (for remote kinds) `key_provider` in place — `kind`, `key`, and `key_id` force a replacement — and Core refuses to delete a key still referenced by data — use `create_before_destroy` when rotating. Remote kinds are created on a `cicada_key_provider` of the matching kind, which holds the KMS connection and credential and cannot be destroyed while keys live on it.
- `cicada_filesystem_provider` is the git host (base URL + token); a `cicada_filesystem` points at it with `filesystem_provider` and names its repository with `repo` (plus optional `git_ref` and `subpath`) for git-backed sync. Destroying a provider archives it, and the sources pointing at it keep those filesystems locked until it is permanently deleted from the Archive page.
- In `EnvVar` interpolation mode, write placeholders as `$${SECRET}` in HCL, since Terraform claims the `${...}` syntax for itself.

A full worked example covering every resource and data source is in [`terraform/examples/main.tf`](https://github.com/moghtech/cicada/blob/main/terraform/examples/main.tf).
