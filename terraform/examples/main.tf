terraform {
  required_providers {
    cicada = { source = "moghtech/cicada" }
  }
}

# Configured through CICADA_ADDRESS / CICADA_API_KEY / CICADA_API_SECRET
provider "cicada" {}

# A fresh Cicada has no encryption key. Database keys are for development only;
# use a Memory key (initialized after each Core start) in production, or a
# Disk key (loaded from a file on the Core host) to keep the key off the database.
resource "cicada_encryption_key" "dev" {
  name = "tf-dev-key"
  kind = "Database"

  # Required for key rotation: create the replacement key and re-point
  # all references before the old key is deleted.
  lifecycle { create_before_destroy = true }
}

resource "cicada_filesystem" "app" {
  name           = "tf-app"
  interpolation  = "CurlyBrackets"
  encryption_key = cicada_encryption_key.dev.id
}

resource "cicada_node" "config" {
  filesystem = cicada_filesystem.app.id
  name       = "config"
}

resource "cicada_node" "env" {
  filesystem = cicada_filesystem.app.id
  parent     = cicada_node.config.inode
  name       = "app.env"
  kind       = "File"
  perm       = "0600"
  data       = "DB_PASSWORD={{DB_PASSWORD}}\n"
}

# The environment holds the environment-wide encryption key: every
# secret in it encrypts under that key.
resource "cicada_environment" "prod" {
  name           = "tf-prod"
  description    = "managed by tofu"
  encryption_key = cicada_encryption_key.dev.id
}

resource "cicada_secret" "db_password" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.prod.id
  description = "managed by tofu"
  data        = "hunter2"
}

# Bulk manage local secrets from a .env file — typically a
# gitignored file next to the configuration:
#   env_file = file("${path.module}/.env")
# Comment lines directly above an entry are its description. Only
# secrets whose value or description actually changed are written.
#
# Replacing existing cicada_secret resources with one of these: drop
# them from state instead of letting Terraform destroy them, or the
# destroys may land after the file is written and delete the secrets
# it just wrote.
#
#   removed {
#     from = cicada_secret.api_url
#     lifecycle { destroy = false }
#   }
resource "cicada_environment_env_file" "prod" {
  environment = cicada_environment.prod.id
  env_file    = <<-EOT
    API_URL=https://api.example.com

    # Signing key for session tokens
    SESSION_KEY="s3cr3t value"
  EOT
  # true makes the file authoritative: secrets missing from it are
  # deleted. Keep false alongside cicada_secret resources like
  # DB_PASSWORD above, which the file must not touch.
  delete_unlisted = false
}

# Resolve names from an external secret manager during interpolation.
# The provider is the connection (endpoint + credential); each
# cicada_secret_mapping picks a remote location (mode + path) and the
# environment it serves. Commented out because creating either
# verifies against the remote store, which must be reachable from
# Cicada Core.
# resource "cicada_secret_provider" "vault" {
#   name     = "tf-vault"
#   kind     = "Vault" # or OpenBao, identical API
#   endpoint = "http://127.0.0.1:8200"
#   # Exactly one of `credential` (stored encrypted on the Cicada
#   # database) / `token_path` (file on the Cicada Core host):
#   credential = var.vault_token
#   # token_path = "/var/lib/cicada/vault-token"
# }
#
# resource "cicada_secret_mapping" "vault_prod" {
#   name        = "tf-vault-prod"
#   environment = cicada_environment.prod.id
#   secret_provider = cicada_secret_provider.vault.id
#   mode        = "Map" # the KV secret at `path` holds every name
#   path        = "secret/cicada"
# }
#
# A Bitwarden / Vaultwarden Password Manager vault. The account's
# personal API key (Settings -> Security -> Keys) logs in; the vault
# is end-to-end encrypted, so the master password unlocks it.
# resource "cicada_secret_provider" "bitwarden" {
#   name          = "tf-bitwarden"
#   kind          = "Bitwarden" # or Vaultwarden, identical API
#   endpoint      = "https://vw.example.com" # or https://vault.bitwarden.com / .eu
#   credential_id = "user.00000000-0000-0000-0000-000000000000" # API key client_id
#   # Inline: the API key client_secret plus the master password
#   # (both stored encrypted on the Cicada database); or a
#   # `token_path` JSON file on the Cicada Core host holding both:
#   #   {"client_secret": "...", "password": "..."}
#   credential = var.bitwarden_client_secret
#   password   = var.bitwarden_master_password
#   # token_path = "/var/lib/cicada/bitwarden.json"
# }
#
# resource "cicada_secret_mapping" "bitwarden_prod" {
#   name            = "tf-bitwarden-prod"
#   environment     = cicada_environment.prod.id
#   secret_provider = cicada_secret_provider.bitwarden.id
#   mode            = "Path"        # an item per name ...
#   path            = "cicada/prod" # ... in this folder (or collection)
#   field           = "password"    # default; or username / totp / notes / uri / field:<name>
# }

# Keep the master key outside Cicada, in a Bitwarden / Vaultwarden
# vault. An `External` key lives in the KMS of its `key_provider`,
# whose kind (OvhKms / Barbican / Vault / Bitwarden) decides the
# store and what `path` means. The key provider is the connection;
# its credential is encrypted under a local Disk / Memory bootstrap
# key (never an External key). Commented out because creating the
# provider logs in and unlocks the vault, which must be reachable
# from Cicada Core.
# resource "cicada_encryption_key" "bootstrap" {
#   name = "tf-bootstrap"
#   kind = "Disk"
#   path = "/var/lib/cicada/bootstrap.key"
#   lifecycle { create_before_destroy = true }
# }
#
# resource "cicada_key_provider" "bitwarden" {
#   name           = "tf-bitwarden-kms"
#   kind           = "Bitwarden"
#   endpoint       = "https://vw.example.com"
#   credential_id  = "user.00000000-0000-0000-0000-000000000000"
#   credential     = var.bitwarden_client_secret
#   password       = var.bitwarden_master_password
#   encryption_key = cicada_encryption_key.bootstrap.id
# }
#
# resource "cicada_encryption_key" "bitwarden" {
#   name         = "tf-bitwarden-key"
#   kind         = "External"
#   key_provider = cicada_key_provider.bitwarden.id # a Bitwarden provider
#   # The login item holding the key: adopted when an item of this
#   # exact name (or `id:<uuid>`) exists, created in the personal
#   # vault otherwise. Only the item id is stored, so renaming the
#   # item in Bitwarden is safe; changing `path` here replaces the key.
#   path = "cicada-master-key"
#   lifecycle { create_before_destroy = true }
# }

# Sync filesystems from git. The provider is the git host (base
# URL + credential); each filesystem names its repository with
# `filesystem_provider` + `repo`. Commented out because setting a
# source verifies the repository is reachable from Cicada Core,
# then runs the first sync.
# resource "cicada_filesystem_provider" "github" {
#   name     = "tf-github"
#   endpoint = "https://github.com"
#   # At most one of `credential` (stored encrypted on the Cicada
#   # database) / `token_path` (file on the Cicada Core host);
#   # omit both for public repositories:
#   credential = var.github_token
#   # token_path = "/var/lib/cicada/github-token"
# }
#
# resource "cicada_filesystem" "synced" {
#   name = "tf-synced"
#   # Materializes one repo subfolder into the filesystem. While
#   # sourced, the filesystem's files change through commits, not
#   # the API.
#   filesystem_provider = cicada_filesystem_provider.github.id
#   repo            = "org/configs"
#   git_ref         = "main"     # optional, defaults to the remote HEAD
#   subpath         = "apps/web" # optional, defaults to the repo root
# }

resource "cicada_policy" "app_readers" {
  name         = "tf-app-readers"
  groups       = ["app-servers"]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_secret.db_password.environment]
}

resource "cicada_onboarding_key" "app" {
  name   = "tf-app-onboarding"
  groups = ["app-servers"]
}

resource "cicada_device" "manual" {
  name       = "tf-manual-device"
  public_key = cicada_onboarding_key.app.public_key
  groups     = ["app-servers"]
}

resource "cicada_user" "deployer" {
  username = "tf-deployer"
  password = "deployerpass123"
  groups   = ["deployers"]
}

data "cicada_filesystem" "by_name" {
  name       = cicada_filesystem.app.name
  depends_on = [cicada_filesystem.app]
}

data "cicada_node" "env_interpolated" {
  filesystem   = cicada_filesystem.app.id
  path         = "/config/app.env"
  interpolated = true
  environments = [cicada_environment.prod.name]
  depends_on   = [cicada_node.env, cicada_secret.db_password]
}

data "cicada_secret" "by_name" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.prod.id # id or name both work
  depends_on  = [cicada_secret.db_password]
}

data "cicada_policy" "by_name" {
  name       = cicada_policy.app_readers.name
  depends_on = [cicada_policy.app_readers]
}

data "cicada_user" "by_name" {
  username   = cicada_user.deployer.username
  depends_on = [cicada_user.deployer]
}

data "cicada_encryption_key" "by_name" {
  name       = cicada_encryption_key.dev.name
  depends_on = [cicada_encryption_key.dev]
}

data "cicada_device" "manual" { id = cicada_device.manual.id }
data "cicada_onboarding_key" "app" { id = cicada_onboarding_key.app.id }
data "cicada_environments" "all" { depends_on = [cicada_environment.prod] }

output "interpolated_env" {
  value     = data.cicada_node.env_interpolated.data
  sensitive = true
}
output "fs_lookup" { value = data.cicada_filesystem.by_name.id }
output "env_inode" { value = cicada_node.env.inode }
output "environments" { value = data.cicada_environments.all.environments[*].name }
output "policy_groups" { value = data.cicada_policy.by_name.groups }
output "policy_filesystem_names" { value = data.cicada_policy.by_name.filesystem_names }
output "user_admin" { value = data.cicada_user.by_name.admin }
output "enckey_init" { value = data.cicada_encryption_key.by_name.initialized }
output "device_connected" { value = data.cicada_device.manual.connected }
