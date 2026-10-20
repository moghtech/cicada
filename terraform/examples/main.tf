terraform {
  required_providers {
    cicada = { source = "moghtech/cicada" }
  }
}

# Configured through CICADA_ADDRESS plus CICADA_SIGNING_KEY (a signing key's private key, an Ed25519 key:
# requests are signed for the host of the address, which Core has to have as its `host` or in its `extra_hosts`),
# or with CICADA_API_KEY / CICADA_API_SECRET.
provider "cicada" {}

# New installs come with the Disk key "Local" (default + app key), unless Core
# skips it (`skip_first_key_creation`); this example brings its own.
# Database keys are for development only. In production use a Disk key
# (loaded from a file on the Core host, keeping the key off the database) or
# a Memory key, held in Core's memory only and initialized with its material
# after each Core start. Setting a Disk key's `path` needs a super-admin key,
# like every attribute naming a file on the Core host (`token_path`, ...).
# A Memory key is created with its material as `key` (the plan refuses one
# without: Terraform does not keep a generated one), eg. from the random
# provider, converted to base64url:
#
#   resource "random_bytes" "main" {
#     length = 32
#   }
#
#   resource "cicada_encryption_key" "main" {
#     name = "tf-main-key"
#     kind = "Memory"
#     key  = replace(replace(random_bytes.main.base64, "+", "-"), "/", "_")
#     lifecycle { create_before_destroy = true }
#   }
#
# `tofu destroy` archives everything encrypted under the key, then the
# key itself. The archived records keep referencing it: restore the key
# before any of them, and purge them before purging the key.
resource "cicada_encryption_key" "dev" {
  name = "tf-dev-key"
  kind = "Database"
  # The app key: users' TOTP secrets and login providers' client
  # secrets rest under it. Changing it needs a super-admin key.
  app = true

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

# Bulk manage a folder's files, replacing one cicada_node per file
# (cicada_filesystem_folder.site below feeds the same resource from
# a local folder instead of inline strings). Parent folders are
# created along the way, and only files whose contents / permission
# / interpolation mode changed are written. Like the env file
# below: when replacing existing cicada_node resources with one of
# these, drop them from state instead of letting Terraform destroy
# them.
resource "cicada_filesystem_folder" "bundle" {
  filesystem = cicada_filesystem.app.id
  # The target folder (default: the filesystem root), created when
  # missing. Kept clear of cicada_node.config above: a folder is
  # either declared here or built from cicada_node resources.
  path = "bundle"
  files = {
    "web/nginx.conf"      = "worker_processes 1;\n"
    "web/certs/renew.sh"  = "#!/bin/sh\necho renew\n"
    "web/env/service.env" = "DB_PASSWORD={{DB_PASSWORD}}\n"
  }
  permissions   = { "web/certs/renew.sh" = "0755" }
  interpolation = { "web/nginx.conf" = "Disabled" }
  # true makes the declaration authoritative for the folder: nodes
  # missing from `files` are deleted (the topmost node archived,
  # subtree along).
  delete_unlisted = true
}

# The dynamic files spec: mirror a local folder (examples/site)
# into the filesystem. fileset() lists every file under it, file()
# reads each one, so adding, editing or deleting local files shows
# up in the next plan — the file contents live in the Terraform
# state either way. Per-path settings still come from the maps:
# Terraform cannot read file modes from disk.
resource "cicada_filesystem_folder" "site" {
  filesystem = cicada_filesystem.app.id
  path       = "site"
  files = {
    for f in fileset("${path.module}/site", "**") :
    f => file("${path.module}/site/${f}")
  }
  permissions = { "deploy.sh" = "0755" }
  # The local folder is the source of truth for `site`: anything
  # else found in it is deleted on apply.
  delete_unlisted = true
}

# Environments form a tree, addressed by path (`tf-app/tf-prod`). A
# child inherits its ancestors' secrets beneath its own: interpolation,
# mounts and the Vault API reading `tf-app/tf-prod` see `tf-app`'s
# secrets too, so the shared ones live in the parent and the child
# holds only what differs. (The cicada_secret data source looks a
# secret up only in the environment that holds it.)
resource "cicada_environment" "app" {
  name        = "tf-app"
  description = "managed by tofu"
}

# The environment holds the environment-wide encryption key: every
# secret in it encrypts under that key. `parent` takes the parent's
# id (not a path); `name` is the leaf, unique among siblings.
# Renaming or reparenting moves the whole subtree in place, but the
# descendants' `path` in state only follows on the next refresh:
# reference environments by `id` where it matters within the apply.
resource "cicada_environment" "prod" {
  name           = "tf-prod"
  parent         = cicada_environment.app.id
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
#   # database) / `token_path` (file on the Cicada Core host, needs
#   # a super-admin key):
#   credential = var.vault_token
#   # token_path = "/var/lib/cicada/vault-token"
#   # Terraform 1.11+: keep the token out of the state with the
#   # write-only twin, sent when its version changes:
#   # credential_wo         = var.vault_token
#   # credential_wo_version = 1
#   # A namespaced Vault (HCP Vault Dedicated: "admin"), a KV v2 mount
#   # at a nested path (mapping paths are then locations under it),
#   # an AppRole auth method mounted elsewhere (with credential_id):
#   # namespace  = "admin"
#   # kv_mount   = "teams/a"
#   # auth_mount = "auth/team-approle"
# }
#
# A Core running on Kubernetes can log in with its workload identity
# instead of a credential: `jwt_path` names the projected service
# account token the platform issues and rotates, and the provider logs
# in with it through Vault's JWT / Kubernetes auth method as `role`
# (`auth_mount` picks the method's mount, `auth/kubernetes` by default).
# No credential, no `credential_id`; setting `jwt_path` needs a
# super-admin key, like every attribute naming a file on the Core host.
# resource "cicada_secret_provider" "vault_workload" {
#   name       = "tf-vault-workload"
#   kind       = "Vault"
#   endpoint   = "http://vault.vault.svc:8200"
#   jwt_path   = "/var/run/secrets/kubernetes.io/serviceaccount/token"
#   role       = "cicada"
#   auth_mount = "auth/kubernetes"
# }
#
# resource "cicada_secret_mapping" "vault_prod" {
#   name        = "tf-vault-prod"
#   environment = cicada_environment.prod.id
#   secret_provider = cicada_secret_provider.vault.id
#   mode        = "Map" # the KV secret at `path` holds every name
#   path        = "secret/cicada"
# }

# OpenStack Key Manager (Barbican) serves secrets too: a Keystone
# application credential authenticates at `auth_endpoint`, and a
# mapping reads one secret's payload as the map (a JSON object or
# KEY=VALUE lines), or in Path mode one secret per name under a name
# prefix. Commented out because creating either verifies against the
# Key Manager, which must be reachable from Cicada Core.
# resource "cicada_secret_provider" "barbican" {
#   name          = "tf-openstack"
#   kind          = "Barbican"
#   endpoint      = "https://keymanager.example.com:9311" # Key Manager
#   auth_endpoint = "https://keystone.example.com:5000"   # Keystone
#   credential_id = var.openstack_app_credential_id       # application credential id (UUID)
#   credential    = var.openstack_app_credential_secret   # or token_path (super-admin key)
#   # Or Keystone's federated login with a workload identity, in place
#   # of the application credential (no credential_id):
#   # jwt_path       = "/var/run/secrets/kubernetes.io/serviceaccount/token"
#   # federation_idp = "kubernetes"                  # the identity provider registered in Keystone
#   # project_id     = var.openstack_project_id      # the project the token is scoped to
#   # federation_protocol = "openid"                 # the default
# }
#
# resource "cicada_secret_mapping" "barbican_prod" {
#   name            = "tf-barbican-prod"
#   environment     = cicada_environment.prod.id
#   secret_provider = cicada_secret_provider.barbican.id
#   mode            = "Map" # the payload of the secret named `path` holds every name
#   path            = "app-prod-env"
#   # Path mode instead: `path` is an optional name prefix, and
#   # [[DB_PASSWORD]] reads the secret named "app/prod/DB_PASSWORD".
#   # mode = "Path"
#   # path = "app/prod/"
# }

# Another Cicada Core serves secrets too: a Cicada mapping serves one
# remote environment, with everything the remote resolves for it
# (inherited, own and mapped secrets). The provider authenticates as a
# dedicated non-admin user of the remote, granted read on exactly the
# sourced environments: with an api key of that user (`credential_id`
# = the key, the credential = its secret), or, without
# `credential_id`, with the private key of one of its signing keys.
# Both are created on the user's profile page on the remote. Commented
# out because creating either verifies against the remote Core.
# resource "cicada_secret_provider" "upstream" {
#   name          = "tf-upstream"
#   kind          = "Cicada"
#   endpoint      = "https://cicada.upstream.example.com"
#   credential_id = var.upstream_api_key    # K_..._K
#   credential    = var.upstream_api_secret # S_..._S
# }
#
# Or with a workload identity: the remote exchanges the platform's
# token (a projected Kubernetes service account token) at its
# `/auth/token`, where a trusted issuer rule (cicada_trusted_issuer on
# the remote) names the workload user. No credential, no
# `credential_id`; setting `jwt_path` needs a super-admin key.
# resource "cicada_secret_provider" "upstream_workload" {
#   name     = "tf-upstream-workload"
#   kind     = "Cicada"
#   endpoint = "https://cicada.upstream.example.com"
#   jwt_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
# }
#
# resource "cicada_secret_mapping" "upstream_prod" {
#   name            = "tf-upstream-prod"
#   environment     = cicada_environment.prod.id
#   secret_provider = cicada_secret_provider.upstream.id
#   mode            = "Map"      # the only mode for Cicada
#   path            = "app/prod" # the remote environment, by id (env_...) or path
# }

# Keep the master key outside Cicada, in an external KMS. An
# `External` key lives in the KMS of its `key_provider`, whose kind
# (OvhKms / Barbican / Vault / Cicada) decides the store and what
# `path` / `key_id` mean. The key provider is the connection; its credential is
# encrypted under a bootstrap key of any kind (an External one
# chains the provider behind that key's own provider; a chain
# leading back to this provider is refused). Commented out because
# creating the provider verifies the credential against the KMS,
# which must be reachable from Cicada Core.
# resource "cicada_encryption_key" "bootstrap" {
#   name = "tf-bootstrap"
#   kind = "Disk"
#   path = "/var/lib/cicada/bootstrap.key" # needs a super-admin key
#   lifecycle { create_before_destroy = true }
# }
#
# resource "cicada_key_provider" "vault" {
#   name           = "tf-vault-kms"
#   kind           = "Vault" # or OpenBao, identical API
#   endpoint       = "http://127.0.0.1:8200"
#   credential     = var.vault_token
#   encryption_key = cicada_encryption_key.bootstrap.id
#   # A KV v2 mount at a nested path: each key's `path` is then the
#   # location under it. Changing `kv_mount` or `namespace` later
#   # relocates every key on the provider (stored paths are not
#   # rewritten, the plan warns): move the secrets in Vault first.
#   # kv_mount = "teams/a"
# }
#
# resource "cicada_encryption_key" "vault" {
#   name = "tf-vault-key"
#   # `key_provider` implies kind = "External" (fine to set explicitly).
#   key_provider = cicada_key_provider.vault.id # a Vault provider
#   # The KV v2 location holding the key: loaded when a secret with a
#   # `key` field already exists there, written otherwise. Fixed at
#   # creation and never read back; changing `path` replaces the key.
#   path = "secret/cicada/master-key"
#   lifecycle { create_before_destroy = true }
# }

# OVH KMS: the master key is generated inside the KMS and returned
# wrapped by a service key (`key_id`), so only the wrapped blob is
# stored here. The credential is a bearer token, an mTLS access
# certificate with its private key, or a service account's client
# secret. Commented out for the same reason.
# resource "cicada_key_provider" "ovh" {
#   name     = "tf-ovh-kms"
#   kind     = "OvhKms"
#   endpoint = "https://eu-west-rbx.okms.ovh.net" # regional KMS REST endpoint
#   kms_id   = var.okms_domain_id                 # okms domain id (UUID), fixed at creation
#   # Either a bearer token ...
#   credential = var.okms_token
#   # ... or the access certificate and its private key (PEM):
#   # certificate     = file("${path.module}/kms-access.crt")
#   # certificate_key = file("${path.module}/kms-access.key")
#   # ... or a service account: `credential_id` is its OAuth2 client
#   # id and `credential` its client secret, which Core exchanges for
#   # hourly access tokens at the region's token endpoint
#   # (`auth_endpoint`, https://www.ovh.com/auth/oauth2/token unless
#   # set; no certificate alongside):
#   # credential_id = var.okms_client_id
#   # credential    = var.okms_client_secret
#   # auth_endpoint = "https://ca.ovh.com/auth/oauth2/token"
#   # As files on the Core host (super-admin key): token_path, or
#   # certificate_path with certificate_key_path.
#   encryption_key = cicada_encryption_key.bootstrap.id
# }
#
# resource "cicada_encryption_key" "ovh" {
#   name         = "tf-ovh-key"
#   key_provider = cicada_key_provider.ovh.id
#   # The service key (UUID) wrapping the master key: symmetric, with
#   # wrapKey / unwrapKey enabled. No `path`, and no `key`: the key is
#   # born inside the KMS (move existing data with rotation instead).
#   key_id = var.okms_service_key_id
#   lifecycle { create_before_destroy = true }
# }

# OpenStack Key Manager (Barbican): the master key is stored as a
# secret under the key's name, and only its ref is kept here.
# resource "cicada_key_provider" "barbican" {
#   name           = "tf-openstack-kms"
#   kind           = "Barbican"
#   endpoint       = "https://keymanager.example.com:9311" # Key Manager
#   auth_endpoint  = "https://keystone.example.com:5000"   # Keystone
#   credential_id  = var.openstack_app_credential_id       # application credential id (UUID)
#   credential     = var.openstack_app_credential_secret   # or token_path (super-admin key)
#   encryption_key = cicada_encryption_key.bootstrap.id
# }
#
# resource "cicada_encryption_key" "barbican" {
#   name         = "tf-barbican-key"
#   key_provider = cicada_key_provider.barbican.id # nothing to name: no `path` / `key_id`
#   # key = ... # optional: a pre-existing key is stored as is
#   lifecycle { create_before_destroy = true }
# }

# Or let another Cicada Core act as the KMS. On the REMOTE Core,
# flag a key for the WrapKey / UnwrapKey api with `kms = true`
# (super-admin key to change; any number of keys can hold it, and it
# survives the archive — any enabled remote user may call the api
# naming it, so flag a dedicated key):
# resource "cicada_encryption_key" "kek" {
#   name = "tf-kek"
#   kind = "Database"
#   kms  = true
#   lifecycle { create_before_destroy = true }
# }
#
# Then on THIS Core, a `Cicada` key provider connects to the remote
# as one of its users (api key + secret, or a signing key's private
# key without `credential_id`, like a `Cicada` secret provider), and
# `External` keys are wrapped under the remote key named by `key_id`:
# resource "cicada_key_provider" "upstream" {
#   name           = "tf-upstream-kms"
#   kind           = "Cicada"
#   endpoint       = "https://cicada-upstream.example.com"
#   credential_id  = var.upstream_api_key    # K_..._K; omit for signing key auth
#   credential     = var.upstream_api_secret # S_..._S, or the signing key's private key
#   encryption_key = cicada_encryption_key.bootstrap.id
#   # Or a workload identity in place of the credential and the
#   # bootstrap key (super-admin key; a trusted issuer rule on the
#   # remote names the workload user), as for a Cicada secret provider:
#   # jwt_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
# }
#
# resource "cicada_encryption_key" "wrapped" {
#   name         = "tf-wrapped-key"
#   kind         = "External"
#   key_provider = cicada_key_provider.upstream.id
#   # The remote encryption key (id or name) holding `kms = true`
#   # there; only the wrapped blob is stored on this Core (no `path`).
#   key_id = "tf-kek"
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
#   # database) / `token_path` (file on the Cicada Core host, needs
#   # a super-admin key); omit both for public repositories:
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

# Mirror a filesystem of another Cicada Core (https recommended:
# `http://` is accepted with a plan warning, the file contents and, in
# api key mode, the api secret then travel unencrypted). This
# provider signs its requests with a signing key generated on the Core
# host, so the private key never leaves it:
#   openssl genpkey -algorithm ed25519 -out /etc/cicada/upstream.key
#   openssl pkey -in /etc/cicada/upstream.key -pubout
# registering the public key on the remote user's profile (Signing
# Keys). The requests are signed for the host of `endpoint`, which the
# remote has to have as its `host` or in its `extra_hosts`. An api key
# works too: `credential_id` = the key, the credential = its secret.
# resource "cicada_filesystem_provider" "upstream" {
#   name       = "tf-upstream"
#   kind       = "Cicada"
#   endpoint   = "https://cicada.upstream.example.com"
#   token_path = "/etc/cicada/upstream.key" # needs a super-admin key
#   # Or a workload identity in place of the credential: the remote
#   # exchanges the platform's token at its `/auth/token`, where a
#   # trusted issuer rule names the workload user (super-admin key too):
#   # jwt_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
# }
#
# resource "cicada_filesystem" "mirror" {
#   name                = "tf-mirror"
#   filesystem_provider = cicada_filesystem_provider.upstream.id
#   repo                = "fs_..." # the remote filesystem, by id (recommended) or name
#   subpath             = "web"    # optional, defaults to the remote root
#   # Optional: the remote renders the files against these of its
#   # environments (in order, later wins). The rendered files hold the
#   # resolved secrets, readable by anyone who can read this
#   # filesystem. Omitted, the raw templates sync and interpolate here.
#   # source_environments = ["app/prod"]
# }

# The environment grant lets app-servers read the secrets' values
# (secret reads, env file exports, the Vault API), not only have them
# interpolated; secret_write would add create / update / delete.
resource "cicada_policy" "app_readers" {
  name         = "tf-app-readers"
  groups       = ["app-servers"]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_secret.db_password.environment]
  # encryption_keys = [cicada_encryption_key.dev.id] # the WrapKey / UnwrapKey api, once the key holds `kms`
}

resource "cicada_onboarding_key" "app" {
  name   = "tf-app-onboarding"
  groups = ["app-servers"]
  # Onboarded devices' keys expire after 90 days (their Periphery
  # rotates at 60).
  device_key_max_age_secs = 90 * 24 * 60 * 60
}

# The device's own key pair: generate it on the device, eg.
#   openssl genpkey -algorithm ed25519 -out device.key
#   openssl pkey -in device.key -pubout   # the base64 line is the key
# Never an onboarding key's public key: every holder of that private
# key (each onboarding Periphery) would authenticate as the device.
variable "manual_device_public_key" {
  description = "Base64 SPKI public key of the manual device's own Ed25519 key pair."
  type        = string
  # A throwaway key whose private half was discarded: nothing can
  # authenticate with it.
  default = "MCowBQYDK2VwAyEAguc/Q4Sb3wR0JOhnLUH/b2HzO4FcCJ4Q5Ewv2meJyN4="
}

resource "cicada_device" "manual" {
  name             = "tf-manual-device"
  public_keys      = [var.manual_device_public_key]
  groups           = ["app-servers"]
  key_max_age_secs = 30 * 24 * 60 * 60
  # A Periphery rotating its key changes the list on the server.
  lifecycle {
    ignore_changes = [public_keys]
  }
}

resource "cicada_user" "deployer" {
  username = "tf-deployer"
  password = "deployerpass123"
  groups   = ["deployers"]
}

# Login providers and trusted issuers need a super-admin key.
resource "cicada_login_provider" "sso" {
  name          = "tf-company-sso"
  kind          = "Oidc"
  provider_url  = "https://sso.example.com/realms/main"
  client_id     = "cicada"
  client_secret = "sso-client-secret"
  groups_claim  = "groups"
  admin_groups  = ["cicada-admins"]
  # A CLI holding a user's token from this provider swaps it for
  # a Cicada token at POST /auth/token.
  token_exchange_enabled   = true
  token_exchange_audiences = ["cicada-cli"]
  # The client secret is sealed under the app key.
  depends_on = [cicada_encryption_key.dev]
}

resource "cicada_trusted_issuer" "github_actions" {
  name       = "tf-github-actions"
  issuer_url = "https://token.actions.githubusercontent.com"
  audiences  = ["https://cicada.example.com"]
  rules = [{
    name = "deploy"
    claims = [
      { claim = "repository", pattern = "org/app" },
      { claim = "ref", pattern = "refs/heads/main" },
    ]
    groups         = ["deployers"]
    token_ttl_secs = 900
  }]
}

# The Mogh supporter key, which shows the supporter badge in the UI, and
# how the badge of an organization's or sponsor's key looks. Both need a
# super-admin key. Left out: setting the key takes one Mogh handed out.
# resource "cicada_supporter_key" "mogh" {
#   key_wo         = var.supporter_key
#   key_wo_version = 1
# }
#
# resource "cicada_supporter_branding" "acme" {
#   icon         = "data:image/png;base64,${filebase64("${path.module}/logo.png")}"
#   icon_height  = 32
#   link         = "https://acme.example"
#   replace_home = true
#   # Core takes a branding only while an organization's or sponsor's
#   # key is in use and verifies.
#   depends_on = [cicada_supporter_key.mogh]
# }

data "cicada_filesystem" "by_name" {
  name       = cicada_filesystem.app.name
  depends_on = [cicada_filesystem.app]
}

data "cicada_node" "env_interpolated" {
  filesystem   = cicada_filesystem.app.id
  path         = "/config/app.env"
  interpolated = true
  # By id or path. The child's read layers tf-app's secrets beneath
  # its own. The id stays valid across a rename / reparent within the
  # same apply, which a path read from state would not.
  environments = [cicada_environment.prod.id]
  depends_on   = [cicada_node.env, cicada_secret.db_password]
}

# The environment that holds the secret, by id or path: the lookup is
# local, a secret tf-prod only inherits from tf-app is not found here.
data "cicada_secret" "by_name" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.prod.id
  depends_on  = [cicada_secret.db_password]
}

# By path; `name` alone only finds a root environment. The path comes
# from state, so after a rename of tf-app it follows on the next refresh.
data "cicada_environment" "by_path" {
  path = cicada_environment.prod.path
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

data "cicada_login_provider" "sso" { id = cicada_login_provider.sso.id }
data "cicada_trusted_issuer" "github_actions" {
  name       = cicada_trusted_issuer.github_actions.name
  depends_on = [cicada_trusted_issuer.github_actions]
}
data "cicada_device" "manual" { id = cicada_device.manual.id }
# One of each per Core: no arguments. The key's needs a super-admin key.
data "cicada_supporter_key" "current" {}
data "cicada_supporter_branding" "current" {}
data "cicada_onboarding_key" "app" { id = cicada_onboarding_key.app.id }
data "cicada_environments" "all" { depends_on = [cicada_environment.prod] }

output "interpolated_env" {
  value     = data.cicada_node.env_interpolated.data
  sensitive = true
}
output "fs_lookup" { value = data.cicada_filesystem.by_name.id }
output "env_inode" { value = cicada_node.env.inode }
output "environment_path" { value = cicada_environment.prod.path }
output "environment_parent" { value = data.cicada_environment.by_path.parent }
output "environments" { value = data.cicada_environments.all.environments[*].path }
output "policy_groups" { value = data.cicada_policy.by_name.groups }
output "policy_filesystem_names" { value = data.cicada_policy.by_name.filesystem_names }
output "user_admin" { value = data.cicada_user.by_name.admin }
output "enckey_init" { value = data.cicada_encryption_key.by_name.initialized }
output "device_connected" { value = data.cicada_device.manual.connected }
output "supporter_key_source" { value = data.cicada_supporter_key.current.source }
output "device_key_max_age" { value = data.cicada_device.manual.key_max_age_secs }
output "onboarded_key_max_age" { value = data.cicada_onboarding_key.app.device_key_max_age_secs }
