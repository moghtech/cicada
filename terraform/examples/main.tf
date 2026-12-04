terraform {
  required_providers {
    cicada = { source = "moghtech/cicada" }
  }
}

# Configured through CICADA_ADDRESS plus CICADA_SIGNING_KEY (a signing key's private key, an Ed25519 key:
# requests are signed for the host of the address, which Core has to have as its `host` or in its `extra_hosts`),
# or with CICADA_API_KEY / CICADA_API_SECRET. Each request is signed with the Ed25519 key and the post-quantum
# (ML-DSA-65) key derived from it; for a Core from before post-quantum signatures, set
# CICADA_SIGNATURE_SCHEME=ed25519 (or `signature_scheme = "ed25519"`) until it is upgraded.
provider "cicada" {}

# New installs come with the Disk key "Local" (default + app key), unless Core
# skips it (`skip_first_key_creation`); this example brings its own.
# Database keys are for development only. In production use a Disk key
# (loaded from a file on the Core host, keeping the key off the database) or
# a Memory key, held in Core's memory only and initialized with its material
# after each Core start. An absolute Disk key `path` needs an admin key,
# like every attribute naming a file on the Core host (`token_path`, ...);
# a relative one names a file in Core's key directory.
# A Memory key is created with its material as `key` (the plan refuses one
# with neither `key` nor `keep_generated_key = true`), eg. from the random
# provider, converted to base64url:
#
#   resource "terraform_data" "main_key_version" {
#     input = 1 # bump to rotate the key, like the dev key below
#   }
#
#   resource "random_bytes" "main" {
#     length = 32
#     # New material with each version.
#     lifecycle {
#       replace_triggered_by = [terraform_data.main_key_version]
#     }
#   }
#
#   resource "cicada_encryption_key" "main" {
#     name = "tf-main-key-v${terraform_data.main_key_version.input}"
#     kind = "Memory"
#     key  = replace(replace(random_bytes.main.base64, "+", "-"), "/", "_")
#     lifecycle {
#       create_before_destroy = true
#       replace_triggered_by  = [terraform_data.main_key_version]
#     }
#   }
#
# `tofu destroy` archives everything encrypted under the key, then the
# key itself. The archived records keep referencing it: restore the key
# before any of them, and purge them before purging the key.
#
# The key's version: bump it to rotate the key, and the next plain apply
# replaces it. The name carries it, since names are unique and both keys
# exist for a moment.
resource "terraform_data" "dev_key_version" {
  input = 1
}

resource "cicada_encryption_key" "dev" {
  name = "tf-dev-key-v${terraform_data.dev_key_version.input}"
  kind = "Database"
  # The app key: users' TOTP secrets and login providers' client
  # secrets rest under it. Changing it needs an admin key.
  app = true

  # Required for key rotation: create the replacement key and re-point
  # all references before the old key is deleted.
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.dev_key_version]
  }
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
  # Each secret in the environment keeps its 20 newest checkpoints
  # without a name. Set 0 to keep all checkpoints.
  checkpoint_retention = 20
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

# Providers are the connections to external systems: the endpoint and
# one credential, whose kind decides what they serve. External
# encryption keys live in a provider's KMS (`provider_id` on the key),
# secret mappings resolve names through one (`provider_id` on the
# mapping) and filesystems sync their content from one (`provider_id` +
# `repo` on the filesystem): OvhKms serves encryption keys, Barbican and
# Vault encryption keys and secrets, Cicada (another Core) all three,
# Git filesystems. An inline credential is stored encrypted under a
# bootstrap key of any kind: `encryption_key`, or the default key when it
# is left out, as for environments and filesystems (an External one
# chains the provider behind that key's own provider, and a chain leading
# back to this provider is refused). Commented out because
# creating a Vault / Barbican / Cicada provider verifies the credential
# against the remote, which must be reachable from Cicada Core, and the
# linked resources verify their location on it.
# resource "terraform_data" "bootstrap_key_version" {
#   input = 1 # bump to rotate the key
# }
#
# resource "cicada_encryption_key" "bootstrap" {
#   name = "tf-bootstrap-v${terraform_data.bootstrap_key_version.input}"
#   kind = "Disk"
#   # An absolute path needs an admin key. The version keeps each key's
#   # file its own.
#   path = "/var/lib/cicada/bootstrap-v${terraform_data.bootstrap_key_version.input}.key"
#   lifecycle {
#     create_before_destroy = true
#     replace_triggered_by  = [terraform_data.bootstrap_key_version]
#   }
# }

# Vault (or OpenBao, identical API), logging in through AppRole:
# `credential_id` is the role id, the credential the secret id. It
# serves encryption keys (KV v2 secrets) and secrets (a KV v2 engine).
# resource "cicada_provider" "vault" {
#   name           = "tf-vault"
#   kind           = "Vault"
#   endpoint       = "http://127.0.0.1:8200"
#   credential_id  = var.vault_role_id
#   credential     = var.vault_secret_id
#   encryption_key = cicada_encryption_key.bootstrap.id
#   # A token instead: omit credential_id, credential = var.vault_token.
#   # As a file on the Core host (needs an admin key):
#   # token_path = "/var/lib/cicada/vault-secret-id"
#   # Terraform 1.11+: keep the secret out of the state with the
#   # write-only twin, sent when its version changes:
#   # credential_wo         = var.vault_secret_id
#   # credential_wo_version = 1
#   # A namespaced Vault (HCP Vault Dedicated: "admin"), a KV v2 mount
#   # at a nested path (key and mapping paths are then locations under
#   # it; changing it later relocates every key on the provider, the
#   # plan warns), an AppRole auth method mounted elsewhere:
#   # namespace  = "admin"
#   # kv_mount   = "teams/a"
#   # auth_mount = "auth/team-approle"
#   # How long fetched secret values are cached, in seconds:
#   # cache_ttl_secs = 60
# }
#
# A Core running on Kubernetes can log in with its workload identity
# instead of a credential: `jwt_path` names the projected service
# account token the platform issues and rotates, and the provider logs
# in with it through Vault's JWT / Kubernetes auth method as `role`
# (`auth_mount` picks the method's mount, `auth/kubernetes` by default).
# No credential, no bootstrap key, no `credential_id`; setting `jwt_path`
# needs an admin key, like every attribute naming a file on the Core
# host.
# resource "cicada_provider" "vault_workload" {
#   name       = "tf-vault-workload"
#   kind       = "Vault"
#   endpoint   = "http://vault.vault.svc:8200"
#   jwt_path   = "/var/run/secrets/kubernetes.io/serviceaccount/token"
#   role       = "cicada"
#   auth_mount = "auth/kubernetes"
# }
#
# An External key held in Vault: the KV v2 location holding the key,
# loaded when a secret with a `key` field already exists there, written
# otherwise. Fixed at creation and never read back; changing `path`
# replaces the key. `provider_id` implies kind = "External". The path
# carries the version: a new key at the old location would load the old
# one.
# resource "terraform_data" "vault_key_version" {
#   input = 1 # bump to rotate the key
# }
#
# resource "cicada_encryption_key" "vault" {
#   name        = "tf-vault-key-v${terraform_data.vault_key_version.input}"
#   provider_id = cicada_provider.vault.id
#   path        = "secret/cicada/master-key-v${terraform_data.vault_key_version.input}"
#   lifecycle {
#     create_before_destroy = true
#     replace_triggered_by  = [terraform_data.vault_key_version]
#   }
# }
#
# A Split key over two parts: the Memory key `main` (top of this file)
# and the Vault key above. Its master key is split into one share per
# part, each stored encrypted under its part, so the key loads only
# when both do: the database with Vault alone cannot decrypt, and
# after a Core restart the key waits until `main` is initialized.
# Losing either part loses everything under the key, so back both up.
# `parts` implies kind = "Split". Cicada hands no key material out,
# so there is no keep_generated_key. `parts` changes in place: Cicada
# splits the same master key across the new parts, which needs
# encryption_key:custody on the key and encryption_key:attach on each
# added part. A part rotated by replacement (create_before_destroy, as
# above) moves the split key onto the new part before the old one goes.
# resource "cicada_encryption_key" "split" {
#   name  = "tf-split-key"
#   parts = [cicada_encryption_key.main.id, cicada_encryption_key.vault.id]
#   lifecycle { create_before_destroy = true }
# }
#
# A secret mapping: the KV secret at `path` holds every name.
# resource "cicada_secret_mapping" "vault_prod" {
#   name        = "tf-vault-prod"
#   environment = cicada_environment.prod.id
#   provider_id = cicada_provider.vault.id
#   mode        = "Map"
#   path        = "secret/cicada"
# }

# OpenStack Key Manager (Barbican): a Keystone application credential
# authenticates at `auth_endpoint`. It serves encryption keys (stored as
# secrets, only their ref kept here) and secrets (one secret's payload
# as the map, a JSON object or KEY=VALUE lines, or in Path mode one
# secret per name under a name prefix).
# resource "cicada_provider" "barbican" {
#   name           = "tf-openstack"
#   kind           = "Barbican"
#   endpoint       = "https://keymanager.example.com:9311" # Key Manager
#   auth_endpoint  = "https://keystone.example.com:5000"   # Keystone
#   credential_id  = var.openstack_app_credential_id       # application credential id (UUID)
#   credential     = var.openstack_app_credential_secret   # or token_path (admin key)
#   encryption_key = cicada_encryption_key.bootstrap.id
#   # Or Keystone's federated login with a workload identity, in place
#   # of the application credential (no credential_id, no bootstrap key):
#   # jwt_path       = "/var/run/secrets/kubernetes.io/serviceaccount/token"
#   # federation_idp = "kubernetes"                  # the identity provider registered in Keystone
#   # project_id     = var.openstack_project_id      # the project the token is scoped to
#   # federation_protocol = "openid"                 # the default
# }
#
# resource "terraform_data" "barbican_key_version" {
#   input = 1 # bump to rotate the key
# }
#
# resource "cicada_encryption_key" "barbican" {
#   name        = "tf-barbican-key-v${terraform_data.barbican_key_version.input}"
#   provider_id = cicada_provider.barbican.id # nothing to name: no `path` / `key_id`
#   # key = ... # optional: a pre-existing key is stored as is
#   lifecycle {
#     create_before_destroy = true
#     replace_triggered_by  = [terraform_data.barbican_key_version]
#   }
# }
#
# resource "cicada_secret_mapping" "barbican_prod" {
#   name        = "tf-barbican-prod"
#   environment = cicada_environment.prod.id
#   provider_id = cicada_provider.barbican.id
#   mode        = "Map" # the payload of the secret named `path` holds every name
#   path        = "app-prod-env"
#   # Path mode instead: `path` is an optional name prefix, and
#   # [[DB_PASSWORD]] reads the secret named "app/prod/DB_PASSWORD".
#   # mode = "Path"
#   # path = "app/prod/"
# }

# OVHcloud KMS: serves encryption keys, generated inside the KMS and
# returned wrapped by a service key (`key_id`), so only the wrapped blob
# is stored here. Here a service account: `credential_id` is its OAuth2
# client id and `credential` its client secret, which Core exchanges for
# hourly access tokens at the region's token endpoint (`auth_endpoint`,
# https://www.ovh.com/auth/oauth2/token unless set; no certificate
# alongside).
# resource "cicada_provider" "ovh" {
#   name           = "tf-ovh-kms"
#   kind           = "OvhKms"
#   endpoint       = "https://eu-west-rbx.okms.ovh.net" # regional KMS REST endpoint
#   kms_id         = var.okms_domain_id                 # okms domain id (UUID), fixed at creation
#   credential_id  = var.okms_client_id
#   credential     = var.okms_client_secret
#   auth_endpoint  = "https://ca.ovh.com/auth/oauth2/token"
#   encryption_key = cicada_encryption_key.bootstrap.id
#   # Or a bearer token: credential = var.okms_token, no credential_id.
#   # Or the access certificate and its private key (PEM):
#   # certificate     = file("${path.module}/kms-access.crt")
#   # certificate_key = file("${path.module}/kms-access.key")
#   # As files on the Core host (admin key): token_path, or
#   # certificate_path with certificate_key_path.
# }
#
# resource "terraform_data" "ovh_key_version" {
#   input = 1 # bump to rotate the key
# }
#
# resource "cicada_encryption_key" "ovh" {
#   name        = "tf-ovh-key-v${terraform_data.ovh_key_version.input}"
#   provider_id = cicada_provider.ovh.id
#   # The service key (UUID) wrapping the master key: symmetric, with
#   # wrapKey / unwrapKey enabled. No `path`, and no `key`: the key is
#   # born inside the KMS (move existing data with rotation instead).
#   key_id = var.okms_service_key_id
#   lifecycle {
#     create_before_destroy = true
#     replace_triggered_by  = [terraform_data.ovh_key_version]
#   }
# }

# Another Cicada Core serves all three: encryption keys wrapped under a
# remote key flagged `kms = true` there, secrets (a mapping serves one
# remote environment, with everything the remote resolves for it) and
# filesystems (a remote filesystem, mirrored). The provider
# authenticates as a dedicated non-admin user of the remote, granted
# exactly what it serves: with an api key of that user (`credential_id`
# = the key, the credential = its secret), or, without `credential_id`,
# with the private key of one of its signing keys (an Ed25519 key:
# requests are signed for the host of `endpoint`, which the remote has
# to have as its `host` or in its `extra_hosts`), or a workload identity
# (`jwt_path`, exchanged at the remote's `/auth/token`, where a trusted
# issuer rule names the workload user). Api keys and signing keys are
# created on the user's profile page on the remote. https recommended:
# `http://` is accepted with a plan warning (the secret values, file
# contents and wrapped keys then travel unencrypted).
# resource "cicada_provider" "upstream" {
#   name           = "tf-upstream"
#   kind           = "Cicada"
#   endpoint       = "https://cicada.upstream.example.com"
#   credential_id  = var.upstream_api_key    # K_..._K; omit for signing key auth
#   credential     = var.upstream_api_secret # S_..._S, or the signing key's private key
#   encryption_key = cicada_encryption_key.bootstrap.id
#   # A signing key generated on the Core host, so the private key never
#   # leaves it (admin key; no credential_id, no bootstrap key):
#   #   openssl genpkey -algorithm ed25519 -out /etc/cicada/upstream.key
#   #   openssl pkey -in /etc/cicada/upstream.key -pubout
#   # (or its registration string `<public key>.<fingerprint>`, see the
#   # README, for a remote which takes only keys registered with it)
#   # token_path = "/etc/cicada/upstream.key"
#   # Or the workload identity (admin key):
#   # jwt_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
#   # cache_ttl_secs     = 60  # the mapped secret values
#   # poll_interval_secs = 120 # the mirrored filesystems
# }
#
# On the REMOTE Core, a key flagged for the WrapKey / UnwrapKey api
# (`encryption_key:custody` on the key to change; any number of keys may
# hold it, and it survives the archive; the users a policy grants
# `encryption_key:wrap` on it may call the api, so flag a dedicated key). Never
# rotated by replacement: what is wrapped under it only unwraps with it.
# resource "cicada_encryption_key" "kek" {
#   name = "tf-kek"
#   kind = "Database"
#   kms  = true
#   lifecycle { create_before_destroy = true }
# }
#
# Then on THIS Core, an External key wrapped under the remote key named
# by `key_id` (id or name; only the wrapped blob is stored, no `path`):
# resource "terraform_data" "wrapped_key_version" {
#   input = 1 # bump to rotate the key
# }
#
# resource "cicada_encryption_key" "wrapped" {
#   name        = "tf-wrapped-key-v${terraform_data.wrapped_key_version.input}"
#   kind        = "External"
#   provider_id = cicada_provider.upstream.id
#   key_id      = "<the remote key's enckey_ id>" # or its name, which follows renames on the remote
#   lifecycle {
#     create_before_destroy = true
#     replace_triggered_by  = [terraform_data.wrapped_key_version]
#   }
# }
#
# resource "cicada_secret_mapping" "upstream_prod" {
#   name        = "tf-upstream-prod"
#   environment = cicada_environment.prod.id
#   provider_id = cicada_provider.upstream.id
#   mode        = "Map"      # the only mode for Cicada
#   path        = "app/prod" # the remote environment, by id (env_...) or path
# }
#
# resource "cicada_filesystem" "mirror" {
#   name        = "tf-mirror"
#   provider_id = cicada_provider.upstream.id
#   repo        = "fs_..." # the remote filesystem, by id (recommended) or name
#   subpath     = "web"    # optional, defaults to the remote root
#   # Optional: the remote renders the files against these of its
#   # environments (in order, later wins). The rendered files hold the
#   # resolved secrets, readable by anyone who can read this
#   # filesystem. Omitted, the raw templates sync and interpolate here.
#   # source_environments = ["app/prod"]
# }

# A git host serves filesystems: each filesystem names its repository
# with `provider_id` + `repo`, and materializes one subfolder (or file)
# of it. Commented out because setting a source verifies the repository
# is reachable from Cicada Core, then runs the first sync.
# resource "cicada_provider" "github" {
#   name     = "tf-github"
#   kind     = "Git"
#   endpoint = "https://github.com"
#   # The https token of a private repository, stored encrypted under
#   # the default encryption key (name one with encryption_key, as the
#   # providers above do); or token_path (a file on the Core host, needs
#   # an admin key); omit both for public repositories:
#   credential = var.github_token
#   # token_path = "/var/lib/cicada/github-token"
#   # Seconds between automatic syncs (0 = manual Refresh only):
#   # poll_interval_secs = 60
# }
#
# resource "cicada_filesystem" "synced" {
#   name = "tf-synced"
#   # Materializes one repo subfolder into the filesystem. While
#   # sourced, the filesystem's files change through commits, not
#   # the API.
#   provider_id = cicada_provider.github.id
#   repo        = "org/configs"
#   git_ref     = "main"     # optional, defaults to the remote HEAD
#   subpath     = "apps/web" # optional, defaults to the repo root
# }
#
# Look a provider up by id or name: `serves` lists what its kind
# serves, `credential_set` whether an inline credential is stored.
# data "cicada_provider" "vault" {
#   name       = cicada_provider.vault.name
#   depends_on = [cicada_provider.vault]
# }

# The reader role (secret:read + file:read) lets app-servers read the
# secrets' values (secret reads, env file exports, the Vault API), not
# only have them interpolated; writer would add create / update / move /
# archive / restore.
resource "cicada_policy" "app_readers" {
  name         = "tf-app-readers"
  groups       = ["app-servers"]
  roles        = ["reader"]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_secret.db_password.environment]
  # With capabilities = ["encryption_key:wrap"], the WrapKey / UnwrapKey api once the key holds `kms`:
  # encryption_keys = [cicada_encryption_key.dev.id]
}

# A custom role: a named set of capabilities (`area:verb`, checked at plan
# time), which policies grant by its id next to the built-in roles they
# grant by name. Editing it reaches every policy granting it, and Cicada
# refuses to delete it while one does (Terraform updates or destroys the
# policies referencing it first).
resource "cicada_role" "release_manager" {
  name         = "tf-release-manager"
  description  = "Manage checkpoints and purge archived files."
  capabilities = ["checkpoint:update", "checkpoint:delete", "file:purge"]
}

# Roles and explicit capabilities over typed scopes: secret:* apply to the
# environments, file:* to the filesystems, checkpoint:* to either, and a
# role's capabilities alike. ["*"] alone is every one, current and future.
resource "cicada_policy" "release" {
  name         = "tf-release"
  groups       = ["release-managers"]
  roles        = ["writer", cicada_role.release_manager.id]
  capabilities = ["secret:purge"]
  environments = [cicada_environment.prod.id]
  filesystems  = ["*"]
}

# Overrides a built-in role, which reaches every policy granting it by
# name. While managed, Cicada no longer keeps the role at its definition
# (auto_update is false), so upgrades leave it as configured; what is
# left out keeps its current value. Destroying resets the role to
# Cicada's definition.
resource "cicada_builtin_role" "auditor" {
  name        = "auditor"
  description = "Read the audit log and the metadata of every entity. Does not include access to secret values or file contents. Managed by Terraform."
}

# The device, onboarding key and user capabilities reach the principals
# whose groups all fall within managed_groups (never an admin).
resource "cicada_policy" "device_managers" {
  name           = "tf-device-managers"
  groups         = ["device-managers"]
  roles          = ["device-manager"]
  managed_groups = ["app-servers"]
}

# What this provider runs on: a user without admin in the "terraform"
# group, holding every capability over every scope. Core refuses a policy
# granting more than its writer holds, so an admin applies this one.
resource "cicada_policy" "terraform" {
  name            = "tf-terraform"
  groups          = ["terraform"]
  roles           = ["manager"]
  environments    = ["*"]
  filesystems     = ["*"]
  encryption_keys = ["*"]
  providers       = ["*"]
  managed_groups  = ["*"]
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
# or its registration string `<public key>.<fingerprint>` (the README
# shows how to make it; a Periphery logs its own as `Public Key` at
# startup), which enrolls the key for post-quantum signatures from the
# start: current_post_quantum then reports its fingerprint.
# Never an onboarding key's public key: every holder of that private
# key (each onboarding Periphery) would authenticate as the device.
variable "manual_device_public_key" {
  description = "Base64 SPKI public key of the manual device's own Ed25519 key pair, or its registration string."
  type        = string
  # A throwaway key whose private half was discarded: nothing can
  # authenticate with it.
  default = "MCowBQYDK2VwAyEAguc/Q4Sb3wR0JOhnLUH/b2HzO4FcCJ4Q5Ewv2meJyN4="
}

resource "cicada_device" "manual" {
  name = "tf-manual-device"
  # Sent at creation, and again only when changed here. A Periphery
  # rotating its key changes the keys on the server, which no apply
  # sets back: current_public_keys reports them.
  public_keys      = [var.manual_device_public_key]
  groups           = ["app-servers"]
  key_max_age_secs = 30 * 24 * 60 * 60
}

# A device prepared ahead of its machine: without public_keys it
# holds no key until its recovery key gives it one (set as
# CICADA_RECOVERY_KEY where its Periphery runs).
resource "cicada_device" "prepared" {
  name   = "tf-prepared-device"
  groups = ["app-servers"]
}

# Single-use: the Periphery started with it registers its own key
# pair, and consumed_at then says so. Kept in the state (sensitive)
# until then, so it expires.
resource "cicada_recovery_key" "prepared" {
  device  = cicada_device.prepared.id
  expires = 4102444800000 # 2100-01-01 UTC
}

resource "cicada_user" "deployer" {
  username = "tf-deployer"
  password = "deployerpass123"
  groups   = ["deployers"]
}

# Login providers and trusted issuers need an admin key. Neither makes
# anyone an admin: a login maps the groups of groups_claim onto the
# user's groups, and a rule's user holds the rule's groups, which grant
# access through the policies naming them.
resource "cicada_login_provider" "sso" {
  name          = "tf-company-sso"
  kind          = "Oidc"
  provider_url  = "https://sso.example.com/realms/main"
  client_id     = "cicada"
  client_secret = "sso-client-secret"
  groups_claim  = "groups"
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
# how the badge of an organization's or sponsor's key looks. Both need an
# admin key. Left out: setting the key takes one Mogh handed out.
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

# A built-in role by name, or a custom one by id or name. Policies grant
# a built-in role by its name, a custom one by its id.
data "cicada_role" "writer" { name = "writer" }
data "cicada_role" "release_manager" {
  id         = cicada_role.release_manager.id
  depends_on = [cicada_policy.release] # read once the policy grants it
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
# One of each per Core: no arguments. The key's needs an admin key.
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
output "policy_capabilities" { value = cicada_policy.release.effective_capabilities }
output "writer_capabilities" { value = data.cicada_role.writer.capabilities }
output "writer_includes" { value = data.cicada_role.writer.includes }
output "release_manager_policies" { value = data.cicada_role.release_manager.policies }
output "user_admin" { value = data.cicada_user.by_name.admin }
output "enckey_init" { value = data.cicada_encryption_key.by_name.initialized }
output "device_connected" { value = data.cicada_device.manual.connected }
output "prepared_device_recovery_key" {
  value     = cicada_recovery_key.prepared.private_key
  sensitive = true
}
output "supporter_key_source" { value = data.cicada_supporter_key.current.source }
output "device_key_max_age" { value = data.cicada_device.manual.key_max_age_secs }
output "onboarded_key_max_age" { value = data.cicada_onboarding_key.app.device_key_max_age_secs }
