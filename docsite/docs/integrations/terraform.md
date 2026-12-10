# Terraform Provider

The Cicada Terraform/OpenTofu provider is used to manage Cicada resources as code. It covers the majority of Cicada resources, as seen from the examples used throughout the documentation.

```hcl
terraform {
  required_providers {
    cicada = {
      source = "moghtech/cicada"
    }
  }
}

provider "cicada" {
  address     = "https://cicada.example.com"
  signing_key = var.cicada_signing_key  # or CICADA_SIGNING_KEY
}

resource "cicada_environment" "app" {
  name = "app"
}

resource "cicada_environment" "prod" {
  name   = "prod"
  parent = cicada_environment.app.id
}

# Manage environment variables in a .gitignored env file
resource "cicada_environment_env_file" "prod" {
  environment = cicada_environment.prod.id
  env_file    = file("${path.module}/prod.env") # DB_PASSWORD=...
}

resource "cicada_filesystem" "app" {
  name          = "app"
}

# Map filesystem files from a local folder
resource "cicada_filesystem_folder" "app" {
  filesystem = cicada_filesystem.app.id
  files = {
    for f in fileset("${path.module}/app", "**") :
    f => file("${path.module}/app/${f}")
  }
}

resource "cicada_policy" "app_servers" {
  name         = "app-servers"
  groups       = ["app-servers"]
  roles        = ["reader"]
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

## Provider configuration

Each attribute left unset or empty falls back to its environment variable.

| Attribute              | Environment variable          | Notes                                                  |
| ---------------------- | ----------------------------- | ------------------------------------------------------ |
| `address`              | `CICADA_ADDRESS`              | `https://cicada.example.com`                           |
| `signing_key`          | `CICADA_SIGNING_KEY`          | The private key of a signing key, PEM or base64 PKCS#8 |
| `api_key`              | `CICADA_API_KEY`              | The API key `key`                                      |
| `api_secret`           | `CICADA_API_SECRET`           | The API key `secret`                                   |
| `jwt`                  | `CICADA_JWT`                  | Sent as `Authorization`                                |
| `request_timeout_secs` | `CICADA_REQUEST_TIMEOUT_SECS` | 60 seconds by default                                  |
| `token_login`          | `CICADA_TOKEN_LOGIN`          | `false` by default                                     |

- The provider uses the credential from the `provider` block first. If the block sets one kind of credential, the provider does not read the environment variables of the other kinds. Two kinds in the block, or two kinds only in the environment variables, cause an error.
- `address` is an `http` or `https` URL without a query or a fragment. A `user:password@` part goes to a proxy as an `Authorization: Basic` header. You cannot use it with `jwt`, because `jwt` also uses this header. If a proxy supplies Cicada with a path prefix, put the prefix in `address`. The proxy must remove the prefix before it sends the request to Cicada. The provider does not follow redirects.
- The provider uses the trust store of the system to examine the certificate of Cicada. For a private CA on Linux, set `SSL_CERT_FILE=/path/to/ca.pem`.
- Some writes are slow: a source of a `cicada_filesystem`, a new endpoint or credential of a `cicada_provider`, and a new `encryption_key`. Cicada clones and syncs the repositories, or rotates the data, before it sends the response. For large repositories or many records, increase `request_timeout_secs`. Cicada can make a record after the request timeout. The next apply then gets `409`, because the record is in Cicada. Import the resource to continue.

## Authentication

The provider authenticates as a user with a [signing key](./api.md#signing-keys), an API key, or a JWT. The user must be granted the required access on all the resources it manages, for example by granting a policy with the `manager` role over `["*"]`. Admin-only resources still require an admin key. See [Admin-only capabilities](../access-control/index.md#admin-only-capabilities).

With a signing key, the provider signs requests with two keys: the Ed25519 key, and the post-quantum (ML-DSA-65) key that it calculates from the private key. Refer to [Post-quantum signatures](../setup/advanced.mdx#post-quantum-signatures). The first request enrolls the signing key for post-quantum signatures. Cicada then accepts the requests of this key only with the two signatures. If `signed_request_post_quantum_signatures` is `required`, you must add the key as `<public key>.<fingerprint>` (refer to [Signing keys](./api.md#signing-keys)).

By default, the provider signs each request, or sends the API key with each request. If you set `token_login = true`, the provider uses the signing key or the API key for one request only. This request gets a [short-lived API token](./api.md#short-lived-api-tokens), and the token authenticates the other requests. The provider gets a new token before the token expires. When Terraform stops the provider, the provider revokes its token. The profile page shows these tokens with the name `Terraform provider`. Each signed request contains approximately 7 KB of signatures and keys. Use the token login on a slow network, or for a configuration with many resources. With an API key, the token login also sends the secret one time for each token.

```hcl
resource "cicada_policy" "terraform" {
  name            = "terraform"
  groups          = ["terraform"]
  roles           = ["manager"]
  environments    = ["*"]
  filesystems     = ["*"]
  encryption_keys = ["*"]
  providers       = ["*"]
  managed_groups  = ["*"]
}
```

- The provider sends only the attributes that change. Then only the capabilities of the change are necessary for a write, for example `secret:rename` for a new secret name. Refer to [Roles and Capabilities](../access-control/roles-and-capabilities.md).
- Each refresh reads the resources. For a `cicada_secret` or a `cicada_node` with `data`, `secret:read` or `file:read` is necessary. Without `provider:read` or `encryption_key:read`, Cicada does not show all settings, and the plan shows incorrect changes.
- With `jwt`, Cicada accepts some writes only after a [recent login](../setup/authentication.mdx#recent-login), for example device keys, onboarding keys, and admin users. A token from a workload identity cannot do these writes. For these resources, use a signing key or an API key.

<details>
<summary>Signed requests and tokens</summary>

- The host of `address` must agree with the `host` of Cicada, or with an entry of `extra_hosts`. Refer to [Signed request hosts](../setup/advanced.mdx#signed-request-hosts).
- If Cicada rejects the timestamp of a signed request, the provider signs the request again and sends it again. It does this a maximum of 4 times. The error then tells if the clocks or a slow network is the cause. Refer to [Signed request timestamps](../setup/advanced.mdx#signed-request-timestamps).
- Each token has a life of 15 minutes. The provider gets a new token 1 minute before the token expires. If Cicada rejects a token (`401`), the provider gets a new token and sends the request one more time.
- If Cicada also rejects the new token, a proxy can be the cause, because a proxy can remove the `X-Api-Token` header. Let the header through, or set `token_login = false`.
- Terraform starts the provider for each step, for example for the plan and for the apply. Each start gets a token. The audit log shows a `CreateApiToken` record for each token, and a `RevokeApiToken` record for each token that the provider revokes.
- The token has the permissions of the user. The state of the key, and the source IP whitelists of the key and the user, also apply to the token. `token_login` has no effect with `jwt`.

</details>

## Resources

| Resource                                                        | Description                                                                                                                        |
| --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| [`cicada_environment`](#secrets-and-env-files)                  | A node of the environment tree, holding the environment-wide key. Destroy archives, refused while children remain.                 |
| [`cicada_environment_env_file`](#secrets-and-env-files)         | An environment's own secrets in bulk, from `.env` text. Destroy archives the secrets it names.                                     |
| [`cicada_secret`](#secrets-and-env-files)                       | One secret in an environment. Destroy archives.                                                                                    |
| [`cicada_secret_mapping`](#providers)                           | One remote location an environment resolves names from. Destroy deletes permanently.                                               |
| [`cicada_filesystem`](#files-and-folders)                       | Manage a filesystem. Set interpolation, checkpointing, encryption key, optional git or Cicada source. Destroy archives.            |
| [`cicada_filesystem_folder`](#files-and-folders)                | A folder's files in bulk, from a map or a local folder. Destroy archives the declared files, never the target folder.              |
| [`cicada_node`](#files-and-folders)                             | One file or folder. Destroy archives (a folder recursively).                                                                       |
| [`cicada_encryption_key`](#encryption-keys-and-rotation)        | A `Memory` / `Disk` / `Database` / `External` / `Split` key. Destroy archives. Always `create_before_destroy`.                     |
| [`cicada_provider`](#providers)                                 | A connection to a KMS, a secret store, a git host, or another Cicada Core. Destroy archives, refused while active keys live on it. |
| [`cicada_device`](#devices-and-onboarding-keys)                 | A device with its own key pair. Destroy deletes.                                                                                   |
| [`cicada_recovery_key`](#devices-and-onboarding-keys)           | A single-use key which gives a device a new key pair. Destroy deletes. `private_key` is returned once.                             |
| [`cicada_onboarding_key`](#devices-and-onboarding-keys)         | The credential new Periphery devices start with. Destroy deletes. `private_key` is returned once.                                  |
| [`cicada_user`](#users)                                         | A local user. Destroy deletes. Admin users need an admin key.                                                                      |
| [`cicada_policy`](#policies)                                    | Grants of roles and capabilities over scopes to groups. Destroy deletes.                                                           |
| [`cicada_role`](#roles)                                         | A custom role, a set of capabilities policies grant by its id. Destroy deletes, refused while a policy grants it.                  |
| [`cicada_builtin_role`](#roles)                                 | The capabilities of one built-in role, in place of Cicada's definition. Destroy resets the role to its definition.                 |
| [`cicada_login_provider`](#login-providers-and-trusted-issuers) | A stored OIDC / GitHub / Google login provider. Needs an admin key. Destroy deletes it and every user's link to it.                |
| [`cicada_trusted_issuer`](#login-providers-and-trusted-issuers) | A workload identity issuer and its rules. Needs an admin key. Destroy deletes it and all its rules' associated users.              |
| [`cicada_supporter_key`](#supporter-badge)                      | The Mogh supporter key, which shows the supporter badge in the UI. Needs an admin key. One per Cicada. Destroy removes the key.    |
| [`cicada_supporter_branding`](#supporter-badge)                 | How the badge of an organization's or sponsor's key is shown. Needs an admin key. One per Cicada. Destroy clears it.               |

- If a user archives a resource in the UI or through the API, the provider does not find it. The next apply then makes the resource again. A data source does not find an archived record.
- Some optional attributes keep their value when you remove them from the configuration, for example `perm` of a `cicada_node` or `cipher` of a key. To change such a value, set it in the configuration.

### Secrets and env files

:::warning
Secret values end up in Terraform state, so [protect it accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data).
:::

`cicada_secret` manages one secret, while `cicada_environment_env_file` manages an environment's secrets in bulk from a gitignored `.env` file.

```hcl
resource "cicada_environment" "app1" {
  name = "app1"
}

# Manage a single secret with cicada_secret
resource "cicada_secret" "db_password" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.app1.id # an env_... id
  data        = var.db_password            # sensitive
}

resource "cicada_environment" "app2" {
  name = "app2"
}

# Mirror all secrets in the environment from a
# gitignored .env file.
resource "cicada_environment_env_file" "app2" {
  environment = cicada_environment.app2.id
  # In the env file, `#` comment lines directly above an entry
  # are stored as the secret's description.
  env_file    = file("${path.module}/app2/.env")
  # 'true' makes it so secrets missing from the file are deleted.
  # Use 'false' if the environment contains additional secrets
  # outside of this env file.
  delete_unlisted = true
}
```

:::warning
When replacing existing `cicada_secret` resources with an env file, drop them from state first instead of destroying them. Otherwise the destroys may land after the file is written and may end up deleting the secrets it just wrote. The same goes for `cicada_node` resources replaced by a [`cicada_filesystem_folder`](#files-and-folders). Otherwise, a second apply will fix the issue.
:::

- When you change the name or the parent of a `cicada_environment`, the paths of its child environments change in Cicada. The state shows the new `path` values only after the next refresh. In the configuration, use the `id` of a child environment, not its `path`. To get the new paths, use `tofu apply -refresh-only`.
- A `cicada_environment_env_file` contains only the secrets of its environment. It does not include the secrets from the parent environments.

### Files and folders

`cicada_node` manages a single file or folder, while `cicada_filesystem_folder` can manage the contents from a mapped folder via `fileset()`.

```hcl
resource "cicada_filesystem" "app" {
  name = "app"
}

# Create individual folders / files with cicada_node
resource "cicada_node" "config" {
  filesystem = cicada_filesystem.app.id
  name       = "config" # kind defaults to Folder, parent to 1 (the root)
}
resource "cicada_node" "env" {
  filesystem = cicada_filesystem.app.id
  parent     = cicada_node.config.inode
  name       = "app.env"
  kind       = "File"
  perm       = "0600"
  data       = "DB_PASSWORD=[[DB_PASSWORD]]\n"
}

# Mirror a local folder using fileset() and file().
resource "cicada_filesystem_folder" "site" {
  filesystem = cicada_filesystem.app.id
  path       = "site" # created with its ancestors when missing
  files = {
    for f in fileset("${path.module}/site", "**") :
    f => file("${path.module}/site/${f}")
    # f => sensitive(file("${path.module}/site/${f}")) # Use if contents are sensitive
  }
  delete_unlisted = true # the local folder is the source of truth for `site`

  # Can set any file-specific options in the option maps
  permissions     = { "deploy.sh" = "0755" }
  interpolation   = { "nginx.conf" = "Disabled" }
}
```

:::warning
The file `data` is not marked sensitive, so file diffs stay readable. Wrap it in `sensitive()` when the template itself is secret.
:::

- A `cicada_filesystem_folder` sends all its files in one request, and a request body can be a maximum of 2 MiB. Use it for configuration text, not for large data. It cannot write to a filesystem with a git or Cicada source.
- The keys of `permissions` and `interpolation` must be paths in `files`. A file without an entry gets the default values.
- If a device writes these files through a mount, the next apply writes the contents from the configuration again.
- In an HCL string, `${...}` is a template. For an `EnvVar` placeholder such as `${SECRET}` in `data`, write `$${SECRET}`. Terraform does not change the text that `file()` reads.

### Encryption keys and rotation

`cicada_encryption_key` manages encryption keys. Encryption key material is immutable after creation, so versioning keys plus `create_before_destroy` is used to handle key rotation via Terraform resource replacement. A replacement will create the new key, re-point every reference, and archive the old one, exactly the same steps as a manual key rotation. These examples use a version number stored in `terraform_data` to make replacement easy to trigger, just increment the version number.

```hcl
resource "terraform_data" "main_key_version" {
  input = 1 # Increment to rotate the key. This triggers a replacement.
}

resource "cicada_encryption_key" "main" {
  name = "main-v${terraform_data.main_key_version.input}" # names must include the version number
  kind = "Memory"

  # Cicada generates the key material and returns it once on creation.
  # Afterward, it is kept in the Terraform state as `generated_key` (sensitive).
  # This value is needed later to initialize the key.
  keep_generated_key = true

  # The rotation via replacement lifecycle options
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.main_key_version]
  }
}
```

- **`keep_generated_key` is refused on a split key,** since Cicada does not return key material. A state that keeps every part's `generated_key` can be recombined into the whole key.
- A `Memory` key must have `key` or `keep_generated_key = true`. The state then holds the key material. You must supply it to **Initialize** each time Cicada starts. Keep the state encrypted, and keep a second copy of the material.
- When you replace the key that has `app = true`, the new key gets the flag and moves the app secrets. If the move stops before it completes, the apply shows a warning, and the previous key stays. Finish the move on the page of the new key. Then apply again.
- After a destroy, the archived `Disk` key keeps its file, and a new key cannot use this file (`409`). To apply again, change the version in the name. As an alternative, purge the archived key. Then delete its file on the Cicada host. If the file stays, a new key with this name uses the material in the file.

<details>
<summary>Supply the key material</summary>

`key` is 32 bytes in base64url. To make a key in a shell, use `openssl rand -base64 32 | tr '+/' '-_'`. To make the key in Terraform, use the `random` provider:

```hcl
resource "random_bytes" "main" {
  length = 32
  # New material for each version. The same material in a new key rotates nothing.
  lifecycle {
    replace_triggered_by = [terraform_data.main_key_version]
  }
}

resource "cicada_encryption_key" "main" {
  name = "main-v${terraform_data.main_key_version.input}"
  kind = "Memory"
  key  = replace(replace(random_bytes.main.base64, "+", "-"), "/", "_") # base64url
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.main_key_version]
  }
}
```

</details>

### Providers

`cicada_provider` hold the endpoint and credential of external services integrated with Cicada resources. All provider kinds and authentication methods are detailed on the [Providers](../providers.md) page.

```hcl
# One Vault provider, serving both the mappings and the KMS the External key lives on.
resource "cicada_provider" "vault" {
  name           = "vault"
  kind           = "Vault" # or OpenBao, identical API
  endpoint       = "http://127.0.0.1:8200"
  credential     = var.vault_token
  encryption_key = cicada_encryption_key.main.id # optional: the bootstrap key, else the default key
  # namespace = "admin"   # a namespaced Vault: HCP Vault Dedicated, Vault Enterprise
  # kv_mount  = "teams/a" # a KV v2 mount at a nested path; `path` is then the location under it
}

resource "cicada_secret_mapping" "vault_prod" {
  name        = "vault-prod"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.vault.id
  mode        = "Map" # the KV secret at `path` holds everything
  path        = "secret/cicada"
}

resource "terraform_data" "vault_key_version" {
  input = 1 # bump to rotate the key
}

resource "cicada_encryption_key" "vault" {
  name        = "vault-key-v${terraform_data.vault_key_version.input}"
  provider_id = cicada_provider.vault.id # implies kind = "External"
  # The KV v2 location, fixed at creation. It carries the version too: a new
  # key at the old location would load the old one.
  path = "secret/cicada/master-key-v${terraform_data.vault_key_version.input}"
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.vault_key_version]
  }
}

resource "cicada_provider" "github" {
  name     = "github"
  kind     = "Git"
  endpoint = "https://github.com" # base URL, no trailing slash
  # credential = var.github_token (under the default key, or encryption_key); or token_path (a file on the Cicada host); omit both for public repos
}

resource "cicada_filesystem" "synced" {
  name        = "synced"
  provider_id = cicada_provider.github.id
  repo        = "org/configs"
  git_ref     = "main"     # optional, defaults to the remote HEAD
  subpath     = "apps/web" # optional, defaults to the repo root
}
```

- Cicada does not show the inline credential. The provider sends it only when a part, its `_wo_version`, or the `endpoint` changes. If a user changes the credential in the UI or through the API, the new credential stays until one of these changes.
- A change of only the `encryption_key` moves the stored credential to the new key. The provider does not send the credential for this change.
- A change of the endpoint, the credential, `credential_id`, or `jwt_path` syncs all filesystems of the provider during the apply.

### Policies

`cicada_policy` manages a [policy](../access-control/index.md#policies).

```hcl
resource "cicada_policy" "app_readers" {
  name         = "app-readers"
  groups       = ["app-servers"]
  roles        = ["reader"]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_environment.prod.id] # ids, never paths
}

resource "cicada_policy" "operators" {
  name         = "operators"
  groups       = ["operators"]
  roles        = ["writer"]
  capabilities = ["secret:purge"]
  filesystems  = ["*"] # every filesystem, current and future
  environments = ["*"]
}

resource "cicada_policy" "fleet" {
  name           = "fleet"
  groups         = ["fleet-admins"]
  roles          = ["device-manager"]
  managed_groups = ["app-servers"] # devices and onboarding keys within this group
}

resource "cicada_policy" "app_team" {
  name   = "app-team"
  groups = ["app-team"]
  roles  = ["writer"]
  # app and every environment below it
  environments = [cicada_environment.app.id, "${cicada_environment.app.id}/*"]
}

resource "cicada_filesystem" "tls" {
  name = "tls"
}

resource "cicada_policy" "cert_readers" {
  name         = "cert-readers"
  groups       = ["cert-readers"]
  capabilities = ["file:read"]
  # the certs folder of tls and everything below it
  filesystems = ["${cicada_filesystem.tls.id}/certs/*"]
}

# certs/ holds the certificates, synced from a local folder.
resource "cicada_filesystem_folder" "certs" {
  filesystem = cicada_filesystem.tls.id
  path       = "certs"
  files = {
    for f in fileset("${path.module}/certs", "**") :
    f => file("${path.module}/certs/${f}")
  }
}
```

### Roles

`cicada_role` manages a [custom role](../access-control/index.md#custom-roles). Policies grant it by its `id`, next to the built-in roles they grant by name. `cicada_builtin_role` takes over a [built-in role](../access-control/index.md#built-in-roles) instead.

```hcl
# Edit the builtin 'base' role to also list
# providers and encryption keys by name.
resource "cicada_builtin_role" "base" {
  name = "base"
  capabilities = [
    "search:read",
    "count:read",
    "health:read",
    "archive:list",
    "provider:list",
    "encryption_key:list",
  ]
}

# Create a custom role
resource "cicada_role" "release_manager" {
  name        = "release-manager"
  description = "Refreshes sources, manages checkpoints and syncs devices."
  capabilities = [
    "filesystem:source",
    "checkpoint:update",
    "device:read",
    "device:command",
  ]
}

resource "cicada_policy" "release" {
  name           = "release"
  groups         = ["release-managers"]
  # built-in roles referenced by name, custom roles by id
  roles          = ["writer", cicada_role.release_manager.id]
  environments   = [cicada_environment.prod.id]
  filesystems    = [cicada_filesystem.app.id]
  managed_groups = ["prod-servers"] # the devices device:command reaches
}
```

- A destroy of a `cicada_builtin_role` gives the role its built-in capabilities again. To keep its capabilities without Terraform, remove the resource from the state. For example, use a `removed` block with `destroy = false`.

### Devices and onboarding keys

`cicada_onboarding_key`, `cicada_device`, and `cicada_recovery_key` help manage your fleet.

```hcl
resource "cicada_onboarding_key" "app" {
  name                    = "app-onboarding"
  groups                  = ["app-servers"]
}

output "onboarding_key" {
  value     = cicada_onboarding_key.app.private_key # Use as CICADA_ONBOARDING_KEY
  sensitive = true
}

# Manually onboarded device using a generated key pair:
#   openssl genpkey -algorithm ed25519 -out device.key
#   openssl pkey -in device.key -pubout   # the base64 line is the key
# or its <public key>.<fingerprint>. Periphery shows this value in its log (`Public Key`).
resource "cicada_device" "manual" {
  name             = "manual-device"
  public_keys      = [var.device_public_key]
  groups           = ["app-servers"]
  key_max_age_secs = 30 * 24 * 60 * 60
}

# A device prepared ahead of its machine, without public_keys.
# The recovery key gives it its first key.
resource "cicada_device" "prepared" {
  name   = "prepared-device"
  groups = ["app-servers"]
}

resource "cicada_recovery_key" "prepared" {
  device  = cicada_device.prepared.id
  expires = 1798761600000 # unix ms (2027-01-01 UTC); 0 = never
}

output "recovery_key" {
  value     = cicada_recovery_key.prepared.private_key # Use as CICADA_RECOVERY_KEY
  sensitive = true
}
```

- A device created without `public_keys` has no key. It connects once a [recovery key](../setup/connect-devices.mdx#devices-without-a-key) gives it one.
- A recovery key works once. The machine of the device uses it, and `consumed_at` shows when. A used or expired key stays until it is destroyed or replaced.
- The recovery key is stored in the Terraform state. Until it is used, whoever reads the state can take over the device. [Protect the state](https://developer.hashicorp.com/terraform/language/manage-sensitive-data) and set `expires`.
- Terraform sends `public_keys` at creation, and again only when the configuration changes it. The new keys then replace the keys of the device.
- A recovery key changes the keys in Cicada. So does a Periphery that [rotates its key pair](../setup/connect-devices.mdx#key-rotation). Later applies keep those keys, and `current_public_keys` shows them.
- Each value of `public_keys` is a base64 SPKI public key or `<public key>.<fingerprint>`. The value with the fingerprint enrolls the key for [post-quantum signatures](../setup/advanced.mdx#post-quantum-signatures) from the start. `current_post_quantum` gives the fingerprint of each key of the device that is enrolled. Cicada rejects a fingerprint that is different from the fingerprint that it keeps for the key (`409`). To change the fingerprint, apply a different key first and then this key again, or replace the device (`-replace`).
- Cicada enrolls an onboarding key and a recovery key for post-quantum signatures when it makes their key pair. Cicada also enrolls an onboarding key that you make from a `private_key`. The `post_quantum` attribute of these keys contains the fingerprint.
- If a user deletes a recovery key in the UI or through the API, the next apply makes a new key. After the device uses its recovery key, remove the `cicada_recovery_key` from the configuration.

### Users

`cicada_user` manages a local user.

```hcl
resource "cicada_user" "deployer" {
  username = "deployer"
  password = var.deployer_password # 8 characters up to 72 bytes; sent at creation only
  groups   = ["deployers"]
  # admin = true  # needs an admin key
}
```

- `password` is only sent at creation. Changing it replaces the user, while removing it from the configuration keeps the user and its stored password as is.
- `password_wo` and `password_wo_version` can be used instead ([Write-only credentials](#write-only-credentials)), which doesn't store the password in Terraform state. Incrementing the version will replace the user.
- `admin` is `false` by default. If you remove `admin = true` from the configuration, the next apply removes the admin flag from the user.
- A user without a password cannot log in. An external login does not connect to a user that Cicada has. It makes a new user.

### Login providers and trusted issuers

`cicada_login_provider` and `cicada_trusted_issuer` manage the [stored login providers](../setup/authentication.mdx#stored-on-the-database) and [trusted issuers](../setup/authentication.mdx#trusted-issuers). They can only be managed [by an admin](../access-control/index.md#admin-only-capabilities).

```hcl
resource "cicada_login_provider" "sso" {
  name          = "company-sso"
  kind          = "Oidc"
  provider_url  = "https://sso.example.com/realms/main"
  client_id     = "cicada"
  client_secret = var.sso_client_secret # write-only, encrypted under the app key
  groups_claim  = "groups"

  # A CLI holding a user's token from this provider may swap it for a Cicada token at POST /auth/token.
  token_exchange_enabled   = true
  token_exchange_audiences = ["cicada-cli"]
  depends_on               = [cicada_encryption_key.main] # only necessary for the key with app = true
}

resource "cicada_trusted_issuer" "github_actions" {
  name       = "github-actions"
  issuer_url = "https://token.actions.githubusercontent.com"
  audiences  = ["https://cicada.example.com"]
  rules = [{
    name = "deploy" # the rule's identity: renaming it replaces its user
    claims = [
      { claim = "repository", pattern = "org/app" },
      { claim = "ref", pattern = "refs/heads/main" },
    ]
    groups         = ["deployers"]
    token_ttl_secs = 900
  }]
}
```

### Supporter badge

`cicada_supporter_key` sets the [Mogh supporter key](https://mogh.tech/supporter), which shows the supporter badge in the UI. `cicada_supporter_branding` sets how the badge of an organization's or sponsor's key looks. They can only be managed [by an admin](../access-control/index.md#admin-only-capabilities).

```hcl
resource "cicada_supporter_key" "mogh" {
  key_wo         = var.supporter_key # as Mogh handed it out
  key_wo_version = 1
}

resource "cicada_supporter_branding" "acme" {
  icon         = "data:image/png;base64,${filebase64("${path.module}/logo.png")}"
  icon_height  = 32
  link         = "https://acme.example"
  replace_home = true
  depends_on   = [cicada_supporter_key.mogh] # branding needs the key in use
}
```

### Write-only credentials

Cicada never returns a credential once it is stored, so the provider keeps the value it sent in Terraform state as its change detector. Sensitive values are hidden from the CLI output only, but still are held in the state. With Terraform 1.11 or later, each such attribute has a write-only twin. Terraform hands it to the provider without keeping it in the plan or the state, and detect changes by comparing the additional `_wo_version` property.

```hcl
resource "cicada_provider" "vault" {
  name                  = "vault"
  kind                  = "Vault"
  endpoint              = "https://vault.example.com:8200"
  encryption_key        = cicada_encryption_key.main.id

  # Use `_wo` properties to keep values out of state entirely.
  credential_wo         = var.vault_token # or an ephemeral value
  credential_wo_version = 2               # change it to send a new token
}
```

| Attribute                                                          | Write-only twin                                                   |
| ------------------------------------------------------------------ | ----------------------------------------------------------------- |
| `credential` of `cicada_provider`                                  | `credential_wo`, `credential_wo_version`                          |
| `certificate` / `certificate_key` of an `OvhKms` `cicada_provider` | `certificate_wo` / `certificate_key_wo`, with their `_wo_version` |
| `client_secret` of `cicada_login_provider`                         | `client_secret_wo`, `client_secret_wo_version`                    |
| `review_token` of `cicada_trusted_issuer`                          | `review_token_wo`, `review_token_wo_version`                      |
| `key` of `cicada_supporter_key`                                    | `key_wo`, `key_wo_version`                                        |
| `password` of `cicada_user`                                        | `password_wo`, `password_wo_version`                              |

- The provider does not compare the value. It compares the version. Change the version each time the value changes, or the provider does not send the new value.
- Use a twin with its version. Do not use a twin together with the attribute that it replaces. A version of Terraform or OpenTofu without write-only attributes does not accept the twins. With such a version, use the other attributes.
- A new `password_wo_version` replaces the user. The replacement deletes the keys, tokens, and external logins of the user. If you add a version to a user that Cicada has, for example after an import, the user stays.
- `key` of a `Memory` key and `private_key` of an onboarding key have no twin, because the state must keep them.

### Importing existing resources

All resources support `import` by id.

```bash
tofu import cicada_filesystem.app fs_01m0...
tofu import cicada_encryption_key.local <id>   # the Local first key, from its page
tofu import cicada_device.app_server dev_01m0... # an onboarded device, from its page
tofu import cicada_recovery_key.app_server dev_01m0.../reckey_01m0... # the device's id, then the key's
```

- `cicada_builtin_role` also accepts its name. `cicada_filesystem_folder` accepts `<filesystem>` or `<filesystem>:<path>`, and `cicada_environment_env_file` accepts the environment id.
- An import does not read the `data` of a secret or a file. If the configuration sets `data`, the first apply writes it one time.
- Cicada does not show credentials, `key`, `password`, or `private_key`. After an import, the plan shows them as new values. A `cicada_provider` then sends its credential again. A new `key`, `password`, or `private_key` replaces the resource. To keep the resource, remove these attributes from the configuration.
- For an imported device, an attribute that is not in the configuration gets its default value. Copy the groups and settings of the device from its page into the configuration. For an imported admin user, set `admin = true`.

## Data sources

Most resources have a data source with the same name. `cicada_role` also reads built-in roles, and `cicada_environments` lists the environments. A data source finds a record by `id`. Most data sources also find a record by its name or path.

- If a name agrees with more than one record, the data source shows an error. Use the `id`, or add `environment` or `slug`.
- Only an admin key can read login providers, trusted issuers, and the supporter key with a data source.
- Some data sources show more than the resource. Examples are the `mounts` of a device, the last sync of a filesystem, and the login methods of a user.

`cicada_node` with `interpolated = true` gives a file with the secret values in it. A different provider can then use the file.

```hcl
data "cicada_node" "env" {
  filesystem   = cicada_filesystem.app.id
  path         = "/app.env"
  interpolated = true
  # Ids or paths. A child environment also gives the secrets of its parents.
  environments = ["app/prod"]
}
```

If the encryption key of a secret in the file is not initialized, Cicada rejects the read with `409`.
