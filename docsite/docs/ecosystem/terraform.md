# Terraform Provider

The Cicada Terraform/OpenTofu provider is used to manage Cicada resources as code. It covers the majority of Cicada resources, as seen from the examples used throughout the documentation.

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

## Resources

| Resource                      | Manages                                                                                             | Notes                                                                                                                                                                                                                                                                                                          |
| ----------------------------- | --------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cicada_filesystem`           | A filesystem: interpolation, checkpointing, encryption key, optional git or Cicada source           | Destroy archives. Purging it (`filesystem:purge`) deletes every node on it. A `name` change requires `filesystem:rename`, since devices mount it by name, and `file:read` on it while implied group access is on. Updates send only the changed attributes                                                     |
| `cicada_node`                 | One file or folder                                                                                  | Destroy archives (a folder recursively)                                                                                                                                                                                                                                                                        |
| `cicada_filesystem_folder`    | A folder's files in bulk, from a map or a local folder                                              | Destroy archives the declared files, never the target folder                                                                                                                                                                                                                                                   |
| `cicada_environment`          | A node of the environment tree, holding the environment-wide key                                    | Destroy archives. Refused (`409`) while children remain                                                                                                                                                                                                                                                        |
| `cicada_secret`               | One secret in an environment                                                                        | Destroy archives                                                                                                                                                                                                                                                                                               |
| `cicada_environment_env_file` | An environment's own secrets in bulk, from `.env` text                                              | Destroy archives the secrets it names. No data source                                                                                                                                                                                                                                                          |
| `cicada_provider`             | A connection to a KMS, a secret store, a git host, or another Cicada Core                           | Destroy archives, refused while active keys live on it. Path fields and a local `endpoint` need an admin key. Connection or credential changes while keys live on it need `encryption_key:custody` on them                                                                                                     |
| `cicada_secret_mapping`       | One remote location an environment resolves names from                                              | Destroy deletes permanently                                                                                                                                                                                                                                                                                    |
| `cicada_policy`               | Grants of roles and capabilities over scopes to groups                                              | Destroy deletes                                                                                                                                                                                                                                                                                                |
| `cicada_role`                 | A custom role, a set of capabilities policies grant by its id                                       | Destroy deletes. Refused (`409`) while a policy grants it. An update needs `policy:update` reaching the policies granting the role, and a capability change what it adds to them                                                                                                                               |
| `cicada_builtin_role`         | The capabilities of one built-in role, in place of Cicada's definition                              | Destroy resets the role to its definition. While managed, Cicada upgrades leave the role as configured                                                                                                                                                                                                         |
| `cicada_device`               | A device with its own key pair                                                                      | Destroy deletes. `delete_after_disconnect_secs` has Cicada delete it once gone that long, after which the next apply recreates it                                                                                                                                                                              |
| `cicada_onboarding_key`       | The credential new Periphery devices start with                                                     | Destroy deletes. `private_key` is returned once. With `issuer_id` / `rule_id` the key is bound to a trusted issuer rule instead, so devices present a platform token and no key is returned. `device_delete_after_disconnect_secs` makes the devices it onboards ephemeral                                     |
| `cicada_user`                 | A local user                                                                                        | Destroy deletes. `admin`, and admin users, need an admin key                                                                                                                                                                                                                                                   |
| `cicada_encryption_key`       | A `Memory` / `Disk` / `Database` / `External` key                                                   | Destroy archives. A `Memory` key needs `key`. A `Disk` `path`, `app`, `kms`, and a `Vault` `path` already holding a key need an admin key, and so does destroying a `kms` key. A `provider_id` change needs `encryption_key:custody`. Updates send only the changed attributes. Always `create_before_destroy` |
| `cicada_login_provider`       | A stored OIDC / GitHub / Google login provider                                                      | Admin key always. Destroy deletes it and every user's link to it                                                                                                                                                                                                                                               |
| `cicada_trusted_issuer`       | A workload identity issuer and its rules                                                            | Admin key always. Destroy deletes it and its rules' users                                                                                                                                                                                                                                                      |
| `cicada_supporter_key`        | The Mogh supporter key, which shows the supporter badge in the UI                                   | Admin key always. One per Cicada. Destroy removes the key                                                                                                                                                                                                                                                      |
| `cicada_supporter_branding`   | How the badge of an organization's or sponsor's key is shown                                        | Admin key always. One per Cicada. Destroy clears it                                                                                                                                                                                                                                                            |
| Data sources                  | One per resource except the env file, the folder, and the built-in role, plus `cicada_environments` | `cicada_role` reads the built-in roles too, by name. Login provider, trusted issuer, and supporter key lookups need an admin key                                                                                                                                                                               |

## Authentication

The provider authenticates with one credential: an API key pair, a [signing key](./api.md#signing-keys) (both created on your profile page) or a JWT. The credentials are verified when the provider is configured.

The user behind the credential needs the capabilities of the resources it manages. A user in a group whose policy holds the `manager` role over `["*"]` scopes manages everything but the admin-only resources. It does not need the admin flag. The admin-only resources need an admin's key. These are login providers, trusted issuers, the supporter key, paths on the Cicada host, the `app` and `kms` key flags, and admin users. See [Admin-only capabilities](../access-control/index.md#admin-only-capabilities).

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

- Full provider and key records require `provider:read` / `encryption_key:read`. Without them, reads redact connection config, which shows up as spurious diffs.
- `managed_groups = ["*"]` lets the user write every policy, and manage every user without admin, device, and onboarding key. A narrower list narrows both. See [Identity scope](../access-control/index.md#identity-scope).
- The [delegation rules](../access-control/index.md#delegation) apply to Terraform like any client. Its user cannot grant more than it holds, nor reach admin users.
- A [workload user](../setup/authentication.mdx#workload-users) is never an admin. Terraform running on a trusted issuer token manages no admin-only resource.

| Attribute              | Environment variable          | Notes                                                                        |
| ---------------------- | ----------------------------- | ---------------------------------------------------------------------------- |
| `address`              | `CICADA_ADDRESS`              | `https://cicada.example.com`, an `http(s)` URL without a query or a fragment |
| `api_key`              | `CICADA_API_KEY`              | Sent as `X-Api-Key`, together with `api_secret`                              |
| `api_secret`           | `CICADA_API_SECRET`           | Sent as `X-Api-Secret`                                                       |
| `signing_key`          | `CICADA_SIGNING_KEY`          | The private key of a signing key. Every request is signed with it            |
| `jwt`                  | `CICADA_JWT`                  | Sent as `Authorization`                                                      |
| `request_timeout_secs` | `CICADA_REQUEST_TIMEOUT_SECS` | How long a request may take, its response included. 60 seconds by default    |

Each attribute left unset or empty falls back to its environment variable. The credential kind set in the provider block wins over the other kinds from the environment, so a `CICADA_JWT` exported for another tool never replaces a configured API key or signing key. Two kinds from the same place, both in the block or both only in the environment, are refused at plan time.

<details>
<summary>Long requests and creates that time out</summary>

Cicada answers some writes only after long inline work, so raise `request_timeout_secs` for big repositories or many records:

- Creating a sourced `cicada_filesystem` or changing its source, which clones and syncs before answering.
- Updating the connection of a `cicada_provider`, which resyncs every filesystem it sources.
- Changing an environment's or a filesystem's `encryption_key`, which rotates every secret or file under it.

A request that times out may still complete in Cicada. A create then leaves a record Terraform did not record, which the next apply's create collides with (`409`). Import it.

</details>

### Signing keys

A signing key keeps its secret off the wire. The provider signs each request with the private key, and Cicada, holding only the public key, verifies the signature.

```hcl
provider "cicada" {
  address     = "https://cicada.example.com"
  signing_key = var.cicada_signing_key # or CICADA_SIGNING_KEY; PEM or base64 PKCS#8
}
```

- `signing_key` is the private key, an Ed25519 key in PKCS#8 as PEM or base64. It is the one the profile page shows once when Cicada generates the pair, or your own. Generate one with `openssl genpkey -algorithm ed25519 -out cicada.key`, then `openssl pkey -in cicada.key -pubout` for the public key to give Cicada. `signing_key = file("cicada.key")` keeps it on the machine running Terraform.
- Every request is signed for the host of `address`, which has to be one of Cicada's [signed request hosts](../setup/advanced.mdx#signed-request-hosts), its `host`, or one of its `extra_hosts`. Otherwise configuring the provider fails with `401`, and the error names the host the request was signed for.
- The machine running Terraform, a CI runner included, needs a clock within Cicada's [tolerance](../setup/advanced.mdx#signed-request-timestamps), a second by default. Keep it on NTP.
- A signing key has the rights of its user, like an API key. An admin's signing key works wherever an admin key is needed below. There is no `cicada_signing_key` resource, since creating a key requires a login session with a recent login.

<details>
<summary>Replays, redirects, path prefixes, and the body limit</summary>

- Cicada refuses a signature it has already seen, so the provider signs every request anew right before sending it. Redirects are not followed with any credential and are reported as errors, so no credential is ever sent to where a redirect points.
- The signature covers the request's path relative to `address`. Behind a proxy serving Cicada under a path prefix, which the proxy must strip, set `address` with the prefix.
- Cicada reads at most 2 MiB of a signed request's body (`413` otherwise), which only a very large secret or file comes near.

</details>

## Resources and data sources

Every resource below has a data source except `cicada_environment_env_file`, `cicada_filesystem_folder`, and `cicada_builtin_role`. The `cicada_role` data source reads the built-in roles too. `cicada_environments` enumerates the environments. A data source finds a record by `id` or by name, while `cicada_device` and `cicada_onboarding_key` accept the `id` only. `cicada_node` with `interpolated = true` renders a file with its secrets filled in, ready to hand to another provider.

```hcl
data "cicada_node" "env" {
  filesystem   = cicada_filesystem.app.id
  path         = "/app.env"
  interpolated = true
  # By id or path. A child environment brings its ancestors' secrets along beneath its own.
  environments = [cicada_environment.prod.id]
}

data "cicada_environment" "prod" {
  path = "app/prod" # `name` alone only finds a root environment
}
```

- The `cicada_secret` data source looks a secret up only in the environment that holds it, never an inherited one.
- The `cicada_login_provider` and `cicada_trusted_issuer` data sources need an admin key, since the listings carry the configuration. So does `cicada_supporter_key` (the key's own request), while `cicada_supporter_branding` is readable by every user. Those two accept no arguments, since Cicada holds one key and one branding per Cicada.
- Data sources also expose the state the resources leave out, for checks written in Terraform. That covers a device's `mounts` (live) and `public_key_details` (each key's `created_at` / `expires_at`), a filesystem's sync status (`synced_commit`, `last_sync`, `last_error`), a provider's `serves`, `credential_set`, and `last_sync`, an encryption key's `self_loading`, a user's `password_set`, `totp`, `passkey`, `external_skip_2fa`, `external_logins`, and `workload` (with its `last_subject`), and a trusted issuer's `rules` in full.

<details>
<summary>Ambiguous names, keys awaiting initialization, and archived records</summary>

- A name lookup that matches several records is an error naming them, never an arbitrary pick. Secret mapping names are unique per environment only, and login provider and trusted issuer names not at all. Narrow it (the mapping's `environment`, the login provider's `slug`) or look the record up by `id`.
- An `interpolated` `cicada_node` read fails with `409`, naming the key, when a secret the file uses has an encryption key awaiting initialization. It does not fall back to an inherited value, a mapping, or the `:-` default ([Missing secrets](../templates.md#missing-secrets)).
- Data sources refuse archived records (`not found (archived)`). A resource archived outside Terraform reads as gone, so the next plan recreates it. To a non-admin key an archived record is a `404` like a missing one, with the same outcome.

</details>

### Policies

`cicada_policy` grants groups [roles](../access-control/index.md#roles) and [capabilities](../access-control/index.md#capabilities) over [scopes](../access-control/index.md#scopes). `secret:read` reveals the secrets' values (secret reads, env file exports, Vault API reads, and interpolation), not just their use in files. A group reads the environment and the filesystem named like it without a `cicada_policy` ([implied access](../access-control/index.md#implied-access)). Policies are for anything named otherwise, for write access, and for managing Cicada itself.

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
  # app and every environment below it, current and future
  environments = [cicada_environment.app.id, "${cicada_environment.app.id}/*"]
}

resource "cicada_policy" "cert_readers" {
  name         = "cert-readers"
  groups       = ["cert-readers"]
  capabilities = ["file:read"]
  # the certs folder of tls and everything below it, current and future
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

- `roles` accepts built-in roles by name and [custom roles](#roles) by id, such as `cicada_role.release_manager.id`. `capabilities` accepts any capability of the catalog, on top of the roles'. [Roles and Capabilities](../access-control/roles-and-capabilities.md) lists both. The provider checks capability names at plan time. Cicada refuses an unknown role, and a built-in role given by its id.
- `environments` / `filesystems` / `encryption_keys` / `providers` are sets of ids, and `managed_groups` a set of group names. Each accepts `["*"]` alone for every one, current and future. `groups = ["*"]` applies the policy to all clients.
- `environments` also accepts [subtree entries](../access-control/index.md#environment-subtree-entries), an environment id followed by `/*`. The provider checks the entries at plan time. A subtree entry by path, or one in another scope, is refused.
- `filesystems` also accepts [path entries](../access-control/index.md#filesystem-path-entries), a filesystem id followed by `/` and a path inside it. `"<id>/<path>"` covers the node at the path, and `"<id>/<path>/*"` everything below the folder at the path, current and future, but not the folder itself. The provider checks the entries at plan time. `"<id>/*"` is refused, write the id. So are a trailing slash, an empty, `.`, `..`, or `*` component, and a path entry in another scope.
- Each capability applies to the scope of its kind. A capability in `capabilities` without a scope of its kind is refused, unless it is global. One from a role reaches nothing then.
- `encryption_keys` scopes the [`encryption_key:`](../access-control/roles-and-capabilities.md#encryption-keys) capabilities. `encryption_key:wrap` gives users the WrapKey / UnwrapKey api of keys holding the [kms flag](../encryption.md#cicada-as-a-kms). This Cicada then acts as a KMS for other Cicadas. A device never holds `encryption_key:wrap`.
- A grant on `app/prod` covers `app/prod` alone. Its merged reads return what it inherits from `app`, while `app` itself stays out of reach. Granting `app` grants nothing below it. See [Environment subtree entries](../access-control/index.md#environment-subtree-entries).
- A subtree entry applies the policy's grants, writes included, below an environment. `"${cicada_environment.app.id}/*"` covers every environment below `app`, at any depth, current and future. It does not cover `app` itself. The `app_team` policy lists both.
- A path entry grants a folder or a file alone. `"${cicada_filesystem.tls.id}/certs/*"` covers the files below `certs`, those the `certs` folder resource syncs there later included, and nothing else of `tls`. The `cert_readers` policy reads that folder alone, and its devices mount it with `remote=certs`. See [Single writer, many readers](../access-control/index.md#single-writer-many-readers).
- The [delegation rules](../access-control/index.md#delegation) apply. The provider's user cannot write a policy granting more than it holds. It writes only the policies whose `groups` all fall within its `managed_groups`.
- `role_names` and `effective_capabilities` are computed. The data source also exposes `filesystem_names` / `environment_names` / `encryption_key_names` / `provider_names`, resolved on every read so they follow renames. A subtree entry's name is its path followed by `/*`, as in `app/*`. A path entry's name is the filesystem's name followed by the path, as in `tls/certs/*`.
- A new install has the [base policy](../access-control/index.md#the-base-policy) outside your state. Import it (`tofu import cicada_policy.base <id>`) to manage it, or leave it alone.

### Roles

`cicada_role` manages a [custom role](../access-control/index.md#custom-roles). Policies grant it by its `id`, next to the built-in roles they grant by name. `cicada_builtin_role` takes over one [built-in role](../access-control/index.md#built-in-roles) instead, and sets its capabilities in code.

```hcl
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
  roles          = ["writer", cicada_role.release_manager.id] # built-in by name, custom by id
  environments   = [cicada_environment.prod.id]
  filesystems    = [cicada_filesystem.app.id]
  managed_groups = ["prod-servers"] # the devices device:command reaches
}

# Users also list providers and encryption keys by name.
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
```

- A `cicada_role` holds capabilities alone, never other roles. The provider checks their names at plan time. Cicada refuses a built-in role's `name` with `400`.
- Creating a `cicada_role` requires [`role:create`](../access-control/roles-and-capabilities.md#role-capabilities), and grants nothing until a policy grants it. Updating one requires `role:update`, and `policy:update` reaching every policy granting the role. A capability change also needs what it adds to those policies, on their scopes (see [Subset](../access-control/index.md#delegation)).
- Destroying a `cicada_role` deletes it. Cicada refuses that with `409` while a policy still grants the role. Terraform changes the `cicada_policy` resources referencing it first.
- `cicada_builtin_role` names the built-in role in `name`. Its `description` and `capabilities` replace the role's, and an attribute left out keeps the role's current value. It requires `role:update`, under the same rule.
- While the resource manages the role, its `auto_update` is `false`. Cicada stops resetting the role at startup, so Cicada upgrades leave it as configured.
- Destroying a `cicada_builtin_role` resets the role to Cicada's definition, which Cicada keeps current again. To keep the override instead, drop the resource from the state (a `removed` block with `destroy = false`).
- The `cicada_role` data source reads a custom role by `id` or name, and a built-in role by name.

<details>
<summary>Resets on destroy, resets outside Terraform, and renamed built-in role resources</summary>

- The reset on destroy follows the subset rule too, since it adds back what the configuration left out. A caller lacking that gets `403`, and the role stays as configured.
- A reset outside Terraform, on the **Roles** page, turns `auto_update` on. The next apply turns it off again. It applies the configured attributes anew, and keeps the rest as they are then.
- Changing `name` replaces the resource. The previous role is reset, and the new one overridden.
- A `cicada_role`'s computed `policies` lists the ids of the policies granting it, Terraform's or not.

</details>

### Environment tree

Environments form a tree. `parent` nests one under another by the parent's `id`. `name` is the leaf name, unique among siblings. The computed `path` (`app/prod`) is how interpolation, lookups, and the Vault API address it. A child inherits its parent's secrets. Interpolation, mounts, and the Vault API reading `app/prod` see `app`'s secrets beneath its own.

```hcl
resource "cicada_environment" "app" {
  name = "app"
}

resource "cicada_environment" "prod" {
  name           = "prod"                    # path: app/prod
  parent         = cicada_environment.app.id # the id; a path here is refused at plan time
  encryption_key = cicada_encryption_key.main.id
}
```

- Resources accept the `id`: `parent`, `cicada_secret.environment`, `cicada_secret_mapping.environment`, and `cicada_policy.environments`. Data sources accept the `id` or the path: the `cicada_node` data source's `environments`, the `cicada_secret` data source's `environment`, and the `cicada_environment` data source's `path`.
- Renaming or reparenting moves the whole subtree in place. A rename requires [`environment:rename`](../access-control/roles-and-capabilities.md#environments) and a reparent `environment:move`, each on every environment in the subtree. A reparent also requires `secret:read` on each of them. Cicada refuses (`409`) to destroy an environment that still has children.
- `cicada_environment_env_file` only ever manages the environment's own secrets, never inherited ones.

<details>
<summary>Stale descendant paths and values known after apply</summary>

After renaming or reparenting an environment, its descendants' `path` in state is stale until the next refresh, because they are not part of that apply. The next plan reports them changed outside Terraform. Reference child environments by `id` where the value matters within the apply, and record the new paths with `tofu apply -refresh-only` (or the next apply) afterwards.

A resource updated in an apply plans the attributes another resource may change in the same apply as known after apply. These are an environment's `path`, a secret's or secret mapping's `environment_name`, a secret's or node's `encryption_key`, and a filesystem's `link`.

</details>

### Secrets and env files

`cicada_secret` manages one secret, encrypted under its environment's key. `cicada_environment_env_file` manages an environment's own secrets in bulk from `.env` text, typically a gitignored file next to the configuration.

```hcl
resource "cicada_secret" "db_password" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.prod.id # an env_... id
  data        = var.db_password            # sensitive
}

resource "cicada_environment_env_file" "prod" {
  environment = cicada_environment.prod.id
  env_file    = file("${path.module}/.env")
  # true makes the file authoritative: secrets missing from it are deleted.
  # Keep false next to cicada_secret resources the file must not touch.
  delete_unlisted = false
}
```

- Secrets are unique by `name` + `environment`. The computed `environment_name` reports the environment's path.
- In the env file, `#` comment lines directly above an entry are the secret's description. Only secrets whose value or description changed are written. Inherited entries are never part of it, since it reads the environment `local_only`.
- When replacing existing `cicada_secret` resources with an env file, drop them from state (a `removed` block with `destroy = false`) instead of destroying them. Otherwise the destroys may land after the file is written and delete the secrets it just wrote. The same goes for `cicada_node` resources replaced by a `cicada_filesystem_folder`.

<details>
<summary>Secrets in an environment archived outside Terraform</summary>

- A secret whose environment was archived outside Terraform accepts no writes (`400`, restore the environment first). The plan that recreates the environment cannot move the secret into it. Restore the environment, or drop the secret from state.

</details>

### Files and folders

`cicada_node` manages one file or folder. `cicada_filesystem_folder` manages a folder's files at once, from inline strings or a local folder via `fileset()`. File `data` is stored un-interpolated and is not marked sensitive, so diffs stay readable. Wrap it in `sensitive()` when the template itself is secret.

```hcl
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
  data       = "DB_PASSWORD={{DB_PASSWORD}}\n"
}

# Mirror a local folder: fileset() lists it, file() reads each file.
resource "cicada_filesystem_folder" "site" {
  filesystem = cicada_filesystem.app.id
  path       = "site" # created with its ancestors when missing
  files = {
    for f in fileset("${path.module}/site", "**") :
    f => file("${path.module}/site/${f}")
  }
  permissions     = { "deploy.sh" = "0755" }
  interpolation   = { "nginx.conf" = "Disabled" }
  delete_unlisted = true # the local folder is the source of truth for `site`
}
```

- Folders and files default `checkpointing` / `interpolation` to `Inherit` from the filesystem. Changing a node's `filesystem` or `kind` replaces it, and destroying a folder is recursive.
- A node's `perm` and a folder's `permissions` entries are octal strings of 3 or 4 digits, at most `7777` (the permission bits with setuid, setgid, and sticky). They are checked at plan time, and Cicada refuses anything above with `400`.
- `cicada_filesystem_folder` writes only the files whose contents, permission, or interpolation mode changed. `permissions` / `interpolation` keys must name paths in `files`. Files without an entry reset to no perm (delivered `0600` by tmpfs mounts) / `Inherit`. A folder is either declared this way or built from `cicada_node` resources, not both.
- `delete_unlisted = true` makes the declaration authoritative for the folder. Unlisted nodes are archived, the topmost node with its subtree. Destroying archives the declared files and prunes the folders they implied once emptied, never the target folder itself.
- In `EnvVar` interpolation mode write placeholders as `$${SECRET}`, since Terraform claims the `${...}` syntax for itself.
- A `cicada_node` requires [`file:create`](../access-control/roles-and-capabilities.md#files) covering its path, `file:update` for its settings, and `file:delete` to destroy it. A `name` change requires `file:rename` and a `parent` change `file:move`. Each also requires `file:read` on the node, a folder's subtree included, and `file:create` covering the new path. A `cicada_filesystem_folder` requires `file:read` covering the target folder and everything below it, then `file:create`, `file:update`, and `file:delete` covering what the apply changes. See [Naming](../access-control/index.md#naming).

### Users

`cicada_user` manages a local user. A key holding the [`user:`](../access-control/roles-and-capabilities.md#users) capabilities manages users without admin within its [managed groups](../access-control/index.md#identity-scope). Elevating one, or managing an admin user at all, requires an admin key.

```hcl
resource "cicada_user" "deployer" {
  username = "deployer"
  password = var.deployer_password # 8 characters up to 72 bytes; sent at creation only
  groups   = ["deployers"]
  # admin = true  # needs an admin key
}
```

- `password` is only sent at creation. Changing it (or `avatar`) replaces the user. Removing it from the configuration keeps the stored password and the user. That is an in-place update that only drops it from the state, since no request sets or clears another user's password.
- `password_wo` keeps the password out of the state ([Write-only credentials](#write-only-credentials)). It is only sent at creation too. Changing `password_wo_version` from one version to another replaces the user. Setting a version on an existing user (moving `password` to `password_wo`, or after an import) keeps the user and its stored password, with a plan warning.
- A user created without `password` cannot log in. No request sets another user's password, and a login through an external provider never adopts an existing user. It signs up a user of its own. Users who log in through a provider are created by their first login, not by Terraform.
- Creating a user with `admin` set, flipping the flag, and any update or delete of an **admin** need an admin key (`403` otherwise). Users without admin are fine with the `user:` capabilities. The provider sends `admin` only when it changes, so renaming or regrouping a user without admin does not need the admin key.
- `admin` defaults to `false`. Removing it from the configuration demotes the user, so an imported admin needs it set in its config to stay one.
- Cicada keeps at least one enabled admin. Demoting, disabling, or destroying the last one is refused with `409`.
- `cidr_whitelist` (also on `cicada_device` and `cicada_onboarding_key`) is validated at plan time. Each entry is a CIDR range (`10.0.0.0/8`) or a bare ip (`10.0.0.1`), with no surrounding whitespace ([Source IP whitelists](../access-control/index.md#source-ip-whitelists)).

<details>
<summary>Password rules, workload users, and the provider's own user</summary>

- A password is 8 characters up to 72 bytes. bcrypt ignores the rest, so Cicada refuses longer ones with `400`. Characters outside ASCII take 2 to 4 bytes each. No control characters (tabs, newlines).
- It is checked at plan time whenever the apply would create the user, so a replacement never deletes the old user and then fails.
- A user kept by the plan is not checked, so an existing user never fails a plan over its password.
- A replacement forced with `-replace` or a taint is checked too. Terraform plans the new user of a replacement as a create, with no prior state, which the provider checks like any create.
- The user of a [workload identity](../setup/authentication.mdx#trusted-issuers) rule cannot be imported. The rule's first exchange creates it, and removing the rule deletes it. Its groups and enabled state follow the rule and its issuer. It is never an admin. Cicada refuses edits of `groups`, `enabled`, and `admin` on the user with `400`. Manage it through its `cicada_trusted_issuer` rule.
- The provider's own user cannot whitelist itself out (`400`), nor change its own `enabled` or `admin`. Cicada drops those from the update and applies the rest, and the apply fails saying so.

</details>

### Devices and onboarding keys

`cicada_onboarding_key` is the credential new Periphery devices start with. They come up in its `groups`, with what those are [granted](../access-control/index.md#implied-access). `cicada_device` registers a device whose key pair you made yourself.

```hcl
resource "cicada_onboarding_key" "app" {
  name                    = "app-onboarding"
  groups                  = ["app-servers"]
  device_key_max_age_secs = 90 * 24 * 60 * 60 # onboarded devices' keys expire after 90 days
}

output "onboarding_key" {
  value     = cicada_onboarding_key.app.private_key # returned once; pass as CICADA_ONBOARDING_KEY
  sensitive = true
}

# The device's own key pair, generated on the device:
#   openssl genpkey -algorithm ed25519 -out device.key
#   openssl pkey -in device.key -pubout   # the base64 line is the key
resource "cicada_device" "manual" {
  name             = "manual-device"
  public_keys      = [var.device_public_key]
  groups           = ["app-servers"]
  key_max_age_secs = 30 * 24 * 60 * 60
  lifecycle {
    ignore_changes = [public_keys] # a Periphery rotating its key changes the list
  }
}
```

- `public_keys` is the device's full key list (at least one). They are Ed25519 public keys in base64 SPKI, checked at plan time, from the device's own key pair.
- A Periphery that [rotates its own key](../setup/connect-devices.mdx#key-rotation), on its interval or because of `key_max_age_secs`, changes the list on the server. Give such a device `lifecycle { ignore_changes = [public_keys] }`, or leave rotation off for Terraform-keyed devices.
- `key_max_age_secs` and `device_key_max_age_secs` set [key expiry](../setup/connect-devices.mdx#key-expiry). They are validated at plan time (`0` for never, otherwise 3600 up to 100 years).
- `delete_after_disconnect_secs` and `device_delete_after_disconnect_secs` make devices [ephemeral](../setup/connect-devices.mdx#ephemeral-devices). They are validated at plan time too (`0` keeps them, otherwise 600 up to 100 years). A device Cicada deleted is recreated on the next apply.
- `rule_id` binds an onboarding key to a trusted issuer rule instead of a key pair, so devices [onboard with a platform token](../setup/connect-devices.mdx#onboard-with-a-platform-token). `private_key` and `public_key` stay empty. `issuer_id` is taken from the rule unless given, and one without a `rule_id`, or a `private_key` with them, is refused at plan time. There is one key per rule. Adding or removing the rule replaces the key, while a bound key moves to another rule in place.
- `private_key` is returned only at creation (empty for a bound key) and kept (sensitive) in state. `expires` cannot be changed after creation. Leave `private_key` out to have Cicada generate the key. A key of your own is PKCS#8 of an Ed25519 key (PEM or base64 DER, eg. from `openssl genpkey -algorithm ed25519`) or exactly 32 raw bytes. [Recovery keys](../setup/connect-devices.mdx#recovery-keys) have no resource. They are single-use credentials that would otherwise sit in state, so create them on the device page.

<details>
<summary>Refused public keys and onboarding key material</summary>

- A public key another credential holds is refused with `409`. That includes an onboarding key's, whose private key every onboarding Periphery is handed, and a user's signing key.
- An onboarding `private_key` other than PKCS#8 of an Ed25519 key or exactly 32 raw bytes is refused at plan time, as Cicada refuses it with `400`. A shorter raw value would be zero padded into the key, a phrase anyone can guess. A value reading as a key file's path is no key.

</details>

### Encryption keys and rotation

`cicada_encryption_key` manages a key of any kind, with `External` implied when `provider_id` is set. Cicada refuses to delete a key still referenced by active data, so always set `create_before_destroy`. A replacement then creates the new key, re-points every reference, and deletes the old one.

```hcl
resource "terraform_data" "main_key_version" {
  input = 1 # bump to rotate the key: the next plain apply replaces it
}

resource "random_bytes" "main" {
  length = 32
  # New material with each version: the same material under a new key rotates nothing
  lifecycle {
    replace_triggered_by = [terraform_data.main_key_version]
  }
}

resource "cicada_encryption_key" "main" {
  name = "main-v${terraform_data.main_key_version.input}" # names are unique, and both keys briefly coexist
  kind = "Memory"
  # The material, required for a Memory key: base64url, the alphabet Cicada accepts
  key     = replace(replace(random_bytes.main.base64, "+", "-"), "/", "_")
  default = true
  app     = true # the app key; setting or changing it needs an admin key
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.main_key_version]
  }
}
```

| Flag      | Effect                                                                                                                                                                   | Key needed to change it                                                                                                                                             |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `default` | The key Cicada picks when a filesystem or environment names none. Removed from any other holder                                                                          | `encryption_key:update`                                                                                                                                             |
| `app`     | Makes it the [app key](../encryption.md#app-secrets). Every app secret (users' TOTP secrets, login provider client secrets) moves onto it. Removed from any other holder | Admin                                                                                                                                                               |
| `kms`     | Flags the key for the [WrapKey / UnwrapKey API](../encryption.md#cicada-as-a-kms) other Cicadas' Cicada providers wrap their keys under. Survives archiving              | `encryption_key:custody` on the key, to set and to unset (unsetting cuts the wrapped keys off), and to destroy a flagged key. On every key, to create a flagged key |

- Updates in place: `name`, `default`, `app`, `kms`, `cipher` (`XChaCha20Poly1305` or `Aes256Gcm`, see [Ciphers](../encryption.md#ciphers)), a `Disk` key's `path` (with an admin key, like every file on the Cicada host) and an `External` key's `provider_id`. `kind`, `key`, `key_id`, and an `External` key's `path` force a replacement.
- A `name` change requires `encryption_key:rename`. Another Cicada may name the key in its `WrapKey` / `UnwrapKey` calls.
- An update sends only the attributes that changed. A rename alone therefore requires `encryption_key:rename` alone, and no `encryption_key:update`. The same holds for a `cicada_filesystem` and `filesystem:rename`.
- A `cipher` change re-encrypts everything under the key, see [Ciphers](../encryption.md#ciphers). An update sends `cipher` only when it changes, or to finish an unfinished re-encryption. A re-encryption failing part way fails the apply, with the new cipher saved. The computed `unconverted_items` then counts the items left on another cipher, and the next plan sends the cipher again to finish.
- A [`Memory` key](../encryption.md#memory-keys) is created with its material as `key`, or with `keep_generated_key = true`, which keeps the material Cicada generates in the state as `generated_key`. With neither it is refused at plan time: Cicada would otherwise generate the material and return it only in the create response, which Terraform keeps only when asked, so the next Cicada restart would lose the data. Either way the material stays in the state (sensitive). It is what Initialize needs after every restart (`tofu output` a sensitive output of `key` or `generated_key`). `key` is checked at plan time: 32 bytes, base64url, padded or not.
- Rotate by bumping the version in `terraform_data.main_key_version`. Its `replace_triggered_by` makes a plain `tofu apply` replace the key, in CI as anywhere (see [Rotation](../encryption.md#rotation)). Terraform creates the new key, updates every `encryption_key` reference (Cicada re-encrypts the data envelopes and checkpoints under it), then deletes the old key last. The name carries the version, since names are unique and both keys briefly coexist. A `Disk` key with an explicit `path` and a `Vault` key carry it in their `path` too, since they load what is already stored there. A `Memory` key's `random_bytes` uses the same trigger, since the same material under a new key rotates nothing. Without a version, `tofu apply -replace=cicada_encryption_key.main` rotates by hand after a name change. A `name` change alone only renames.
- `app` and `kms` are sent only when they change, so other edits of the key work without an admin key or custody. Set `app` on at most one managed key, since each apply would otherwise remove the flag from the other.
- A new install already has the **Local** [first key](../encryption.md#the-first-key), holding `default` and `app`, outside your state. Import it (`tofu import cicada_encryption_key.local <id>`) to manage it, leave it alone, or give it another name in the UI before creating a managed key named `Local`. That name is otherwise refused as a duplicate (`409`). A managed key with `default = true` or `app = true` removes the flag from it. To run an install with only managed keys from the start, set `CICADA_SKIP_FIRST_KEY_CREATION=true` on Cicada before its first start.

<details>
<summary>Plan-time refusals, imported Memory keys, and External key backups</summary>

- Refused at plan time: removing a `Disk` key's `path` (Cicada keeps the stored one) or an `External` key's `provider_id`, a `path` on a `Memory` or `Database` key, and `provider_id` or `key_id` on a key that is not `External`.
- A `Memory` key the plan keeps, such as an imported one, plans without `key`. Adding `key` replaces it. With `create_before_destroy` the new key takes over every reference while Cicada still has the old one loaded, which moves the data off a key whose material nobody holds.
- The generated key an `External` key's create response carries, the disaster-recovery copy for Initialize, is kept only on request. `keep_generated_key = true` puts it in the state as the sensitive `generated_key`, so [protect the state accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data). The same flag lets a `Memory` key be created without `key`, its generated material kept the same way. Alternatively set `key` on a `Barbican`, `Vault` (used when the KV secret does not exist yet) or `Cicada` provider to hold one. `OvhKms` keys are generated inside the KMS, so there `keep_generated_key` is the only way to a backup.
- A `Vault` key whose `path` already holds a key adopts that key, which needs an admin key (`403` otherwise), since the create returns its material. A new location works without an admin key.

</details>

<details>
<summary>Rotations that fail part way, app key moves, and destroying keys</summary>

- An environment or filesystem rotation that fails part way (a secret or node whose previous key awaits initialization, or whose KMS is unreachable) fails the apply with the new key saved. The computed `unrotated_secrets` / `unrotated_nodes` counts what kept a previous key. While the count is nonzero, every plan updates the environment or filesystem, with a warning, to save its key again. The next apply after fixing the cause finishes the rotation. An app key move is different, since a re-apply does not finish it (see below).
- An app key move that fails part way keeps the flag on the key and leaves the rest of the app secrets on their previous keys. An update reports it as an error, a create as a warning (the key exists either way), and the computed `unrotated_app_secrets` counts what is left. Since the key keeps the flag, the next refresh reads `app = true` back and the plan shows no change. A re-apply therefore does not finish the move. Once the cause is fixed, finish it on the key's page (_Finish Move_) or with `UpdateEncryptionKey` `{ "id": ..., "app": true }`. A replacement of the app key takes the flag as it is created, and the old key's delete is refused while secrets remain on it.
- Destroying archives (filesystems, nodes, environments, secrets, providers, keys). Archived records do not keep their encryption key from archiving, so a `tofu destroy` of a whole configuration archives the key too, after everything encrypted under it. They still reference it. Restoring one needs the key restored first (`409` otherwise), and the key can only be purged once they are.
- A key holding [app secrets](../encryption.md#app-secrets) (users' TOTP secrets, login provider client secrets) stays in use whatever the archive holds. Those secrets land on the key with `app = true`. When none has it, they land on the default key when it loads by itself at startup, otherwise on the newest key that does, so often on the one Terraform manages. Make another key the app key, which moves them all, or bulk move them onto another key (`RotateEncryptionKey`, or the key's page), or have the users unenroll and delete the providers. Then destroy again. Destroying the app key needs an admin key.
- `External` keys live on a `cicada_provider`. Its kind decides which KMS holds them, and it cannot be destroyed while keys remain on it. Every load of a key goes through its provider, which is handed the key's location (or wrapped material). Moving a key to another `provider_id` therefore needs `encryption_key:custody` on it, and `provider:attach` on the new provider. `provider_id` goes out only when it changes. So does changing the `endpoint`, `auth_endpoint`, `credential_id`, Vault `namespace` / `kv_mount` / `auth_mount`, or inline credential parts of a `cicada_provider` any key lives on, archived ones included, on every key there. Path attributes always need an admin key. A new namespace or KV mount relocates every key, see [Providers](#providers). A new `encryption_key` alone works with `provider:update` (see [Providers](#providers)). Where a key guards the login providers' client secrets (the app key, a key a client secret rests under, or a key either loads through), every update but a rename of a `cicada_provider` it loads through needs one.

</details>

### Providers

`cicada_provider` holds a connection, an endpoint plus a credential, that other records point at through their `provider_id`. Its `kind` decides what it serves: `OvhKms` serves `External` encryption keys, `Barbican` and `Vault` serve encryption keys and secret mappings, `Cicada` (another Cicada) serves encryption keys, secret mappings, and sourced filesystems, and `Git` serves sourced filesystems. The computed `serves` lists them. Creating a Vault, Barbican, or Cicada provider verifies the credential against the remote, which must be reachable from Cicada at apply time. Every kind, each with every authentication method, is shown on the [Providers](../providers.md) page.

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
  mode        = "Map" # the KV secret at `path` holds every name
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

- A `provider_id` naming a provider whose kind does not serve the resource is refused with `400` by Cicada. `cache_ttl_secs` is taken by the kinds serving secrets, `poll_interval_secs` by the kinds serving filesystems, and each is refused on the others at plan time.
- An inline `credential` (and `certificate` / `certificate_key` on `OvhKms`) is encrypted under `encryption_key`, the bootstrap key, or under the default key when it is left out, which the state then records. Fields naming a file on the Cicada host need an admin key (`403` otherwise). Cicada reads the file and sends a credential file's contents to the endpoint. These fields are `token_path`, `jwt_path` (a workload identity token file), `certificate_path` / `certificate_key_path` on `OvhKms`, a `Git` `endpoint` that is not an `https://` URL (a local path or `file://`), and a `Disk` key's `path`. They are sent only when they change. A rename or a new poll interval therefore requires `provider:update` alone. Removing a path needs no admin key either, only `provider:connect`. On a provider encryption keys live on it also requires `encryption_key:custody` ([Paths on the Cicada host](../access-control/index.md#paths-on-the-cicada-host)).
- While encryption keys live on a provider, archived ones included, any change to its connection or credential needs `encryption_key:custody` on every one of them. That includes a `Vault` provider's `namespace` / `kv_mount` / `auth_mount`. A rename does not ([Encryption keys and rotation](#encryption-keys-and-rotation)).
- Changing `endpoint`, a `Barbican` or `OvhKms` provider's `auth_endpoint`, or a `Cicada` provider's `credential_id` sends the credential from the configuration along in the same update. Cicada never sends a stored credential to a new endpoint and refuses the change with `400` otherwise ([Changing a provider's endpoint](../providers.md#changing-a-providers-endpoint)). The credential is the inline `credential` (with `certificate` / `certificate_key` on `OvhKms`), or the path attributes, which then need an admin key even when unchanged.
- A `Vault` provider reaches a namespaced Vault with `namespace`, sent as `X-Vault-Namespace` with every request, the AppRole login included. Use `admin` on HCP Vault Dedicated, or a Vault Enterprise namespace. A KV v2 engine mounted at a nested path needs `kv_mount` (eg. `teams/a`). A mapping's or an `External` key's `path` is then the location under it, while unset the path's first segment names the mount. An AppRole auth method mounted elsewhere than `auth/approle` needs `auth_mount`. Each is optional and refused on the other kinds.
- Changing `namespace` or `kv_mount` rewrites no stored path. Every mapping's `path` is read in the new namespace or with the new mount from then on, and every key living on the provider is relocated, archived ones included. Each is read at its `path` with the new setting, so a key whose secret was not moved there in Vault first fails to load. Keys already loaded stay in memory until Cicada restarts or they are uninitialized. The plan warns about such a change while keys live on the provider, and it needs `encryption_key:custody` on them then ([Vault keys](../encryption.md#vault--openbao-keys)).
- A `cicada_secret_mapping` is verified against its store when it is created and whenever `provider_id`, `mode`, or `path` changes. The store must be reachable at apply time then, and a failed check (`400`) changes nothing. A rename or a new `environment`, `position`, or `field` never contacts the store.
- `poll_interval_secs` is `0` (manual refresh only) up to `3153600000` (100 years). Cicada refuses a larger one with `400`. Changing the provider's endpoint or credential syncs every sourced filesystem during the apply. A rename or a new poll interval does not. Destroying archives it, and the sources keep those filesystems locked until it is permanently deleted from the Archive page.
- `kind = "Cicada"` names [another Cicada Core](../providers.md#cicada) as the source of secrets or filesystems, or as the KMS ([Cicada keys](../encryption.md#cicada-keys)). The provider authenticates as a [user of that Cicada](../providers.md#cicada). Either set `credential_id` to its API key (`K_..._K`) with the key's secret as `credential`, or leave `credential_id` unset and give a signing key's private key as `credential` (or `token_path`), or set `jwt_path` for a workload identity.

<details>
<summary>Examples of every kind: Barbican, OVH KMS, and Cicada providers with their mappings, keys, and filesystems</summary>

One authentication method per kind here. Every method a kind accepts is shown in its own section on the [Providers](../providers.md) page.

```hcl
# Barbican: a Keystone application credential; the mapping reads one secret's payload
resource "cicada_provider" "barbican" {
  name           = "openstack"
  kind           = "Barbican"
  endpoint       = "https://keymanager.example.com:9311" # Key Manager
  auth_endpoint  = "https://keystone.example.com:5000"   # Keystone
  credential_id  = var.openstack_app_credential_id       # application credential id
  credential     = var.openstack_app_credential_secret   # or token_path (a file on the Cicada host)
  encryption_key = cicada_encryption_key.main.id
}

resource "cicada_secret_mapping" "barbican_prod" {
  name        = "barbican-prod"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.barbican.id
  mode        = "Map"          # the payload of the secret `path` names holds every name
  path        = "app-prod-env" # in Path mode a name prefix instead ("app/prod/"), each name its own secret
}

resource "terraform_data" "barbican_key_version" {
  input = 1 # bump to rotate the key
}

# Barbican as the KMS: the master key is stored as a Key Manager secret under the key's name
resource "cicada_encryption_key" "barbican" {
  name        = "barbican-key-v${terraform_data.barbican_key_version.input}"
  provider_id = cicada_provider.barbican.id # nothing to name: no `path` or `key_id`; `key` is optional
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.barbican_key_version]
  }
}

# OVH KMS: the master key is generated inside the KMS and stored wrapped by a service key
resource "cicada_provider" "ovh" {
  name           = "ovh-kms"
  kind           = "OvhKms"
  endpoint       = "https://eu-west-rbx.okms.ovh.net" # regional KMS REST endpoint
  kms_id         = var.okms_domain_id                 # okms domain id; fixed at creation
  credential     = var.okms_token                     # a bearer token, or certificate + certificate_key (mTLS, PEM)
  encryption_key = cicada_encryption_key.main.id
}

resource "terraform_data" "ovh_key_version" {
  input = 1 # bump to rotate the key
}

resource "cicada_encryption_key" "ovh" {
  name        = "ovh-key-v${terraform_data.ovh_key_version.input}"
  provider_id = cicada_provider.ovh.id
  key_id      = var.okms_service_key_id # the service key wrapping the master key; no `path`, and no `key`
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.ovh_key_version]
  }
}

# Cicada: another Cicada as the source of secrets and filesystems, and as the KMS, reached as one of its users
resource "cicada_provider" "upstream" {
  name           = "upstream"
  kind           = "Cicada"
  endpoint       = "https://cicada.upstream.example.com"
  credential_id  = var.upstream_api_key    # K_..._K; omit for signing key auth
  credential     = var.upstream_api_secret # S_..._S, or the signing key's private key
  encryption_key = cicada_encryption_key.main.id
}

resource "cicada_secret_mapping" "upstream_prod" {
  name        = "upstream-prod"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.upstream.id
  mode        = "Map"      # the only mode for Cicada
  path        = "app/prod" # the remote environment, by id (preferred) or path
}

resource "cicada_filesystem" "mirror" {
  name        = "mirror"
  provider_id = cicada_provider.upstream.id
  repo        = "fs_01m0..." # the remote filesystem, by id (preferred) or name; no git_ref
  subpath     = "web"        # optional, defaults to the remote root
  # source_environments = ["env_01m0..."] # rendered contents: the remote fills the secrets in
}

resource "terraform_data" "wrapped_key_version" {
  input = 1 # bump to rotate the key
}

resource "cicada_encryption_key" "wrapped" {
  name        = "wrapped-key-v${terraform_data.wrapped_key_version.input}"
  provider_id = cicada_provider.upstream.id
  key_id      = "enckey_01m0..." # the remote key holding the kms flag, by id (preferred) or name; no `path`
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.wrapped_key_version]
  }
}
```

</details>

<details>
<summary>Endpoint changes, bootstrap key moves, Vault mount rules, and the Cicada kind</summary>

- On an endpoint change every path attribute is sent, a removed one as a clear, since Cicada wants every stored path covered. A `Git` provider configured without a credential (public repositories) sends `clear_credential` whenever state shows a stored one, as on any other update. Cicada accepts that together with a new endpoint, so the apply moves the provider and drops the stored token rather than failing. Only a token stored outside Terraform that state has not seen yet (`-refresh=false`) still gets the `400`.
- A new `encryption_key` alone sends no credential. The provider moves the stored one onto the new key with `UpdateProviderEncryptionKey`. That works with `provider:update`, or an admin key on a provider the [app secrets](../encryption.md#app-secrets) load through. It never contacts a `Cicada` remote and syncs no sourced filesystem. With the credential, the endpoint, or `credential_id` changing too, the key travels with the credential in the one update.
- A `Vault` provider's `namespace`, `kv_mount`, and `auth_mount` are held to Cicada's rule at plan time. They are written without surrounding slashes or whitespace, and every `/`-separated segment is plain (not empty, `.`, or `..`, without `%`, `?`, `#`, `\`, or control characters). The namespace is printable ASCII. The AppRole mount starts with `auth/` (`auth/team-approle`, since a bare `approle` is refused). None may be empty, so leave it out for the default. Each is sent only when it changes, and a removed one clears it.
- A `Cicada` provider's `endpoint` is the remote Cicada's address, `http://` or `https://`. Prefer https, see the [warning](../providers.md#cicada). `http://` is accepted with a plan warning. `auth_endpoint`, `kms_id`, and the certificate fields do not apply. A Cicada provider always needs a credential or a workload identity. Changing `credential_id` sends the credential along, as an endpoint change does, so with `token_path` it needs an admin key too.
- A `cicada_secret_mapping` on a Cicada provider accepts `Map` mode (the default) and no `field`, with the remote environment's id (preferred) or path as `path`.
- A `cicada_filesystem` sourced from one names the remote filesystem's id (preferred) or name as `repo`, and accepts no `git_ref`. It lists remote environments in `source_environments` for [rendered contents](../filesystems.md#raw-or-rendered-contents). Those hold the remote secrets, so anyone granted the filesystem reads them.
- An `External` `cicada_encryption_key` on a Cicada provider names the remote encryption key as `key_id`. That key must hold the [kms flag](../encryption.md#cicada-as-a-kms) there, and the remote user must hold `encryption_key:wrap` on it (a `cicada_policy` naming the capability and listing the key under `encryption_keys`). The key may bring its own `key` (wrapped as it is), and accepts no `path`.

</details>

### Login providers and trusted issuers

`cicada_login_provider` and `cicada_trusted_issuer` manage the [stored login providers](../setup/authentication.mdx#stored-on-the-database) and [trusted issuers](../setup/authentication.mdx#trusted-issuers). They always need an admin key, and so do their data sources and refreshes, since the listings carry the configuration.

```hcl
resource "cicada_login_provider" "sso" {
  name          = "company-sso"
  kind          = "Oidc"
  provider_url  = "https://sso.example.com/realms/main"
  client_id     = "cicada"
  client_secret = var.sso_client_secret # write-only, sealed under the app key
  groups_claim  = "groups"
  # A CLI holding a user's token from this provider swaps it for a Cicada token at POST /auth/token.
  token_exchange_enabled   = true
  token_exchange_audiences = ["cicada-cli"]
  depends_on               = [cicada_encryption_key.main] # the key with app = true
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

- They send the auth API's own management requests (`/auth/manage/CreateExternalLoginProvider` ... `DeleteTrustedIssuer`), which require an admin's API key or signing key for these alone (see [the API docs](./api.md#auth-and-auth-manage)).
- Neither makes admins. A login provider's `groups_claim` and a rule's `groups` give users groups, and a `cicada_policy` naming a group grants it access ([Policies](#policies)).
- `client_secret` is never read back. `client_secret_wo` keeps it out of the state, see [Write-only credentials](#write-only-credentials). It is stored under the [app key](../encryption.md#app-secrets), never a fallback key. While no key has `app = true`, a provider with a `client_secret` is refused with `409`. Set `app = true` on a `cicada_encryption_key` and give the provider a `depends_on` on that key. The computed `encryption_key` reports the key it rests under and cannot be set. `slug` and `redirect_uri` are what to register at the provider.
- An update sends `client_secret` only when it (or `client_secret_wo_version`) changes, or with a new `provider_url`, which needs the secret again. A secret rotated on the provider's page is therefore not reverted by unrelated updates. Removing `client_secret` from the configuration clears the stored secret. A secret Terraform never held is kept, such as an imported provider's, or one entered on the provider's page while the configuration sets none.
- An issuer's rules keep their identity, and their user, by `name` across updates, so renaming a rule replaces its user. Applying an issuer brings the users of its rules in line, reaching the tokens they already hold. A removed rule's user is deleted, a rule's `groups` apply at once, and disabling a rule (or the whole issuer) disables its user until the rule is enabled again. That is how to switch a workload off.
- Each rule needs a claim identifying the workload (`sub`, `repository_id`). A rule made only of the claims every accepted token carries (`iss`, `aud`, `exp`, `iat`, `nbf`, `jti`) would accept every token of the issuer. It is refused at plan time, and Cicada answers `400`. The same goes for blank claim names, empty patterns, and patterns of only `*`. A workspace holding such a rule fails every plan until the rule gets such a claim.

<details>
<summary>JWT auth, undecryptable client secrets, narrowed claims, failed updates, and URL rules</summary>

- With `jwt` auth both resources only work within the reauthentication window of a fresh login. For a token from token exchange (`POST /auth/token`, the Vault API's JWT login) that window counts from the user's login at the external provider, not from when Cicada issued the token.
- While Cicada cannot decrypt a login provider's stored secret (its encryption key unavailable, such as a `Memory` key awaiting initialization), it refuses an update keeping it with `409`. Make the key available, or enter the secret again on the provider's page.
- Narrowing a rule's `claims` only stops new exchanges. Tokens already issued to workloads it no longer matches keep working until they expire. Disable or remove the rule to cut them off.
- A failed update still records the issuer as Cicada stored it (when it can read it back), since the auth API stores an update before its last step. That keeps the ids of the rules it added, and with them their users, for the next apply.
- Changing a login provider's `provider_url` keeps every user's link to it, since users are matched by their subject at the new address. Only repoint it when the same identity provider moved. For another one, create a new `cicada_login_provider`.
- URLs carrying credentials (`https://user:password@host`) in `issuer_url`, a `JwksUri` issuer's `keys`, a `TokenReview` issuer's `review_url`, `provider_url`, or `redirect_host` are refused with `400`. `keys` therefore only ever holds a URL or a public key set, and is not marked sensitive.
- A `TokenReview` issuer's `review_token` works like a login provider's `client_secret`: stored under the [app key](../encryption.md#app-secrets) (`409` while none is set), never read back, sent only when it (or `review_token_wo_version`) changes or with a new `review_url`, which needs the credential again. `review_token_wo` keeps it out of the state ([Write-only credentials](#write-only-credentials)). An issuer reviewing through `review_device` stores no credential at all.

</details>

### Supporter badge

`cicada_supporter_key` sets the [Mogh supporter key](https://mogh.tech/supporter), which shows the supporter badge in the UI. `cicada_supporter_branding` sets how the badge of an organization's or sponsor's key looks. Cicada holds one of each per Cicada. Both go over Cicada's `/supporter` API, and both always need an admin key.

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

- The key is an [app secret](../encryption.md#app-secrets). It is stored under the app key and never read back, and `key_wo` keeps it out of the state (see [Write-only credentials](#write-only-credentials)). What is read back is the supporter the stored key names (`name`, `tier`, `since`, `covers`, `key_id`, `root_key_id`). `problem` is set when the key stopped verifying under a later Cicada release, which a refresh warns about. Ask Mogh for a key signed by a current root key.
- Branding is for the keys of organizations and sponsors. Cicada accepts one other than the default only while such a key is in use and verifies (`400` otherwise), so give the branding a `depends_on` on the key. The default (an empty resource block) is taken for any key and clears the branding, as destroying does.
- `icon` is an `https://` / `http://` image url, a `/path` on the UI, or the image itself as a `data:image/...;base64,` url (png, jpeg, gif, webp, or svg, at most 256 KiB). `icon_width` is 8 to 240 and `icon_height` 8 to 56 pixels. `link` is a web address. `hide_name` needs an `icon`. What Cicada would trim or refuse fails at plan time, so the state matches the configuration. A branding changed on the Supporter page reads as drift.

<details>
<summary>Refused keys, and keys set outside Terraform</summary>

- Cicada refuses with `400`, changing nothing, a key which does not parse or verify (another app, a root key it does not trust).
- Cicada tells the configured key from one set on the Supporter page since by the key's id. Such a key, or a removed one, reads as gone, and the next apply sets the configured key again. A destroy leaves it alone, since it only removes the key set here. An import (with any id) adopts the stored key, and the first apply sets the configured one.

</details>

### Write-only credentials

Cicada never returns a credential once it is stored, so the provider keeps the value it sent in the state, as its change detector. Sensitive values are hidden from the CLI output only, and sit in plain text in every state file and backend snapshot. With Terraform 1.11 or later, each such attribute has a write-only twin. Terraform hands it to the provider without keeping it in the plan or the state, with a version that is kept in its place.

| Attribute                                                 | Write-only twin                                               |
| --------------------------------------------------------- | ------------------------------------------------------------- |
| `credential` on `cicada_provider`                         | `credential_wo` + `credential_wo_version`                     |
| `certificate` / `certificate_key` on an `OvhKms` provider | `certificate_wo` / `certificate_key_wo` + their `_wo_version` |
| `client_secret` on `cicada_login_provider`                | `client_secret_wo` + `client_secret_wo_version`               |
| `key` on `cicada_supporter_key`                           | `key_wo` + `key_wo_version`                                   |
| `password` on `cicada_user`                               | `password_wo` + `password_wo_version`                         |

```hcl
resource "cicada_provider" "vault" {
  name                  = "vault"
  kind                  = "Vault"
  endpoint              = "https://vault.example.com:8200"
  credential_wo         = var.vault_token # or an ephemeral value
  credential_wo_version = 2               # change it to send a new token
  encryption_key        = cicada_encryption_key.main.id
}
```

- The value is never compared, only its version is. Change the version (eg. increment it) whenever the value changes, or the new value is not sent.
- The plain attributes stay for Terraform before 1.11 and OpenTofu releases without write-only attributes, which refuse the twins at plan time. Moving between the forms is an ordinary update.
- `key` on `Memory` encryption keys and `private_key` on onboarding keys have no twin. The state is the key's backup, what Initialize needs after a restart, or the onboarding key's output.

<details>
<summary>When a twin's value is sent, and where a twin counts</summary>

- Beyond the version, the plain attribute's rules apply, with the version in the value's place. A provider credential goes out when its version changes, on a switch between the two forms and with a new endpoint. A new `encryption_key` alone still moves the stored credential without sending it. A login provider's secret goes out when its version changes or with a new `provider_url`.
- A twin goes with its version and never with its plain attribute, which is refused at plan time. It counts wherever the plain attribute does: a required credential, a provider's bootstrap key, a `Cicada` credential's format, a password's rules.

</details>

### Import and plan-time checks

All resources support `import` by id. Values Cicada would normalize or refuse are checked at plan time, so a bad configuration fails before anything is applied.

```bash
tofu import cicada_filesystem.app fs_01m0...
tofu import cicada_encryption_key.local <id>   # the Local first key, from its page
```

| Check                 | Rule                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Normalized attributes | Surrounding whitespace on names (every resource's), groups, issuer rule claims, endpoints, paths and ids, an empty group, and a trailing slash on a provider endpoint, are refused. The applied value would not match the configured one                                                                                                                                                                                                                                                                                                   |
| Name rules            | Filesystem, node, and environment names are one path component (not `.` or `..`, no `/`). Environment names also refuse `+ , & \| ; ? =`, and filesystem names `, \| ; ?`. Secret names, also each one in an env file, refuse `:` and what env files cannot hold (`=`, line breaks, a leading `#`, or `export `). Secret mapping, encryption key, provider, device, onboarding key, policy, and role names refuse control characters (line breaks, tabs, escapes). Usernames are 1 to 100 of ASCII letters, digits, `.`, `_`, `-`, and `@` |
| Name length           | At most 255 bytes for `cicada_filesystem`, `cicada_node`, and `cicada_environment` (each name is one path component), `cicada_device`, `cicada_onboarding_key`, `cicada_policy`, `cicada_role`, and `cicada_secret_mapping`, and 1024 bytes for `cicada_secret` ([name rules](./api.md#name-rules)). Characters outside ASCII take 2 to 4 bytes each, so a name can hit the cap with fewer characters                                                                                                                                      |
| References            | A path where an `env_...` id is expected (`parent`, `environment`, `environments`), or a name where a `cicada_policy` accepts `fs_...` ids (`filesystems`), is refused. So is a subtree entry (`"<id>/*"`) by path, or anywhere but `cicada_policy.environments`. A path entry (`"<filesystem id>/<path>"`) is refused anywhere but `cicada_policy.filesystems`, and there with `"<id>/*"`, a trailing slash, or an empty, `.`, `..`, or `*` component. An id in capitals is refused too. Cicada reads ids back in lowercase               |
| Everything above      | Passwords, `cidr_whitelist` entries, `public_keys`, key max ages, encryption key material, issuer rule claims, `data` on a folder, a blank or malformed onboarding `private_key` (PKCS#8 or exactly 32 raw bytes), node permissions (at most `7777`), the Vault `namespace` / `kv_mount` / `auth_mount` (Cicada's path rule), and the provider's credential kinds are checked at plan time as described in their sections                                                                                                                  |

- Importing a `cicada_secret` or `cicada_node` never adopts the stored `data`, since the provider only tracks a value it wrote. A config that sets `data` plans one write of that value after the import.
- Fields the API never returns (and the versions of their write-only twins) show as additions on the first plan after an import. The providers re-send `credential` (and `certificate` / `certificate_key`) in place. `key` on encryption keys, `password` on users, and `private_key` on onboarding keys cannot change after creation, so a config setting them schedules a replacement. Leave them out of an imported resource's config to keep it. `password_wo` with its version does not replace an imported user.
- A user's `admin` defaults to `false`. Importing an admin user whose config leaves it out plans a demotion (`admin: true → false`). Set it in the config to keep the user an admin.
- Login providers and trusted issuers import by their auth `id` or their `record_id`. `cicada_filesystem_folder` imports by `<filesystem>` or `<filesystem>:<path>`, `cicada_environment_env_file` by environment id, `cicada_builtin_role` by the role's name or id, and `cicada_supporter_key` / `cicada_supporter_branding` with any id (Cicada holds one of each per Cicada).

<details>
<summary>Read-back creation-only attributes and defaults Cicada picks</summary>

- `avatar` on users and `expires` on onboarding keys cannot change after creation either, but they are read back. Left out of the config they keep the stored value, such as the avatar an external sign up recorded. Only a configured different value replaces the resource.
- Optional attributes whose default Cicada picks keep their current value when removed from the configuration, and no change is planned. These are a node's `perm` / `checkpointing` / `interpolation`, a filesystem's `checkpointing` / `interpolation`, an encryption key's `cipher`, and a provider's `cache_ttl_secs` and `poll_interval_secs`. Set the value explicitly to change it back.

</details>

A worked example covering every resource and most data sources is in [`terraform/examples/main.tf`](https://github.com/moghtech/cicada/blob/main/terraform/examples/main.tf). The resources verifying a remote store or KMS at creation are commented out there.
