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

The provider authenticates with an API key pair or a JWT, not both (most resources need an admin user). Each provider attribute left unset or empty falls back to its environment variable (`CICADA_ADDRESS`, `CICADA_API_KEY`, `CICADA_API_SECRET`, `CICADA_JWT`), but the credential kind set in the provider block wins over the other kind from the environment, so a `CICADA_JWT` exported for another tool never replaces a configured API key; a key pair and a JWT from the same place are refused. **Data sources** exist for every resource except `cicada_environment_env_file`, including `cicada_node` by filesystem + path with optional interpolation and `cicada_environments` to enumerate environments. A name lookup that matches several records (secret mapping names are unique per environment only, login provider and trusted issuer names not at all) is an error naming them rather than an arbitrary pick: narrow it (the mapping's `environment`, the login provider's `slug`) or look the record up by `id`.

A few things are worth knowing.

- All resources support `import` by id (e.g. `tofu import cicada_filesystem.app fs_01m0...`).
- `cicada_policy` takes `filesystems` / `environments` as sets of ids, or `all_filesystems` / `all_environments` to grant every one, current and future, while keeping the sets for when the toggle goes back off. Grants flow up the environment tree: granting `app/prod` also grants what it inherits from `app`, while granting `app` grants nothing below it (see [Policies](../access-control.md#policies)). The data source also exposes `filesystem_names` / `environment_names`, resolved on every read so they follow renames.
- Environments form a tree. `cicada_environment.parent` (the parent's `id`) nests one under another; `name` is the leaf name, unique among siblings, and the computed `path` (`app/prod`) is how interpolation, lookups and the Vault API address it: the `cicada_node` data source's `environments` and the `cicada_secret` data source's `environment` (both also take the `id`), the `cicada_environment` data source's `path` lookup (`name` alone only finds a root), and the Vault API. Resources (`parent`, `cicada_secret.environment`, `cicada_secret_mapping.environment`, `cicada_policy.environments`) take the `id`, and a path there is refused at plan time. A child inherits its parent's secrets: interpolation, mounts and the Vault API reading `app/prod` see `app`'s secrets beneath its own, while the `cicada_secret` data source looks a secret up only in the environment that holds it. Renaming or reparenting moves the whole subtree in place, `cicada_environment_env_file` only ever manages the environment's own secrets (never inherited ones), and Core refuses (409) to destroy an environment that still has children.
- After renaming or reparenting an environment, its descendants' `path` in state is stale until the next refresh, because they are not part of that apply: the next plan reports them changed outside Terraform. Reference child environments by `id` where the value matters within the apply, and record the new paths with `tofu apply -refresh-only` (or the next apply) afterwards.
- `cicada_user` is the one resource an admin key is not always enough for. Creating a user with `admin` or `super_admin` set, flipping either flag, and any update or delete of a **super admin** need a super-admin key (403 otherwise). Plain users are fine with an admin key, and the provider sends those flags only when they change, so renaming or regrouping an admin user does not need the elevated key.
- `cidr_whitelist` (on `cicada_user`, `cicada_device` and `cicada_onboarding_key`) is validated at plan time, so each entry must be a CIDR range (`10.0.0.0/8`) or a bare ip (`10.0.0.1`), with no surrounding whitespace. See [Source IP whitelists](../access-control.md#source-ip-whitelists).
- `cicada_device.public_keys` is the device's full key list (at least one), from the device's own key pair. Never use an onboarding key's public key there: every holder of that private key, which each onboarding Periphery is handed, would authenticate as the device. A Periphery that [rotates its own key](../setup/connect-devices.mdx#key-rotation), on its interval or because of `key_max_age_secs`, changes the list on the server, so give such a device `lifecycle { ignore_changes = [public_keys] }`, or leave rotation off for Terraform-keyed devices.
- `cicada_device.key_max_age_secs` and `cicada_onboarding_key.device_key_max_age_secs` set [key expiry](../setup/connect-devices.mdx#key-expiry) and are validated at plan time (`0` for never, otherwise 3600 up to 100 years). [Recovery keys](../setup/connect-devices.mdx#recovery-keys) have no resource. They are single-use credentials that would otherwise sit in state, so create them on the device page.
- `cicada_onboarding_key.private_key` is returned only at creation and kept (sensitive) in state, and `expires` cannot be changed after creation.
- `cicada_encryption_key` updates only its name, `default`, `app`, `cipher` (`XChaCha20Poly1305` or `Aes256Gcm`, see [Ciphers](../encryption.md#ciphers)), a `Disk` key's `path`, and for `External` keys `key_provider`. `kind`, `key`, `key_id`, and an `External` key's `path` force a replacement, and Core refuses to delete a key still referenced by active data, so use `create_before_destroy` when rotating. `External` keys live on a `cicada_key_provider`, whose kind decides which KMS holds them and which cannot be destroyed while keys remain on it.
- `cicada_encryption_key.app` makes the key the [app key](../encryption.md#app-secrets), moving every app secret (users' TOTP secrets, login provider client secrets) onto it. Setting or changing it needs a super-admin key. Updates send it only when it changes, so other edits of the key work with an admin key. Set it on at most one managed key, since each apply would otherwise take the flag off the other. A move that fails part way keeps the flag on the key and leaves the rest of the app secrets on their previous keys: an update reports it as an error, a create as a warning (the key exists either way). The computed `unrotated_app_secrets` counts what is left. Since the key keeps the flag, the next refresh reads `app = true` back and the plan shows no change, so a re-apply does not finish the move. Once the cause is fixed, finish it on the key's page (*Finish Move*) or with `UpdateEncryptionKey` `{ "id": ..., "app": true }`.
- Destroying archives (filesystems, nodes, environments, secrets, providers, keys). Archived records do not keep their encryption key from archiving, so a `tofu destroy` of a whole configuration archives the key too, after everything encrypted under it. They still reference it though: restoring one needs the key restored first (409 otherwise), and the key can only be purged once they are. A key holding [app secrets](../encryption.md#app-secrets) (users' TOTP secrets, login provider client secrets) stays in use whatever the archive holds. Those secrets land on the key with `app = true`, or when none has it, on the default key when it loads by itself at startup, otherwise on the newest key that does, so often on the one Terraform manages. Make another key the app key, which moves them all, or bulk move them onto another key (`RotateEncryptionKey`, or the key's page), or have the users unenroll and delete the providers, then destroy again. Destroying the app key needs a super-admin key.
- `cicada_filesystem_provider` is the git host (base URL without a trailing slash, plus token), and a `cicada_filesystem` points at it with `filesystem_provider`, naming its repository with `repo` plus optional `git_ref` and `subpath`. Changing the provider's endpoint or credential syncs every sourced filesystem during the apply; a rename or a new poll interval does not. Destroying a provider archives it, and the sources keep those filesystems locked until it is permanently deleted from the Archive page.
- Attributes Core normalizes (surrounding whitespace on names, endpoints, paths and ids; trailing slashes on a filesystem provider endpoint) are refused at plan time, since the applied value would not match the configured one.
- `cicada_login_provider` and `cicada_trusted_issuer` manage the [stored login providers](../setup/advanced.mdx#stored-login-providers) and [trusted issuers](../setup/advanced.mdx#workload-identity), and always need a super-admin key. They send the auth API's own management requests (`/auth/manage/CreateExternalLoginProvider` ... `DeleteTrustedIssuer`), which take a super admin's API key for these alone (see [the API docs](./api.md#other-requests-worth-knowing)); with `jwt` auth they only work within the reauthentication window of a fresh login. A provider's `client_secret` is write-only and stored under the [app key](../encryption.md#app-secrets); the computed `encryption_key` reports the key it rests under and cannot be set. Its `slug` and `redirect_uri` are what to register at the provider. An issuer's rules keep their identity, and their user, by `name` across updates, so renaming a rule replaces its user. URLs carrying credentials (`https://user:password@host`) in `issuer_url`, a `JwksUri` issuer's `keys`, `provider_url` or `redirect_host` are refused with `400`, so `keys` only ever holds a URL or a public key set and is not marked sensitive.
- In `EnvVar` interpolation mode, write placeholders as `$${SECRET}` in HCL, since Terraform claims the `${...}` syntax for itself.

A full worked example covering every resource and data source is in [`terraform/examples/main.tf`](https://github.com/moghtech/cicada/blob/main/terraform/examples/main.tf).
