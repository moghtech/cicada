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

## Authentication

The provider authenticates with one credential: an API key pair, a [signing key](./api.md#signing-keys) (both created on your profile page) or a JWT. Most resources need an admin user. Each provider attribute left unset or empty falls back to its environment variable (`CICADA_ADDRESS`, `CICADA_API_KEY`, `CICADA_API_SECRET`, `CICADA_SIGNING_KEY`, `CICADA_JWT`), but the credential kind set in the provider block wins over the other kinds from the environment, so a `CICADA_JWT` exported for another tool never replaces a configured API key or signing key. Two kinds from the same place, both in the block or both only in the environment, are refused at plan time. The credentials are verified when the provider is configured.

### Signing keys

A signing key keeps its secret off the wire: the provider signs each request with the private key, and Core, holding only the public key, verifies the signature.

```hcl
provider "cicada" {
  address     = "https://cicada.example.com"
  signing_key = var.cicada_signing_key # or CICADA_SIGNING_KEY
}
```

- `signing_key` is the private key, an Ed25519 key in PKCS#8 as PEM or base64: the one the profile page shows once when Core generates the pair, or your own. For a pair made with `openssl genpkey -algorithm ed25519 -out cicada.key`, whose public key you gave Core (`openssl pkey -in cicada.key -pubout`), `signing_key = file("cicada.key")` keeps the private key on the machine running Terraform.
- Each request is signed for the host of `address`, so `address` has to be one Core is configured with: its `host`, or one of its [`extra_hosts`](../setup/advanced.mdx#signed-request-hosts). To reach Core at another name or IP, such as a container name or a private address, add that address to Core's `extra_hosts`. Otherwise configuring the provider fails with `401`, and the error names the host the request was signed for.
- The machine running Terraform, a CI runner included, needs a clock within Core's [tolerance](../setup/advanced.mdx#signed-request-timestamps), a second by default, so keep it on NTP.
- Core refuses a signature it has already seen, so the provider signs every request anew right before sending it. It does not follow redirects, which would send the same signature to another path, and reports them as errors instead (with an API key or a JWT too: the credential is never sent to where a redirect points).
- The signature covers the request's path relative to `address`. Behind a proxy serving Core under a path prefix, which the proxy must strip, set `address` with the prefix.
- Core reads at most 2 MiB of a signed request's body (`413` otherwise), which only a very large file or secret comes near.
- A signing key has the rights of its user, like an API key, so a super admin's signing key works wherever a super-admin key is needed below. There is no `cicada_signing_key` resource, since creating a key takes a login session with a recent login.

## Resources and data sources

**Data sources** exist for every resource except `cicada_environment_env_file`, including `cicada_node` by filesystem + path with optional interpolation and `cicada_environments` to enumerate environments. A name lookup that matches several records (secret mapping names are unique per environment only, login provider and trusted issuer names not at all) is an error naming them rather than an arbitrary pick: narrow it (the mapping's `environment`, the login provider's `slug`) or look the record up by `id`.

A few things are worth knowing.

- All resources support `import` by id (e.g. `tofu import cicada_filesystem.app fs_01m0...`).
- `cicada_policy` takes `filesystems` / `environments` as sets of ids, or `all_filesystems` / `all_environments` to grant every one, current and future, while keeping the sets for when the toggle goes back off. An environment grant reveals the secrets' values (secret reads, env file exports, Vault API reads and interpolation), not just their use in files, and `secret_write` adds managing them. Grants flow up the environment tree: granting `app/prod` also grants what it inherits from `app`, while granting `app` grants nothing below it (see [Policies](../access-control.md#policies)). The data source also exposes `filesystem_names` / `environment_names`, resolved on every read so they follow renames.
- Environments form a tree. `cicada_environment.parent` (the parent's `id`) nests one under another; `name` is the leaf name, unique among siblings, and the computed `path` (`app/prod`) is how interpolation, lookups and the Vault API address it: the `cicada_node` data source's `environments` and the `cicada_secret` data source's `environment` (both also take the `id`), the `cicada_environment` data source's `path` lookup (`name` alone only finds a root), and the Vault API. Resources (`parent`, `cicada_secret.environment`, `cicada_secret_mapping.environment`, `cicada_policy.environments`) take the `id`, and a path there is refused at plan time. A child inherits its parent's secrets: interpolation, mounts and the Vault API reading `app/prod` see `app`'s secrets beneath its own, while the `cicada_secret` data source looks a secret up only in the environment that holds it. Renaming or reparenting moves the whole subtree in place, `cicada_environment_env_file` only ever manages the environment's own secrets (never inherited ones), and Core refuses (409) to destroy an environment that still has children.
- After renaming or reparenting an environment, its descendants' `path` in state is stale until the next refresh, because they are not part of that apply: the next plan reports them changed outside Terraform. Reference child environments by `id` where the value matters within the apply, and record the new paths with `tofu apply -refresh-only` (or the next apply) afterwards.
- `cicada_user.password` is only sent at creation, and changing it (or `avatar`) replaces the user. It must be 8 characters up to 72 bytes (bcrypt ignores the rest, so Core refuses longer ones with `400`; characters outside ASCII take 2 to 4 bytes each) with no control characters (tabs, newlines), checked at plan time whenever the apply would create the user, so a replacement never deletes the old user and then fails. A user kept by the plan is not checked, so a password stored before the limit keeps planning cleanly. A replacement Terraform cannot see coming (`-replace`, a taint) is not checked either, so Core's `400` then comes after the old user is gone.
- `cicada_user` is the one resource an admin key is not always enough for. Creating a user with `admin` or `super_admin` set, flipping either flag, and any update or delete of a **super admin** need a super-admin key (403 otherwise). Plain users are fine with an admin key, and the provider sends those flags only when they change, so renaming or regrouping an admin user does not need the elevated key. The user of a [workload identity](../setup/advanced.mdx#workload-identity) rule cannot be imported: the rule's first exchange creates it, removing the rule deletes it, and its groups, admin flag and enabled state follow the rule and its issuer (Core refuses edits of them on the user with `400`), so manage it through its `cicada_trusted_issuer` rule.
- Fields naming a file on the Core host need a super-admin key too (403 otherwise): `token_path` on `cicada_secret_provider`, `cicada_key_provider` and `cicada_filesystem_provider`, `certificate_path` / `certificate_key_path` on `cicada_key_provider`, a `Git` `cicada_filesystem_provider` `endpoint` that is not an `https://` URL (a local path or `file://`), and a `Disk` `cicada_encryption_key`'s `path`, which every `Disk` key has, so creating one needs the key as well. The provider sends these fields only when they change, so other updates of such resources (a rename, a new poll interval) work with an admin key, and so does removing a path. An endpoint change is the exception, below. See [Paths on the Core host](../access-control.md#paths-on-the-core-host) for why.
- Changing a provider's `endpoint`, or a `Barbican` provider's `auth_endpoint` (on `cicada_secret_provider` and `cicada_key_provider` alike), sends the credential from the configuration along in the same update, since Core never sends a stored credential to a new endpoint and refuses the change with `400` otherwise (see [Changing a provider's endpoint](../access-control.md#changing-a-providers-endpoint)). That is the inline `credential` (with `certificate` / `certificate_key` on an `OvhKms` `cicada_key_provider`), or the path attributes, which then need a super-admin key even when unchanged. All of them are sent, a removed one as a clear, since Core wants every stored path covered. A `Git` `cicada_filesystem_provider` configured without a credential (public repositories) sends `clear_credential` whenever state shows a stored one, as on any other update, and Core accepts that together with a new endpoint: the apply moves the provider and drops the stored token rather than failing. Only a token stored outside Terraform that state has not seen yet (`-refresh=false`) still gets the `400`.
- `cidr_whitelist` (on `cicada_user`, `cicada_device` and `cicada_onboarding_key`) is validated at plan time, so each entry must be a CIDR range (`10.0.0.0/8`) or a bare ip (`10.0.0.1`), with no surrounding whitespace. See [Source IP whitelists](../access-control.md#source-ip-whitelists).
- `cicada_device.public_keys` is the device's full key list (at least one): Ed25519 public keys in base64 SPKI (checked at plan time), from the device's own key pair. A public key another credential holds, such as an onboarding key's (whose private key every onboarding Periphery is handed) or a user's signing key, is refused with `409`. A Periphery that [rotates its own key](../setup/connect-devices.mdx#key-rotation), on its interval or because of `key_max_age_secs`, changes the list on the server, so give such a device `lifecycle { ignore_changes = [public_keys] }`, or leave rotation off for Terraform-keyed devices.
- `cicada_device.key_max_age_secs` and `cicada_onboarding_key.device_key_max_age_secs` set [key expiry](../setup/connect-devices.mdx#key-expiry) and are validated at plan time (`0` for never, otherwise 3600 up to 100 years). [Recovery keys](../setup/connect-devices.mdx#recovery-keys) have no resource. They are single-use credentials that would otherwise sit in state, so create them on the device page.
- `cicada_onboarding_key.private_key` is returned only at creation and kept (sensitive) in state, and `expires` cannot be changed after creation.
- `cicada_encryption_key` updates only its name, `default`, `app`, `cipher` (`XChaCha20Poly1305` or `Aes256Gcm`, see [Ciphers](../encryption.md#ciphers)), a `Disk` key's `path` (with a super-admin key, as above), and for `External` keys `key_provider`. `kind`, `key`, `key_id`, and an `External` key's `path` force a replacement, and Core refuses to delete a key still referenced by active data, so use `create_before_destroy` when rotating. `External` keys live on a `cicada_key_provider`, whose kind decides which KMS holds them and which cannot be destroyed while keys remain on it; setting `key_provider` is what makes a key `External`, so `kind` may be omitted on those (the other kinds always name theirs). Where a key [guards the login providers' client secrets](../encryption.md#app-secrets) (the app key, a key a client secret rests under, or a key either loads through), moving it to another `key_provider` needs a super-admin key, and so does every update but a rename of a `cicada_key_provider` it loads through.
- A new install already has a key, the **Local** [first key](../encryption.md#the-first-key) Core created on its first start, holding `default` and `app`. It is not in your state: import it (`terraform import cicada_encryption_key.local <id>`) to manage it, leave it alone, or give it another name in the UI before creating a managed key named `Local`, which would otherwise be refused as a duplicate name (`409`). A managed key with `default = true` or `app = true` takes the flag off it, as off any other holder. To run an install with only managed keys from the start, set `CICADA_SKIP_FIRST_KEY_CREATION=true` on Core before its first start.
- `cicada_encryption_key.app` makes the key the [app key](../encryption.md#app-secrets), moving every app secret (users' TOTP secrets, login provider client secrets) onto it. Setting or changing it needs a super-admin key. Updates send it only when it changes, so other edits of the key work with an admin key. Set it on at most one managed key, since each apply would otherwise take the flag off the other. A move that fails part way keeps the flag on the key and leaves the rest of the app secrets on their previous keys: an update reports it as an error, a create as a warning (the key exists either way). The computed `unrotated_app_secrets` counts what is left. Since the key keeps the flag, the next refresh reads `app = true` back and the plan shows no change, so a re-apply does not finish the move. Once the cause is fixed, finish it on the key's page (*Finish Move*) or with `UpdateEncryptionKey` `{ "id": ..., "app": true }`.
- `cicada_encryption_key.kms` flags the key for the [WrapKey / UnwrapKey API](../encryption.md#serving-as-a-kms), which other Cores' Cicada key providers wrap their keys under. Setting and unsetting it need a super-admin key (unsetting cuts the wrapped keys off); updates send it only when it changes, so other edits of the key work with an admin key. The flag survives archiving.
- Destroying archives (filesystems, nodes, environments, secrets, providers, keys). Archived records do not keep their encryption key from archiving, so a `tofu destroy` of a whole configuration archives the key too, after everything encrypted under it. They still reference it though: restoring one needs the key restored first (409 otherwise), and the key can only be purged once they are. A key holding [app secrets](../encryption.md#app-secrets) (users' TOTP secrets, login provider client secrets) stays in use whatever the archive holds. Those secrets land on the key with `app = true`, or when none has it, on the default key when it loads by itself at startup, otherwise on the newest key that does, so often on the one Terraform manages. Make another key the app key, which moves them all, or bulk move them onto another key (`RotateEncryptionKey`, or the key's page), or have the users unenroll and delete the providers, then destroy again. Destroying the app key needs a super-admin key.
- `cicada_filesystem_provider` is the git host (base URL without a trailing slash, plus token), or with `kind = "Cicada"` another Cicada Core (below), and a `cicada_filesystem` points at it with `filesystem_provider`, naming its repository with `repo` plus optional `git_ref` and `subpath`. `poll_interval_secs` is `0` (manual refresh only) up to `3153600000` (100 years), and Core refuses a larger one with `400`. Changing the provider's endpoint or credential syncs every sourced filesystem during the apply; a rename or a new poll interval does not. Destroying a provider archives it, and the sources keep those filesystems locked until it is permanently deleted from the Archive page.
- `kind = "Cicada"` on `cicada_secret_provider` and `cicada_filesystem_provider` sources from [another Cicada Core](../secrets.md#cicada-secrets), and on `cicada_key_provider` uses one as the KMS ([Cicada keys](../encryption.md#cicada-keys)). `endpoint` is the remote Core's address, `http://` or `https://` for each of them (prefer https, see the [warnings](../secrets.md#cicada-secrets)), and the provider authenticates as a [user of that Core](../access-control.md#remote-cicada-identities): with `credential_id` set to its API key (`K_…_K`) and the key's secret as `credential`, or with `credential_id` unset and a signing key's private key as `credential` (or `token_path`). `auth_endpoint` — and on a key provider `kms_id` and the certificate fields — does not apply, and a Cicada filesystem or key provider always needs a credential. Changing `credential_id` sends the credential along, as an endpoint change does, so with `token_path` it needs a super-admin key too. A `cicada_secret_mapping` on it takes `Map` mode (the default) and no `field`, with the remote environment's id (preferred) or path as `path`. A `cicada_filesystem` sourced from it names the remote filesystem's id (preferred) or name as `repo`, takes no `git_ref`, and lists remote environments in `source_environments` for [rendered contents](../filesystems.md#raw-or-rendered-contents), which hold the remote secrets, so anyone granted the filesystem reads them. An `External` `cicada_encryption_key` on a Cicada key provider names the remote encryption key — which must hold the [kms flag](../encryption.md#serving-as-a-kms) there — as `key_id`, may bring its own `key` (wrapped as it is), and takes no `path`.
- Attributes Core normalizes (surrounding whitespace on names, endpoints, paths and ids; trailing slashes on a filesystem provider endpoint) are refused at plan time, since the applied value would not match the configured one.
- Names are checked against Core's [length caps](./api.md#name-rules) at plan time: at most 255 bytes for `cicada_filesystem`, `cicada_node` and `cicada_environment` (each name is one path component), and 1024 bytes for `cicada_secret`. Characters outside ASCII take 2 to 4 bytes each, so a name can hit the cap with fewer characters.
- `cicada_login_provider` and `cicada_trusted_issuer` manage the [stored login providers](../setup/advanced.mdx#stored-login-providers) and [trusted issuers](../setup/advanced.mdx#workload-identity), and always need a super-admin key, and so do their data sources and refreshes, since the listings carry the configuration. They send the auth API's own management requests (`/auth/manage/CreateExternalLoginProvider` ... `DeleteTrustedIssuer`), which take a super admin's API key or signing key for these alone (see [the API docs](./api.md#other-requests-worth-knowing)); with `jwt` auth they only work within the reauthentication window of a fresh login, which for a token from token exchange (`POST /auth/token`, the Vault API's JWT login) counts from the user's login at the external provider, not from when Core issued the token. A provider's `client_secret` is write-only and stored under the [app key](../encryption.md#app-secrets), never a fallback key: while no key has `app = true`, a provider with a `client_secret` is refused with `409`, so set `app = true` on a `cicada_encryption_key` and give the provider a `depends_on` on that key. The computed `encryption_key` reports the key it rests under and cannot be set. Its `slug` and `redirect_uri` are what to register at the provider. An issuer's rules keep their identity, and their user, by `name` across updates, so renaming a rule replaces its user. Applying an issuer brings the users of its rules in line, reaching the tokens they already hold: a removed rule's user is deleted, a rule's `groups` and `admin` apply at once, and disabling a rule (or the whole issuer) disables its user until the rule is enabled again, which is how to switch a workload off. Narrowing a rule's `claims` only stops new exchanges, so tokens already issued to workloads it no longer matches keep working until they expire; disable or remove the rule to cut them off. A failed update still records the issuer as Core stored it (when it can read it back), since the auth API stores an update before its last step: that keeps the ids of the rules it added, and with them their users, for the next apply. Each rule needs a claim identifying the workload (`sub`, `repository_id`): a rule made only of the claims every accepted token carries (`iss`, `aud`, `exp`, `iat`, `nbf`, `jti`) would accept every token of the issuer, and is refused at plan time (Core answers `400`), as are blank claim names, empty patterns and patterns of only `*`. A workspace holding such a rule fails every plan until the rule gets such a claim. Changing a login provider's `provider_url` keeps every user's link to it (users are matched by their subject at the new address), so only repoint it when the same identity provider moved; for another one, create a new `cicada_login_provider`. URLs carrying credentials (`https://user:password@host`) in `issuer_url`, a `JwksUri` issuer's `keys`, `provider_url` or `redirect_host` are refused with `400`, so `keys` only ever holds a URL or a public key set and is not marked sensitive.
- In `EnvVar` interpolation mode, write placeholders as `$${SECRET}` in HCL, since Terraform claims the `${...}` syntax for itself.

A full worked example covering every resource and data source is in [`terraform/examples/main.tf`](https://github.com/moghtech/cicada/blob/main/terraform/examples/main.tf).
