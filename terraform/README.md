# Cicada Terraform / OpenTofu provider

A [Terraform](https://www.terraform.io) / [OpenTofu](https://opentofu.org) provider for
[Cicada](https://mogh.tech/cicada), built on the Cicada Core
[read](https://docs.rs/cicada_client/latest/cicada_client/api/read/index.html) /
[write](https://docs.rs/cicada_client/latest/cicada_client/api/write/index.html) API.

It lets you declare your filesystems, files, secrets, policies, devices, keys, users,
login providers, trusted issuers and the supporter badge alongside the rest of your infrastructure, eg. create a filesystem plus the onboarding key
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

# A group reads the environment and the filesystem named like it, and uses
# the kms key named like it, without a policy: group "app" would read the
# filesystem "app" and the environment "app" (not "app/prod"). Policies
# grant the rest, and write access.
resource "cicada_policy" "app_servers" {
  name         = "app-servers"
  groups       = ["app-servers"]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_environment.prod.id]
  # encryption_keys = [cicada_encryption_key.kek.id] # the WrapKey / UnwrapKey api of a kms key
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

See [examples/](examples/) for a configuration exercising every resource (the ones verifying a remote store or KMS
at creation commented out) and most data sources.

## Authentication

The provider authenticates with one of an API key pair, a signing key (both created on your user
profile page) or a JWT. Every provider attribute falls back to an environment variable when it is
unset or empty (so `jwt = var.jwt` with an empty default reads as unset):

| Attribute              | Environment variable          | Notes                                                                             |
| ---------------------- | ----------------------------- | --------------------------------------------------------------------------------- |
| `address`              | `CICADA_ADDRESS`              | eg. `https://cicada.example.com`: an `http(s)` url, without a query or a fragment |
| `api_key`              | `CICADA_API_KEY`              | `X-Api-Key`, used with `api_secret`                                               |
| `api_secret`           | `CICADA_API_SECRET`           | `X-Api-Secret`                                                                    |
| `signing_key`          | `CICADA_SIGNING_KEY`          | private key of a signing key: every request is signed with it                     |
| `jwt`                  | `CICADA_JWT`                  | `Authorization`                                                                   |
| `request_timeout_secs` | `CICADA_REQUEST_TIMEOUT_SECS` | how long a request may take, response included (default 60, `0` = unset)          |

Core answers some writes only after long inline work, so raise `request_timeout_secs` for big repositories
or many records: creating a sourced `cicada_filesystem` or changing its source (a clone and a full sync),
updating a `cicada_filesystem_provider` (it resyncs every filesystem it sources), and changing a filesystem's
or an environment's `encryption_key` (it rotates every file or secret under it). A request that times out may
still complete in Core: a create then leaves a record Terraform did not record, which the next apply collides
with (409), so import it.

The credential is picked as a unit: the kind set in the provider block wins over the other kinds
from the environment (a `CICADA_JWT` exported for another tool does not replace a configured
`api_key` / `api_secret`, nor `CICADA_API_KEY` a configured `signing_key`). Two kinds from the
same place (both in the block, or both only in the environment) are refused at plan time.

### Signing keys

A signing key is an Ed25519 key pair: Core keeps the public key, and the provider signs each request
with the private key, which is never sent. The signature covers the host of `address`, the method,
path, timestamp, a nonce and the body. A signed request carries it in five headers
(`X-Api-Public-Key`, `X-Api-Host`, `X-Api-Timestamp`, `X-Api-Nonce` and `X-Api-Signature`), plus
`X-Api-Type`. Create a signing key on the profile page: leave the public key empty to have Core
generate the pair (the private key is shown once), or paste the public key of a pair you generated:

```sh
openssl genpkey -algorithm ed25519 -out cicada.key  # the private key: signing_key
openssl pkey -in cicada.key -pubout                 # the public key to paste
```

```hcl
provider "cicada" {
  address     = "https://cicada.example.com"
  signing_key = var.cicada_signing_key # or CICADA_SIGNING_KEY; PEM or base64 pkcs8
}
```

- **The host:** every request is signed for the host of `address`, which `X-Api-Host` names: its
  lowercase `host[:port]`, without the port when it is the default of the scheme
  (`cicada.example.com` above, `10.0.0.5:9220` for `http://10.0.0.5:9220`). Core only accepts
  requests signed for a host it is configured with, the one of its `host` or of one of its
  `extra_hosts` (`CICADA_EXTRA_HOSTS`), so `address` has to name one of those: to reach Core at
  another name or ip (a container name, a private address), add that address to Core's
  `extra_hosts`. Core goes by the host the request is signed for, never by where it arrives (its
  `Host` header), so a proxy rewriting that header changes nothing. A request signed for another
  host gets a 401 saying so, and the provider's error says what to change.
- The host is a name of letters, digits, `.`, `-` and `_`, or an ip address. An internationalized
  name is written in its punycode (`xn--`) form, and an IPv4 address as the usual four decimal
  numbers. With a signing key, `address` carries no userinfo (`user:password@`): it would be sent
  as an `Authorization` header, which Core takes ahead of the signature (nor with a `jwt`, which
  is sent as that header itself). What can not be signed is refused when the provider is
  configured.
- **Clocks:** Core refuses a request whose timestamp is further than its tolerance (a second by
  default, `signed_request_timestamp_tolerance_ms` on Core) from its clock, with a 401 saying so.
  A request is signed before its connection is set up, so the provider sends one refused for its
  time once more, signed anew. Refused again, it is the clocks, and the error says so: keep the
  machine running Terraform on NTP.
- Any other 401 is about the key: the provider's error names the public key that signed, to
  compare with the signing keys on the profile page. A key of another kind (an X25519 key, a
  public key) is refused when the provider is configured, saying what it is.
- Core refuses a signature it has already seen: every request is signed anew (a new timestamp and
  nonce). Redirects are not followed, with any credential: they are reported as errors, and
  nothing is sent to where one points.
- The signed path is the one Core receives: a proxy serving Core under a path prefix has to strip it,
  and `address` then carries the prefix.
- Core reads at most 2 MiB of a signed request body (413 otherwise), before verifying it.
- A signing key has the rights of its user, like an api key: a super admin's signing key works
  wherever a super-admin api key is needed below. Signing keys follow the api key rules (enabled,
  expiry, source ip whitelist on top of the user's) and can't mint api tokens.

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

Attributes naming a file on the Cicada Core host need a **super-admin** key to set or change, since Core
reads the file (and sends a credential file's contents to the provider's endpoint): `token_path` and `jwt_path` (the
workload identity token file, see the provider rows) on `cicada_secret_provider` / `cicada_filesystem_provider` /
`cicada_key_provider`, `certificate_path` / `certificate_key_path` on `cicada_key_provider`, an absolute `path` on a
`Disk` `cicada_encryption_key` (a relative one, or none, names a file in Core's key directory, open to an admin key),
and a `cicada_filesystem_provider` `endpoint` that is a local path or `file://` URL instead of https. Cicada answers
403 otherwise. The provider sends them only when they change (or with a new endpoint, below), so other updates of
such resources (a rename, a new poll interval) work with an admin key, and removing one needs no elevation (except
from a `cicada_key_provider` encryption keys live on, below; a removed `jwt_path` must be replaced by a credential in
the same apply, since Core refuses to leave a provider without one).

Changing where a stored credential is sent needs the credential again in the same request, so Core never sends the
stored one to a new endpoint: `endpoint` on `cicada_secret_provider` / `cicada_key_provider` /
`cicada_filesystem_provider`, and `auth_endpoint` on a `Barbican` `cicada_secret_provider` / `cicada_key_provider`
(the Keystone application credential secret is sent there) or an `OvhKms` `cicada_key_provider` (a service account's
client secret is sent to its token endpoint). So does `credential_id` on a `Cicada`
`cicada_secret_provider` / `cicada_filesystem_provider` / `cicada_key_provider` (another remote api key, or the
auth mode: the stored credential belongs to the old one). Cicada answers 400 otherwise. The provider sends the
configured credential along with such a change. An inline `credential` (with `certificate` / `certificate_key` for
`OvhKms`) counts from an admin key, but the credential file paths (`token_path`, `certificate_path` /
`certificate_key_path`) and a workload identity's `jwt_path` (re-sent the same way: the token file's contents go to
the endpoint like a credential) count only from a **super-admin** key, even unchanged. So with a plain-admin api key,
repoint a provider that reads its credential from files by switching it to an inline `credential` in the same apply (a
`cicada_key_provider` encryption keys live on takes a super-admin key for either, below). A provider
holding no credential (a `Git` `cicada_filesystem_provider` for public repositories) changes its endpoint freely, and a
`Git` `cicada_filesystem_provider` config dropping its credential in the same apply sends `clear_credential` along, which
Core accepts: the stored credential is dropped, never sent to the new endpoint (a `Cicada` provider always holds one).

`cicada_encryption_key`'s `app` flag needs a super-admin key to change (setting it moves every app secret onto
the key), and so does destroying the app key; the provider sends `app` only when it changes, so other updates of
the key work with an admin key. The `kms` flag follows the same rule (setting it opens the key to the users a
`cicada_policy` grants it, or a group of its name, through the WrapKey / UnwrapKey api; unsetting it cuts the Cores
wrapped under it off): sent only when it changes. Moving an `External` key to another `key_provider` needs a super-admin key too (every load of the key goes
through its provider, which is handed the key's location on the KMS, or its wrapped material), and so does creating a
`Vault` key whose `path` already holds a key (the create adopts that key and returns its material). While any
encryption key lives on a `cicada_key_provider` (archived ones included), changing its `endpoint`, `auth_endpoint`,
`credential_id`, a `Vault` provider's `namespace` / `kv_mount` / `auth_mount` (a new namespace or KV mount also
relocates every key, see the `cicada_key_provider` row), inline credential parts, credential file paths (removing
one included) or workload identity (`jwt_path`, `role`, the federation settings) needs a super-admin key, and every
update but a rename of a `cicada_key_provider` the app key (or a key holding a login provider's client secret) loads
through, directly or down its chain, needs one too; the provider sends a key provider's `endpoint`, `auth_endpoint`,
`credential_id`, Vault settings, workload identity and inline credential only when they change (the credential, or
`jwt_path`, also with a new endpoint), so a rename works with an admin key. A new
`encryption_key` alone sends no credential either: the secret, filesystem and key providers move the stored
credential onto it with their `Update…ProviderEncryptionKey`, which works with an admin key (on a key provider the
app secrets load through, a super-admin key), never re-verifies a `Cicada` provider and syncs no sourced
filesystem.

`cicada_login_provider` and `cicada_trusted_issuer` always need a super-admin key, and so do their data
sources and refreshes (the listings carry the configuration): a login
provider can sign users up and make them admins, a trusted issuer hands out tokens. They send
the auth api's own management requests (`/auth/manage/...`), which take an api key or a signing key for these
alone; with `jwt` auth they only work within the reauthentication window of a fresh login (for a token
from a token exchange, such as `POST /auth/token` or the Vault `auth/jwt/login`, the window counts from the
user's login at the external provider, not from when Cicada issued the token).

`cicada_supporter_key` and `cicada_supporter_branding` need a super-admin key too, and so does the `cicada_supporter_key`
data source (the branding is readable by every user): they send the supporter api's own requests (`/supporter/write/...`,
`/supporter/read/GetSupporterKeyInfo`), which take an api key or a signing key like `/auth/manage` does, and refuse a
workload's credential, admin or not.

## Resources

| Resource                 | Notes                                                                                                                   |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------- |
| `cicada_filesystem`      | Destroying archives it; purging it (Archive page, or a second delete through the API, which takes an admin) deletes every node on it. Renaming it needs an admin key: devices mount it by name, and the group named like it reads it without a policy. `filesystem_provider` + `repo` source it from a git repository (`git_ref` / `subpath` refine it) or from a filesystem on another Cicada Core (`repo` = the remote filesystem's id or name, `subpath` a remote folder or file; the interpolation defaults to the remote filesystem's). A `Cicada` source syncs raw templates, interpolated locally, unless `source_environments` lists remote environments (ids or paths, in order, at most 32) for the remote to render the files with: rendered files hold the resolved remote secrets, readable by anyone who can read the filesystem, and never interpolate again locally. |
| `cicada_node`            | A file or folder. `parent` is an inode number (`1` = root, or `cicada_node.dir.inode`). `perm` is an octal string of 3 or 4 digits, at most `7777` (Cicada refuses more with 400; checked at plan time). Destroying a folder is recursive. Changing `filesystem` or `kind` replaces the node. |
| `cicada_filesystem_folder` | Bulk manage a filesystem folder's files from a local folder — `files = { for f in fileset("${path.module}/configs", "**") : f => file("${path.module}/configs/${f}") }` — replacing one `cicada_node` per file. `path` picks the target folder (default `""`, the filesystem root; created with its ancestors when missing; changing either it or `filesystem` replaces the resource). `permissions` / `interpolation` set per-path permission bits (octal strings of 3 or 4 digits, at most `7777`, like a `cicada_node`'s `perm`) and interpolation modes; their keys must name paths in `files`, and files without an entry are reset to the defaults (no perm, which tmpfs mounts deliver as `0600` / `Inherit` — an explicit `Inherit` entry is refused, since Cicada cannot tell it from none). Applying only writes (and audit-logs) the files whose contents, perm or mode actually changed. Contents are UTF-8 text and the whole declaration travels in one request under Core's 2 MiB body cap: config-sized text trees, not bulk data. `delete_unlisted = true` makes the declaration authoritative for the folder (topmost unlisted nodes are archived, subtrees along); a node in the way of a declared path under the other kind is archived and replaced either way; devices writing the same files over their mounts are reverted on the next apply (checkpointing keeps their history). Destroying deletes (archives) the declared files and prunes the folders they implied when emptied, never the target folder itself. Same migration rule as the env file: when replacing `cicada_node` resources, drop them from state rather than destroying them. Provider-sourced filesystems refuse the sync. Import by `<filesystem>` or `<filesystem>:<path>`. |
| `cicada_environment`     | A secret environment: the container secrets live in, holding the environment-wide `encryption_key`. Environments form a tree: `parent` (an `env_...` id; paths are refused at plan time) nests one under another, `name` is the leaf name (unique among siblings) and the computed `path` (`app/prod`) is how interpolation, the Vault API and the data source lookups address it. A child inherits its parent's secrets: interpolation (`cicada_node` with `environments`), mounts and the Vault API reading `app/prod` see `app`'s secrets beneath its own, while the `cicada_secret` data source looks a secret up only in the environment that holds it. Renaming or reparenting moves the whole subtree in place, changing which groups read it without a policy (the group named like an environment's `path` reads it), but the descendants' `path` in state only follows on the next refresh (they are not part of the apply): reference child environments by `id` where the value matters within the apply, and record the new paths with `tofu apply -refresh-only` (or the next apply) afterwards. An update of a resource plans what another resource may change in the same apply as known after apply: an environment's `path`, a secret's / secret mapping's `environment_name`, a secret's / node's `encryption_key` and a filesystem's `link`. Destroying archives it, after which it reads as gone (Cicada does not read archived environments), so Terraform never purges it: purge it with its secrets and mappings from the Archive page, or with a second delete through the API. Archiving is refused (409) while active children remain, so destroy the children first. |
| `cicada_secret`          | `data` is sensitive. Secrets are unique by `name` + `environment` (an `env_...` id) and encrypt under the environment's key. `environment_name` reports the environment's path. The data source's name + environment lookup is local to that environment (no inheritance). A secret whose environment was archived outside Terraform takes no writes (400) until the environment is restored, so the plan recreating the environment cannot move the secret into it: restore the environment, or drop the secret from state. |
| `cicada_environment_env_file` | Bulk manage an environment's local secrets from a `.env` file (`env_file = file("${path.module}/.env")`, keep it gitignored). `#` comments directly above an entry are the secret's description. Only changed secrets are written (and audit-logged). `delete_unlisted = true` makes the file authoritative for the whole environment; leave it `false` next to `cicada_secret` resources. Destroying deletes (archives) the secrets named in the file. Only the environment's own secrets are in scope: it reads the environment `local_only`, so entries inherited from parent environments are never part of it. When replacing existing `cicada_secret` resources with it, drop them from state (`removed` block with `destroy = false`, or `terraform state rm`) rather than letting Terraform destroy them in the same apply. Import by environment id. |
| `cicada_secret_provider` | The connection to an external secret manager (`Vault` / OpenBao, `Barbican`, or `Cicada`: another Cicada Core): endpoint + credential. The credential is supplied as `credential` (stored encrypted on the Cicada database, never read back; `credential_wo` keeps it out of the state too, see [Write-only credentials](#write-only-credentials)) or `token_path` (file on the Core host; needs a super-admin key, see [Authentication](#authentication)), or replaced by a workload identity: `jwt_path` (file on the Core host, the same super-admin rule) names a JWT the platform issues and rotates (a projected Kubernetes service account token), which a `Vault` provider logs in with at `auth_mount` (`auth/kubernetes` when unset) as `role`, a `Barbican` provider presents to Keystone's federated login (`federation_idp`, `project_id`, optional `federation_protocol`, `openid` when unset) and a `Cicada` provider exchanges at the remote's `/auth/token` (a trusted issuer rule there names the workload user); exactly one of the three, `jwt_path` never with `credential_id` or `encryption_key`, and each companion only with `jwt_path` on its kind (all checked at plan time). A `Cicada` provider authenticates as a user of the remote Core (a dedicated non-admin one, granted read on exactly the sourced environments): `credential_id` = that user's api key (`K_..._K`) with its secret (`S_..._S`) as the credential, or no `credential_id` and the private key of one of its signing keys (both checked against the mode at plan time; a signing key is an Ed25519 key, and Core signs its requests for the host of `endpoint`, which the remote has to know itself by: its `host` or one of its `extra_hosts`), or the workload identity; `http://` is accepted with a plan warning (the values travel unencrypted). `cache_ttl_secs` is `0` or more. A `Vault` provider takes three optional settings, refused on the other kinds: `namespace` (sent as `X-Vault-Namespace` with every request, the AppRole or JWT login included: `admin` on HCP Vault Dedicated, or a Vault Enterprise namespace; printable ASCII), `kv_mount` (a KV v2 mount at a nested path, eg. `teams/a`: a mapping's `path` is then the location under it, while unset the path's first segment names the mount) and `auth_mount` (the auth method of the AppRole login with `credential_id`, or of the JWT login with `jwt_path`, mounted elsewhere than `auth/approle` / `auth/kubernetes`, `auth/` included, eg. `auth/team-approle`: a bare `approle` is refused). Each is written as Core requires, checked at plan time: without surrounding slashes or whitespace, every `/`-separated segment plain (not empty, `.` or `..`, without `%`, `?`, `#`, `\` or control characters), and never empty (leave it out for the default); each is sent only when it changes, a removed one as a clear. Changing `namespace` or `kv_mount` is a plain update (no credential re-entry), but it reinterprets every mapping's `path`: none is rewritten, so each mapping reads its `path` in the new namespace or with the new mount from then on. Creating verifies the credential against the remote store (a `Cicada` provider also whenever an update sends the credential or moves its endpoint / `credential_id`, so the remote must be reachable at apply time then). Core never returns the inline credential, so an update sends it only when it (or `credential_wo_version`) or the endpoint (or a `Cicada` provider's `credential_id`) changes, or on the switch from `token_path` / `jwt_path`; one changed outside Terraform is not restored by unrelated updates, and a rename never contacts the remote. A new `encryption_key` alone moves the stored credential onto it (`UpdateSecretProviderEncryptionKey`) without sending or re-verifying it. Changing `endpoint` (or a `Barbican` provider's `auth_endpoint`, or a `Cicada` provider's `credential_id`) sends the configured credential along, a `jwt_path` included (see [Authentication](#authentication)); `jwt_path` and its companions are otherwise sent only when they change, a dropped `jwt_path` as a clear next to the credential replacing it. Only `kind` forces a replacement. |
| `cicada_secret_mapping`  | One resolution rule on a secret provider (`secret_provider`): which remote location (`mode` + `path`) serves the `environment` (an `env_...` id), at `position` (`0` or more) in its fallback chain. On a `Cicada` provider, `mode` is `Map` and `path` names one remote environment (by id, recommended, or path; surrounding slashes are tolerated — Core stores the path trimmed, state keeps the configured spelling), served with everything the remote resolves for it. Names are unique per environment only. Creating it, and changing `secret_provider`, `mode` or `path`, verifies against the remote store (a failure changes nothing); a rename or a new `environment`, `position` or `field` never contacts it. Destroying deletes it permanently. |
| `cicada_filesystem_provider` | A git host (`Git`, the default) or another Cicada Core (`Cicada`) filesystems sync their content from (`endpoint`, without a trailing slash, + credential); filesystems name the source with their own `filesystem_provider` + `repo` (+ `git_ref` / `subpath` / `source_environments`). The credential is supplied as `credential` (stored encrypted, never read back; or `credential_wo`, see [Write-only credentials](#write-only-credentials)) or `token_path` (file on the Core host), or omitted for public repositories (`Git` only). A `Cicada` provider needs one, like a `Cicada` secret provider (`credential_id` = the remote api key with its secret, or a signing key's private key), or a workload identity in its place: `jwt_path` (`Cicada` only; a file on the Core host, the same super-admin rule as `token_path`) names a JWT the platform issues and rotates, exchanged at the remote's `/auth/token` where a trusted issuer rule names the workload user (never with a credential or `credential_id`, checked at plan time). It takes an http(s) endpoint (`http://` with a plan warning, as for a `Cicada` secret provider: the file contents, and in api key mode the api secret and tokens, travel unencrypted), and is verified against the remote at create and whenever its endpoint, credential, `credential_id` or `jwt_path` changes. `token_path`, `jwt_path`, and a `Git` `endpoint` that is a local path / `file://` URL on the Core host, need a super-admin key (see [Authentication](#authentication)). `poll_interval_secs` is `0` (manual Refresh only) up to 3153600000 (100 years). Changing the endpoint, the credential, `credential_id` or `jwt_path` syncs every sourced filesystem during the apply; other updates do not, a new `encryption_key` alone included (it moves the stored credential with `UpdateFilesystemProviderEncryptionKey`, without sending it). Changing the endpoint (or a `Cicada` provider's `credential_id`) sends the configured credential, or `jwt_path`, along (see [Authentication](#authentication)); a dropped `jwt_path` is sent as a clear next to the credential replacing it. Only `kind` forces a replacement. Destroying archives it; sourced filesystems keep their last synced content until it is permanently deleted. |
| `cicada_policy`          | `groups` / `filesystems` / `environments` are sets (of ids). An environment grant lets the groups read the secrets' values (secret reads, env file exports, the Vault API), not only interpolate them; `secret_write` adds create / update / delete. `all_filesystems` / `all_environments` grant every filesystem / environment (current and future) and bypass the corresponding set, which is kept. Grants flow up the environment tree: granting `app/prod` brings what it inherits from `app` along, granting `app` grants nothing below it. A group already reads the environment whose `path` is its name and the filesystem of its name without a policy (implied group access, values included, unless the Core config sets `disable_implied_group_access`): group `app/prod` reads `app/prod`, group `app` reads `app` alone. A policy grants write access, and access to anything named otherwise. `encryption_keys` / `all_encryption_keys` grant the WrapKey / UnwrapKey api of encryption keys holding the `kms` flag (this Core as a KMS, see `cicada_encryption_key`), a group using the flagged key of its name without a policy likewise. |
| `cicada_device`          | Register a device with known public keys (`public_keys`, at least one; any of them authenticates it). Each is an Ed25519 public key as the base64 of its SPKI der, the 60 character line `openssl pkey -in device.key -pubout` prints between BEGIN and END (checked at plan time; Core stores this form, so the PEM itself is refused). Use the device's own key pair, never an onboarding key's public key: every holder of that private key would authenticate as the device. Devices are normally onboarded via an onboarding key instead. A Periphery rotating its own key changes the list server side, so add `lifecycle { ignore_changes = [public_keys] }` for such devices. `cidr_whitelist` restricts the source ips its requests are accepted from (CIDR ranges / bare ips; empty allows all). `key_max_age_secs` expires each public key that long after it was added (`0`, the default, never expires; otherwise 3600 up to 3153600000): the Periphery rotates its key on its own once a third of the lifetime is left (so this also calls for `ignore_changes = [public_keys]`), and the lifetime counts from the later of the key's creation and the last change of this value, so a change never expires a key at once. |
| `cicada_key_provider`    | The connection to an external KMS (`OvhKms`, `Barbican`, `Vault` / OpenBao, or `Cicada`: another Cicada Core acting as a KMS through its WrapKey / UnwrapKey api) `External` kind encryption keys live in: endpoint + one credential, supplied as `credential` (stored encrypted on the Cicada database under an `encryption_key` bootstrap key of any kind, never read back; each inline part has a `_wo` twin, see [Write-only credentials](#write-only-credentials); a chain looping back to the provider is refused) or `token_path` / `certificate_path` (files on the Core host; setting or changing a path needs a super-admin key, see [Authentication](#authentication)), or replaced by a workload identity (every kind but `OvhKms`): `jwt_path` (a file on the Core host, the same super-admin rule, no bootstrap key) names a JWT the platform issues and rotates (a projected Kubernetes service account token), which a `Vault` provider logs in with at `auth_mount` (`auth/kubernetes` when unset) as `role`, a `Barbican` provider presents to Keystone's federated login (`federation_idp`, `project_id`, optional `federation_protocol`) and a `Cicada` provider exchanges at the remote's `/auth/token`; never with a credential, `encryption_key` or `credential_id`, and each companion only with `jwt_path` on its kind (all checked at plan time). An `OvhKms` provider authenticates with a bearer token, an mTLS certificate, or a service account: `credential_id` is its OAuth2 client id and the credential (`credential` / `token_path`, never a certificate) its client secret, exchanged at `auth_endpoint` (the OAuth2 token endpoint, only with `credential_id`; unset, the EU region's `https://www.ovh.com/auth/oauth2/token`) for short-lived access tokens. A `Cicada` provider authenticates as a user of the remote Core, like a `Cicada` secret provider (`credential_id` = the remote api key `K_..._K` with its secret `S_..._S` as the credential, or no `credential_id` and the private key of one of the user's signing keys; both checked against the mode at plan time; or the workload identity), takes an http(s) endpoint (`http://` with a plan warning: the wrapped key material travels unencrypted on every wrap and unwrap), and never takes `kms_id` / `auth_endpoint` / the certificate fields. `Vault` / `Barbican` / `Cicada` creation verifies the credential (a `Cicada` provider is verified again whenever its endpoint, credential, `credential_id` or `jwt_path` changes, and never accepts this Core's own address). A `Vault` provider takes the optional `namespace`, `kv_mount` (an `External` key's `path` is then the location under it) and `auth_mount` (of the AppRole or the JWT login) of a `Vault` `cicada_secret_provider`, under the same rules. A new `namespace` or `kv_mount` relocates every key living on the provider, archived ones included: Core never rewrites a key's stored `path`, so each is read at its `path` with the new setting from then on, and one whose secret was not moved there in Vault first fails to load (keys already loaded stay in memory until Core restarts or they are uninitialized); the plan warns about such a change. Changing `endpoint` (or `auth_endpoint`, or a `Cicada` provider's `credential_id`) sends the configured credential, or `jwt_path`, along (see [Authentication](#authentication)); `jwt_path` and its companions are otherwise sent only when they change, a dropped `jwt_path` as a clear next to the credential replacing it. Only `kind` and `kms_id` force a replacement. Removing a credential part (`credential` / `certificate`), a path or an `OvhKms` `auth_endpoint` from the config clears it in place, eg. an `OvhKms` provider dropping `token_path` for mTLS only. Core never returns the inline credential, so an update sends it only when a part (or a twin's version) or the endpoint changes (or the provider switches from files or a workload identity), under the planned `encryption_key`; one changed outside Terraform is not restored by unrelated updates. A new `encryption_key` alone moves the stored credential onto it (`UpdateKeyProviderEncryptionKey`) without sending it, which an admin key may do. It then sends the `OvhKms` inline credential as exactly the configured parts, so a stored part the config leaves out is cleared, including one stored before an import. While encryption keys live on it (archived ones included), changing its connection or credential (`endpoint`, `auth_endpoint`, `credential_id`, the Vault `namespace` / `kv_mount` / `auth_mount`, the inline parts, the paths, the workload identity) needs a super-admin key (see [Authentication](#authentication)). Cannot be destroyed while active keys live on it. |
| `cicada_encryption_key`  | `Memory`, `Disk`, `Database` or `External`. `External` keys live in the KMS of the `cicada_key_provider` set as `key_provider` (setting it is what makes a key `External`, so `kind` may be omitted then), whose kind decides the store: `OvhKms` generates the key inside the KMS, wrapped by the service key `key_id`; `Barbican` stores it as a secret; `Vault` holds it in the KV secret at `path` (fixed at creation, never read back; a `path` already holding a key is adopted, which needs a super-admin key); `Cicada` wraps it through the remote Core's WrapKey api under the remote encryption key `key_id` (id or name; it must hold the `kms` flag there — a provided `key` is allowed, `path` is not), keeping only the wrapped blob. `cipher` picks `XChaCha20Poly1305` (default) or `Aes256Gcm` for new data under the key. Only `name`, `default`, `app`, `kms`, `cipher`, `key_provider` (same provider kind; moving a key needs a super-admin key) and (`Disk` kind) `path` update in place; a `Disk` key's `path` is optional (omitted, Core names the file `<name>.ec` in its key directory and the provider reads it back; a relative path is a file in that directory; an absolute path on the Core host needs a super-admin key to set or change), and removed from the configuration the stored path is kept (a `path` on a `Memory` or `Database` key is refused at plan time). Likewise refused at plan time: `key_provider` removed from an `External` key, and `key_provider` or `key_id` on a key of another kind. `kms` flags the key for the WrapKey / UnwrapKey api: other Cicada Cores (`Cicada` kind key providers) wrap their keys under it, and the users a `cicada_policy` grants it (`encryption_keys` / `all_encryption_keys`), or a group of its name, may call the api naming it (admins always; each call audited), so flag dedicated keys. Any number of keys may hold the flag, it survives the archive, changing it needs a super-admin key (the provider sends it only when it changes), and unsetting it cuts the wrapped Cores off. `app` makes it the app key, the one users' TOTP secrets and login providers' client secrets rest under: setting it moves every app secret onto the key, and a move failing part way keeps the flag, leaving the remainder counted by `unrotated_app_secrets` (the apply warns when a create leaves some behind, and fails when an update does). A re-apply does **not** finish the move: `app` only goes out when it changes, and the flag is already set. Finish it once the cause is fixed by setting the app key again from the key's page in the UI, or with `UpdateEncryptionKey` `{ id, app: true }`. `unrotated_app_secrets` is unknown in the plan of every update of the key, since Cicada changes the count on its own. Set it on at most one managed key. `Memory` keys must be initialized with their material after each Core restart (a `Memory` app key leaves TOTP to recovery codes and stored login providers disabled until then), so creating one needs `key`, see [Memory keys](#memory-keys). Always set `create_before_destroy` (see below). |
| `cicada_onboarding_key`  | `private_key` is returned once at creation and kept in state (sensitive): an Ed25519 key, which Cicada generates as a raw `O_..._O` string of 32 characters (the seed itself, not PKCS#8) unless you set one. A key of your own is PKCS#8 of an Ed25519 key (PEM or base64 DER) or exactly 32 raw bytes: a shorter raw value (zero padded into the seed, so guessable) or one reading as a file path is refused at plan time, as Cicada refuses it (400). `expires` cannot be changed: a configured different value replaces the key, an omitted one keeps the stored expiry. `cidr_whitelist` restricts the source ips the key may onboard devices from (CIDR ranges / bare ips; empty allows all); onboarded devices inherit it unless they declare their own. `device_key_max_age_secs` is the `key_max_age_secs` onboarded devices get (`0`, the default, never expires); changing it leaves devices already onboarded as they are. |
| `cicada_user`            | Local user. `password` is only set at creation (no request sets or clears another user's password): a configured different one replaces the user, while removing it from the config keeps the stored password and the user (an in-place update which only drops it from state). A user created without one cannot log in: a login through an external provider never adopts an existing user, it signs up a user of its own. `password_wo` keeps the password out of the state (see [Write-only credentials](#write-only-credentials)). It must be 8 characters up to 72 bytes (bcrypt ignores the rest, so Cicada refuses longer ones with 400; characters outside of ASCII take 2 to 4 bytes each) with no control characters (tabs, newlines), checked at plan time whenever the plan creates or replaces the user. A user created with a longer password before that limit keeps it, and keeps planning cleanly, as long as the plan does not replace it. `admin` / `super_admin` need a super-admin key (see [Authentication](#authentication)) and default to `false`: removing either from the config demotes the user, an imported admin included. `cidr_whitelist` restricts the source ips the user's logins and API calls are accepted from (CIDR ranges / bare ips; empty allows all); the provider's own user cannot whitelist itself out (400), nor change its own `enabled` / `admin` / `super_admin` (Cicada drops them from the update and applies the rest; the apply fails saying so). The user of a workload identity rule cannot be imported: the rule creates and deletes it, and its groups, admin flag and enabled state follow the rule and its issuer (Cicada refuses edits of them on the user with 400), so manage it through its `cicada_trusted_issuer` rule. |
| `cicada_login_provider`  | An external login provider users log in with (`kind` = `Oidc`, `Github` or `Google`; only `kind` forces a replacement), `enabled` by default, with `registration_disabled` to stop sign ups. `client_secret` is never read back (`client_secret_wo` keeps it out of the state too, see [Write-only credentials](#write-only-credentials)), stored encrypted under the app key (reported as the computed `encryption_key`, which follows the app key); dropping it from the config clears the stored secret, while a secret Terraform never held (an imported provider's, or one entered on the provider's page while the config sets none) is kept. An update sends it only when it changes or with a new `provider_url` (which the auth api accepts only with the secret again), so one rotated outside Terraform (on the provider's page) is not reverted by unrelated updates; while Cicada cannot decrypt the stored secret (its encryption key unavailable), it refuses (409) an update keeping it: make the key available, or enter the secret again on the provider's page. `slug` names the provider in its urls: derived from `name` at creation unless set, then kept across renames; `redirect_uri` is the callback to register at the provider. The OIDC attributes (`provider_url`, `groups_claim`, `allowed_groups`, `admin_groups`, ...) only apply to `Oidc`. Changing `provider_url` in place keeps every user's link to the provider (users are matched by their subject at the new issuer), so only repoint it at the same identity provider at a new address; for another identity provider, create a new provider. `token_exchange_*` lets CLIs exchange the provider's tokens. `id` is the auth id, `record_id` the `loginprov_...` id the audit log and the encryption key requests use; import takes either. Needs a **super-admin** key. Destroying deletes the provider and every user's link to it. |
| `cicada_trusted_issuer`  | A token issuer trusted for [workload identity](https://mogh.tech/cicada/docs/setup/authentication#trusted-issuers): `issuer_url`, `keys_source` (`Discovery`, `JwksUri` or `Static` with `keys`), `audiences` (1 to 16), `max_token_age_secs` and up to 64 `rules` (name, at least one `claims` pattern, `groups`, `admin`, `token_ttl_secs`, `enabled`). Each rule needs a claim identifying the workload (eg. `sub`, `repository`, `repository_id`): a rule of only the claims every accepted token has (`iss`, `aud`, `exp`, `iat`, `nbf`, `jti`) would accept every token of the issuer, and is refused at plan time (Cicada answers 400), as are patterns of only `*`. Rules keep their identity, and their user, by `name` across updates, so renaming a rule replaces its user. Saving the issuer syncs the users of its rules, reaching the tokens they already hold: removing a rule deletes its user, a rule's `groups` / `admin` apply at once, and disabling a rule (or the issuer) disables its user until it is enabled again, the way to switch a workload off (a workload user's groups, admin flag and enabled state cannot be edited on the user). Narrowing a rule's `claims` only stops new exchanges: tokens already issued to workloads it no longer matches keep acting as its user until they expire, so disable or remove the rule to cut them off. A failed update still records the issuer as it is stored: the auth api stores an update before it syncs the users, so a failed sync fails an update already in effect. `id` is the auth id, `record_id` the `issuer_...` id the audit log uses; import takes either. Needs a **super-admin** key. Destroying deletes the issuer and the users of its rules. |
| `cicada_supporter_key`   | The [Mogh supporter key](https://mogh.tech/supporter) of the Core, which shows the supporter badge in the UI: one per Core (`id` is always `supporter_key`; import with any id). `key` is never read back (`key_wo` keeps it out of the state too, see [Write-only credentials](#write-only-credentials)) and is stored encrypted under the app key as an [app secret](https://mogh.tech/cicada/docs/encryption#app-secrets); Core refuses with 400, changing nothing, a key which does not parse or verify (another app, a root key it does not trust). What is read back is the supporter the stored key names: `name`, `tier` (`individual`, `organization` or `sponsor`), `since`, `covers`, `key_id` and `root_key_id`, plus `problem` when the key stopped verifying under a later Core release (a refresh warns). A key replaced or removed on the Supporter page in the UI reads as gone, so the next apply sets the configured key again; a changed `key` is set in place. Destroying removes the key while it is still the one set here. Needs a **super-admin** key. |
| `cicada_supporter_branding` | How the UI shows the badge of an organization's or sponsor's supporter key: `icon` (an `https://` / `http://` image url, a `/path` on the UI, or the image itself as a `data:image/...;base64,` url of at most 256 KiB, eg. `"data:image/png;base64,${filebase64("logo.png")}"`), `icon_width` (8 to 240) and `icon_height` (8 to 56) in pixels, `link` (the web address a click on the badge opens), `replace_home`, `hide_name` (needs an `icon`) and `uppercase_name`. One per Core (`id` is always `supporter_branding`; import with any id), stored unencrypted since every browser reads it. Core takes a branding other than the default only while an organization's or sponsor's key is in use and verifies (400 otherwise): set the key first, and give the branding a `depends_on` on it. What Core would trim or refuse is refused at plan time, so the state matches the configuration. A branding changed on the Supporter page reads as drift and is set again. Destroying clears it (the heart, as a badge). Needs a **super-admin** key. |

Names are checked against Core's rules at plan time: at most 255 bytes for a filesystem, node or environment
(one path component: not `.` or `..`, no `/`), 1024 for a secret (characters outside ASCII take 2 to 4 bytes
each); environment names also refuse `+ , & | ; ? =`, filesystem names `, | ; ?`, and secret names (also each one
in an env file) `:` and what env files cannot hold. Every name, `groups` entry and issuer rule claim refuses
surrounding whitespace; the names of secret mappings, encryption keys, the secret / filesystem / key providers,
devices, onboarding keys and policies also refuse control characters (line breaks, tabs, escapes) anywhere. Usernames
take 1 to 100 of ASCII letters, digits, `.`, `_`, `-` and `@`, and a policy's `filesystems` take `fs_...` ids.

All resources support `import` by id, eg. `tofu import cicada_filesystem.app fs_01m0...`.
Importing a `cicada_secret` / `cicada_node` never adopts the stored `data` (the provider only tracks a value it
wrote), so a config that sets `data` plans one write of that value after the import.
The same goes for the fields the API never returns: `credential` (and `certificate` /
`certificate_key`) on the secret, filesystem and key providers, `client_secret` on login providers, `key` on
encryption keys, `password` on users and `private_key` on onboarding keys, and the versions of their write-only twins.
After an import the first plan shows them as additions: the providers
re-send their credential in place (left out of the config, an imported login provider keeps its stored
`client_secret`), while `key`, `password` and `private_key` cannot change after creation, so
a config setting them schedules a replacement — leave them out of an imported resource's config to keep it
(`password_wo` with its version does not replace an imported user, see
[Write-only credentials](#write-only-credentials)).
`avatar` on users and `expires` on onboarding keys cannot change either, but they are read back: left out of the
config they keep the stored value (eg. the avatar an external sign up recorded), and only a configured different
value replaces the resource.
A user's `admin` / `super_admin` default to `false`, so importing an admin user whose config leaves them out plans
a demotion (`admin: true → false`): set them in the config to keep the user an admin.

Archiving: destroying an archivable resource (filesystem, node, environment, secret, providers, keys) archives it
in Cicada. A resource archived outside Terraform reads as gone, so the next plan recreates it; data sources
refuse archived records ("not found (archived)"). To a non-admin key an archived record is a 404 like a missing
one, with the same outcome.

Only active records keep an encryption key from archiving, so destroying a whole configuration (eg. `tofu destroy`
of [examples/](examples/)) archives the key along with everything encrypted under it. The archived records still
reference the key: restoring one needs the key restored first (409), and purging the key needs them purged first.

### Write-only credentials

Core never returns a credential once it is stored, so the provider keeps the value it sent in the state to tell
when it changes: `Sensitive` only hides it from the CLI output, and it sits in plain text in every state file and
backend snapshot. With Terraform 1.11 or later, set the write-only twin instead, which Terraform hands to the
provider without keeping it in the plan or the state:

| Attribute (kept for older Terraform / OpenTofu) | Write-only twin |
| ----------------------------------------------- | --------------- |
| `credential` on `cicada_secret_provider`, `cicada_filesystem_provider`, `cicada_key_provider` | `credential_wo` + `credential_wo_version` |
| `certificate` / `certificate_key` on `cicada_key_provider` | `certificate_wo` / `certificate_key_wo` + their `_wo_version` |
| `client_secret` on `cicada_login_provider` | `client_secret_wo` + `client_secret_wo_version` |
| `key` on `cicada_supporter_key` | `key_wo` + `key_wo_version` |
| `password` on `cicada_user` | `password_wo` + `password_wo_version` |

```hcl
resource "cicada_secret_provider" "vault" {
  name                  = "vault"
  kind                  = "Vault"
  endpoint              = "https://vault.example.com:8200"
  credential_wo         = var.vault_token # or an ephemeral value
  credential_wo_version = 2               # change it to send a new token
}
```

- The value is never compared: its version (a number, kept in the state) is. Change the version (eg. increment it)
  whenever the value changes, or the new value is not sent. Otherwise the plain attribute's rules apply with the
  version in the value's place: a provider credential goes out when its version changes, on a switch between the
  plain attribute and the twin, and with a new endpoint (or `credential_id`), while a new `encryption_key` alone still
  moves the stored credential without sending it; a login provider's secret goes out when its version changes or with
  a new `provider_url`, and removing the twin (with its version) clears the stored secret; a supporter key goes out
  when its version changes or on a switch between `key` and `key_wo` (one of the two is required).
- A twin goes with its version, and never with its plain attribute (both refused at plan time). Otherwise the twin
  counts wherever the plain attribute does: a required credential, the bootstrap key an inline key provider credential
  needs, a `Cicada` credential's format check (on the twin's value), a `password`'s rules.
- `password_wo` is only sent when Cicada creates the user. Changing `password_wo_version` from one version to
  another replaces the user to set the new password (a delete: its keys, tokens, 2FA enrollment and external logins go
  with it). Setting a version on an existing user (moving `password` to `password_wo`, or after an import) keeps the
  user and its stored password, with a plan warning, and so does removing it.
- A Terraform without write-only attributes (before 1.11) refuses the twins at plan time: keep the plain attributes
  there. Moving between the two forms is an ordinary update (a provider or a login provider sends the credential once).
- `key` on `Memory` encryption keys and `private_key` on onboarding keys have no twin: the state is the key's backup
  (what Initialize takes after a restart) or the onboarding key's output.

## Data sources

`cicada_filesystem` (id / name), `cicada_node` (id, or filesystem + path, optionally `interpolated`
with `environments` by id or path), `cicada_secret` (id, or name + environment by id or path — local to that
environment, inherited secrets are not found), `cicada_secret_provider` (id / name), `cicada_secret_mapping`
(id, or name plus an optional `environment` by id or path), `cicada_filesystem_provider` (id / name),
`cicada_policy` (id / name), `cicada_device` (id; `agent` tells a Periphery from a `cicada_loader`
application), `cicada_key_provider` (id / name), `cicada_encryption_key` (id / name),
`cicada_onboarding_key` (id), `cicada_user` (id / username), `cicada_environment` (id / path / name — `name`
only finds a root environment),
`cicada_login_provider` (id / slug / name), `cicada_trusted_issuer` (id / name), `cicada_supporter_key` and
`cicada_supporter_branding` (no arguments: Cicada holds one of each per Core) and `cicada_environments`.
The login provider, trusted issuer and supporter key data sources need a super-admin key (the listings carry their
configuration, and the key's request is a super admin's); the branding is readable by every user.
Data sources also expose the state the resources leave out: a device's `mounts` (live) and `public_key_details`
(each key's `created_at` / `expires_at`), a filesystem's sync status (`synced_commit`, `last_sync`, `last_error`), an
encryption key's `self_loading`, a user's `password_set`, `totp`, `passkey`, `external_skip_2fa`, `external_logins`
and `workload` (with its `last_subject`), a trusted issuer's `rules` in full, and the supporter key's `source`
(`Stored`, or `None` without a key).
A name lookup matching several records (mapping names are unique per environment only, login provider and
trusted issuer names not at all) is an error naming them, never an arbitrary pick: narrow it (`environment`,
`slug`) or look the record up by `id`.

`cicada_node` with `interpolated = true` is a handy way to render a file with secrets filled in
and hand the result to another provider (a secret the file uses whose encryption key awaits initialization fails
the read with 409, naming the key, rather than falling back to another value):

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

## Memory keys

A `Memory` key's material lives only in Core's memory: after every Core restart the key, and everything
encrypted under it, stays unreadable until the material is submitted again (Initialize on the key's page, or
`InitializeEncryptionKey`). Creating one therefore needs `key`, and the plan refuses one without it: Core would
generate the material and return it only in the create response, which Terraform does not keep, so the next
restart would lose the data. Generate the key with the `random` provider, converted to the base64url alphabet
Cicada takes:

```hcl
resource "random_bytes" "main" {
  length = 32
}

resource "cicada_encryption_key" "main" {
  name = "main-key"
  kind = "Memory"
  key  = replace(replace(random_bytes.main.base64, "+", "-"), "/", "_")
  lifecycle { create_before_destroy = true }
}

# Submit it with Initialize after a Core restart: tofu output -raw main_key
output "main_key" {
  value     = cicada_encryption_key.main.key
  sensitive = true
}
```

- The material then lives in the state (sensitive), which becomes the key's backup: keep the state encrypted,
  and another copy somewhere you can reach when Core restarts. Losing every copy loses the data.
- `key` is checked at plan time on every kind: 32 bytes, base64url, padded or not
  (`openssl rand -base64 32 | tr '+/' '-_'` on a shell).
- A `Memory` key the plan keeps (eg. an imported one) plans without `key`. Adding `key` to it replaces it: with
  `create_before_destroy` the new key takes over every reference while Core still has the old one loaded, which
  moves the data off a key whose material nobody holds.
- The generated key an `External` key's create response carries (its disaster-recovery copy for Initialize) is
  kept only on request: `keep_generated_key = true` puts it in the state as the sensitive `generated_key`, so
  protect the state accordingly. Alternatively set `key` on a `Barbican`, `Vault` (used when the KV secret does
  not exist yet) or `Cicada` provider to hold one; `OvhKms` keys are generated inside the KMS, so there
  `keep_generated_key` is the only way to a backup.

## Rotating encryption keys

Cicada refuses to delete an encryption key while anything active (filesystems, nodes, secrets, or their
checkpoints) still references it, so a rotation must happen as: create new key → re-point every
reference → delete old key. Terraform's default ordering deletes first and fails; setting
`create_before_destroy` on the key resource produces the correct order:

```hcl
resource "cicada_encryption_key" "main" {
  name = "main-key-v2" # bump the name on rotation: names are unique and both keys briefly coexist
  kind = "Memory"
  key  = replace(replace(random_bytes.main.base64, "+", "-"), "/", "_") # see Memory keys
  lifecycle { create_before_destroy = true }
}
```

With that in place, rotating is one apply that replaces the key under a new `name`. A `name` change
alone renames the key in place, so pair it with the replacement:
`tofu apply -replace=cicada_encryption_key.main` works for every kind (a `Disk` key with an explicit `path`
also needs a new one, since it loads an existing key file; without `path`, the new name names a new file), and
on a key that sets `key`, a new `key` forces it too. A
`Memory` key rotates its material that way, `tofu apply -replace=random_bytes.main`: the same material under a
new key would rotate nothing. Swapping references to a new key resource works as well.
Terraform creates the new key, updates every `encryption_key` reference (Cicada re-encrypts the data
envelopes and the entity's checkpoints under the new key), then deletes the old key last. The replacement of
an `app = true` key takes the app flag and moves the app secrets onto itself as it is created. A move failing
part way there only warns (the new key's `unrotated_app_secrets` counts the rest), and the old key's delete is
then refused while it still holds some: finish the move from the key's page or with `UpdateEncryptionKey`
`app: true`, then apply again.

A filesystem's or environment's rotation failing part way (eg. a node or secret whose previous key awaits
initialization, or whose KMS is unreachable) fails the apply with the new key saved, and the computed
`unrotated_nodes` / `unrotated_secrets` counts the nodes / secrets that kept a previous key (archived ones
included; an active one keeps that key's delete refused). While the count is nonzero, every plan updates the
filesystem / environment, with a warning, to save its encryption key again: fix the cause, and the next apply
rotates the remainder.

## Notes

- New installs come with the Disk key **Local** (default and app key) unless Core skips it
  (`skip_first_key_creation`): filesystems and environments naming no `encryption_key` use the default key.
  Import it to manage it, or create a `cicada_encryption_key` and reference it.
- Optional attributes whose default Core picks keep their current value when removed from the configuration (no
  change is planned): a node's `perm` / `checkpointing` / `interpolation`, a filesystem's `checkpointing` /
  `interpolation`, an encryption key's `cipher`, a secret provider's `cache_ttl_secs` and a filesystem provider's
  `poll_interval_secs`. Set the value explicitly to change it back. A user's `admin` / `super_admin` are the
  exception: they default to `false`, so removing them from the configuration demotes the user.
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

With `CICADA_SIGNING_KEY` instead of the api key pair, the address has to be one Core is configured
with (`http://localhost:9220` as its `host`, or in its `extra_hosts`), see [Signing keys](#signing-keys).

Unit tests: `go test ./...`.

### Publishing

The Terraform / OpenTofu registries require the provider in its own repository named
`terraform-provider-cicada` with signed release binaries (the
[terraform-provider-scaffolding](https://github.com/hashicorp/terraform-provider-scaffolding-framework)
GoReleaser + GitHub Actions setup works as-is). This directory is that module
(`github.com/moghtech/terraform-provider-cicada`); until it is published, use `dev_overrides` as above.
