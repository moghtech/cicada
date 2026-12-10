# Cicada Terraform / OpenTofu provider

A [Terraform](https://www.terraform.io) / [OpenTofu](https://opentofu.org) provider for
[Cicada](https://docs.mogh.tech/cicada), built on the Cicada Core
[read](https://docs.rs/cicada_client/latest/cicada_client/api/read/index.html) /
[write](https://docs.rs/cicada_client/latest/cicada_client/api/write/index.html) API.

It lets you declare your filesystems, files, secrets, providers, policies, roles, devices, keys, users,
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

# A group reads the environment and the filesystem named like it, without
# a policy: group "app" would read the filesystem "app" and the
# environment "app" (not "app/prod"). Policies grant the rest, and write
# access.
resource "cicada_policy" "app_servers" {
  name         = "app-servers"
  groups       = ["app-servers"]
  roles        = ["reader"] # secret:read + file:read
  capabilities = ["secret:update"]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_environment.prod.id] # or ["*"]: every environment
  # "encryption_key:wrap" in capabilities + encryption_keys = [cicada_encryption_key.kek.id]:
  # the WrapKey / UnwrapKey api of a kms key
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

A policy also grants a folder or a file inside a filesystem, with a path entry in `filesystems`. One writer keeps a
filesystem, and the devices read one folder of it, mounted directly with `remote=`:

```hcl
resource "cicada_filesystem" "tls" {
  name = "tls"
}

# certs/ holds the certificates, synced from a local folder.
resource "cicada_filesystem_folder" "certs" {
  filesystem = cicada_filesystem.tls.id
  path       = "certs"
  files = {
    for f in fileset("${path.module}/certs", "**") :
    f => file("${path.module}/certs/${f}")
  }
  delete_unlisted = true
}

# The writer holds the whole filesystem.
resource "cicada_policy" "tls_writer" {
  name        = "tls-writer"
  groups      = ["tls-writers"]
  roles       = ["writer"]
  filesystems = [cicada_filesystem.tls.id]
}

# The devices read certs/ and everything below it, nothing else of tls.
# Periphery: filesystems = ["tls|remote=certs|local=certs"]
resource "cicada_policy" "tls_readers" {
  name         = "tls-readers"
  groups       = ["tls-readers"]
  capabilities = ["file:read"]
  filesystems  = ["${cicada_filesystem.tls.id}/certs/*"]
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
| `signing_key`          | `CICADA_SIGNING_KEY`          | private key of a signing key, which signs the requests                            |
| `jwt`                  | `CICADA_JWT`                  | `Authorization`                                                                   |
| `request_timeout_secs` | `CICADA_REQUEST_TIMEOUT_SECS` | how long a request may take, response included (default 60, `0` = unset)          |
| `token_login`          | `CICADA_TOKEN_LOGIN`          | use the key to get short-lived API tokens (default `false`, [more](#token-login)) |

The provider uses the system trust store to verify the certificate of `address`. For a private CA on Linux, set `SSL_CERT_FILE=/path/to/ca.pem`.

Core answers some writes only after long inline work, so raise `request_timeout_secs` for big repositories
or many records: creating a sourced `cicada_filesystem` or changing its source (a clone and a full sync),
updating a `cicada_provider`'s endpoint or credential (it resyncs every filesystem it sources), and changing a filesystem's
or an environment's `encryption_key` (it rotates every file or secret under it). A request that times out may
still complete in Core: a create then leaves a record Terraform did not record, which the next apply collides
with (409), so import it.

The credential is picked as a unit: the kind set in the provider block wins over the other kinds
from the environment (a `CICADA_JWT` exported for another tool does not replace a configured
`api_key` / `api_secret`, nor `CICADA_API_KEY` a configured `signing_key`). Two kinds from the
same place (both in the block, or both only in the environment) are refused at plan time.

### Token login

With `token_login = true` (or `CICADA_TOKEN_LOGIN=true`), the provider uses the API key pair or the
signing key for one request only. This request gets a short-lived API token (`CreateApiToken`), and
the token authenticates the other requests in the `X-Api-Token` header. The API secret then goes
across the network one time for each token, and the signing key signs one request for each token.
By default (`false`), each request carries the API key pair, or the provider signs each request.
`token_login` has no effect with `jwt`.

Use the token login on a slow network, or for a configuration with many resources. Each signed
request carries about 7 KB of signatures and keys, and Core must accept its timestamp (see
[Clocks and slow networks](#signing-keys)). A token is 44 characters. With an API key pair, use
the token login to send the API secret in fewer requests.

- Each token has a life of 15 minutes. The provider gets a new token 1 minute before the token
  expires. The provider counts this time on its own clock, so the clock of Core is not important.
- If Core does not accept the token (`401`), for example because a user revoked it, the provider
  gets a new token. Then the provider sends the request again one time.
- If Core does not accept the new token either, the error tells you to examine the path to Core:
  a proxy can remove the `X-Api-Token` header. Let the header through, or set `token_login = false`.
- When Terraform stops the provider, the provider revokes its current token. If Core is not
  available at that time, the token stays until it expires. A token that the provider replaced
  is not revoked: it expires 1 minute or less after the replacement.
- Terraform starts the provider for each step of a run, for example the plan and the apply. Each
  start gets a token. The audit log shows a `CreateApiToken` record for each token, and a
  `RevokeApiToken` record for each token that the provider revokes. The profile page shows the
  tokens with the name `Terraform provider`.
- The token has the permissions of the user of its key. Core applies the state of the key to the
  token: when the key is disabled, expires, or is deleted, Core does not accept the token. The
  source IP whitelists of the key and of the user are applicable to the token too.

With `jwt` authentication, Core refuses some writes unless the login is recent: the public keys of devices and their recovery keys, onboarding keys, admin users, users with a password, and a change that enables a credential or makes its source IP whitelist larger. A token from a workload identity (for example a token exchange in CI) cannot do these writes at all. For a configuration that contains these resources, use an API key or a signing key. A device without `public_keys` is none of them: a workload identity creates it, and a recovery key from a user who may create one gives it its first key.

### Signing keys

A signing key is an Ed25519 key pair: Core keeps the public key, and the provider signs requests
with the private key, which is never sent. With the [token login](#token-login), the provider
signs only the request that gets the token. The signature covers the host of `address`, the method,
path, timestamp, a nonce and the body. A signed request carries it in six headers
(`X-Api-Public-Key`, `X-Api-Pq-Public-Key`, `X-Api-Host`, `X-Api-Timestamp`, `X-Api-Nonce` and
`X-Api-Signature`), plus `X-Api-Type`. Create a signing key on the profile page: leave the public key
empty to have Core generate the pair (the private key is shown once), or paste the public key of a pair
you generated, best as its registration string (see [Post-quantum signatures](#post-quantum-signatures)):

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

- **The host:** each signed request is signed for the host of `address`, which `X-Api-Host` names: its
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
  numbers. A `user:password@` in `address` is sent as an `Authorization: Basic` header, for a
  proxy in front of Core which asks for it: Core passes that scheme over next to the signature,
  and the request is signed for the host without it. It is refused with a `jwt`, which is sent as
  that header itself. What can not be signed is refused when the provider is configured.
- **Clocks and slow networks:** Each signed request has a timestamp. Core compares the timestamp
  with its clock. If the difference is more than the tolerance, Core does not accept the request.
  Core then sends a 401 error that gives the difference. The default tolerance is 10 seconds.
  To change the tolerance, set `signed_request_timestamp_tolerance_ms` on Core. With the
  [token login](#token-login), this is applicable only to the request that gets a token.

  The difference includes the time for the request to go to Core. This time includes the time to
  open the connection. On a slow network, or on a network that loses packets, this time also
  includes the time to send the request.

  If Core does not accept the timestamp, the provider signs the request again and sends it again.
  Each new request has a new timestamp and a new nonce. The provider sends a request a maximum of
  4 times.

  The provider measures the time from the signature to the answer from Core. Then the provider
  compares this time with the difference from Core:

  - If the measured time is equal to or more than the difference, the network is too slow for the
    tolerance. The clocks can be correct.
  - If the difference is more than the measured time plus the tolerance, the clocks are not
    synchronized. The provider stops after the first request, because Core cannot accept a
    second request.

  The error message gives the values and the cause:

  - If the clocks are not synchronized, use NTP on the machine that runs Terraform.
  - If the network is slow, run Terraform on a machine with a faster connection to Core. Or,
    increase the tolerance. The maximum tolerance is `60000` (60 seconds). The
    [token login](#token-login) also helps: the provider then signs one request for each token.
- Any other 401 is about the key: the provider's error names the public key that signed, to
  compare with the signing keys on the profile page. A key of another kind (an X25519 key, a
  public key) is refused when the provider is configured, saying what it is.
- Core refuses a signature it has already seen: each signed request is signed anew (a new timestamp and
  nonce). Redirects are not followed, with any credential: they are reported as errors, and
  nothing is sent to where one points.
- The signed path is the one Core receives: a proxy serving Core under a path prefix has to strip it,
  and `address` then carries the prefix.
- Core reads at most 2 MiB of a signed request body (413 otherwise), before verifying it.
- A signing key has the rights of its user, like an api key: an admin's signing key works
  wherever an admin api key is needed below. Signing keys follow the api key rules (enabled,
  expiry, source ip whitelist on top of the user's) and get api tokens like api keys (see
  [Token login](#token-login)).

#### Post-quantum signatures

Every Ed25519 private key has a post-quantum ML-DSA-65 key derived from it (HKDF-SHA256 of its seed),
and the provider signs each signed request with both: `X-Api-Signature` holds the two signatures over one
message, and `X-Api-Pq-Public-Key` the ML-DSA-65 public key. The key is derived once, when the provider
is configured. The two headers are about 7 KB together: a proxy in front of Core has to let headers of
that size through (one capping a request's headers at 8 KB or less refuses them, often with a `431`).

Core enrolls a signing key for post-quantum signatures on its first request signed with both keys:
it keeps the fingerprint of the ML-DSA-65 key (the base64 sha256 of its spki der), and from then on
(Core's `signed_request_post_quantum_signatures`, `enrolled` by default) takes the key's requests only
signed with both keys, never with another ML-DSA-65 key. A key can also be enrolled from the start,
registered as its registration string `<public key>.<fingerprint>` (105 characters) in place of the
public key alone, which a Core with `signed_request_post_quantum_signatures = "required"` asks of every
key. With OpenSSL 3.5 or later, the registration string of a key you generated:

```sh
key=cicada.key
seed=$(openssl pkey -in "$key" -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n') &&
[ ${#seed} -eq 64 ] &&
pq_seed=$(openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:"$seed" -kdfopt salt: \
  -kdfopt info:'mogh_pki ML-DSA-65 seed v1' HKDF | tr -d :) &&
[ ${#pq_seed} -eq 64 ] &&
pq_key=$(openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:"$pq_seed") &&
fingerprint=$(printf '%s\n' "$pq_key" | openssl pkey -pubout -outform DER | openssl dgst -sha256 -binary | base64) &&
echo "$(openssl pkey -in "$key" -pubout | sed -n 2p).$fingerprint"
```

Each step has to work before the next runs, so a failing one (an OpenSSL before 3.5 has no ML-DSA-65)
prints no registration string. Core refuses the fingerprint such a failure would leave
(`47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`, the sha256 of nothing).

When the provider is configured, its error after a 401 for the key names the key's registration
string too.

If something between the provider and Core (a proxy) drops the `X-Api-Pq-Public-Key` header, Core
refuses the request (`401 X-API-SIGNATURE is not a signature (64 bytes, base64): it is a hybrid
signature, which comes with X-API-PQ-PUBLIC-KEY`), and the provider's error says to let the header through.

A key registered without its fingerprint where Core takes only enrolled keys (`This key is registered
without its post-quantum key`), or with the fingerprint of another key (`Signed with another
post-quantum key`), is deleted on the profile page and created again with its registration string,
which the provider's error gives.

### Permissions

Run the provider as a user without admin whose policy holds the `manager` role (every capability) over every
scope, `managed_groups = ["*"]` included, or with an admin key. The credentials are verified at plan time.

```hcl
resource "cicada_policy" "terraform" {
  name            = "terraform"
  groups          = ["terraform"] # a group of the provider's user
  roles           = ["manager"]
  environments    = ["*"]
  filesystems     = ["*"]
  encryption_keys = ["*"]
  providers       = ["*"]
  managed_groups  = ["*"]
}
```

Core refuses a policy granting more than its writer holds (403), so an admin sets this one up. The policy writes
reach only the policies whose `groups` all fall within the writer's `managed_groups`: `["*"]` lets the provider manage
every `cicada_policy`, and without a `managed_groups` scope the role's policy writes reach none. A narrower
configuration works with a narrower policy, such as `managed_groups = ["payments", "payments/*"]` for the group
`payments` and every group named `payments/...`. The table lists what each resource needs, each capability over the scope
of its kind (see `cicada_policy`). A refresh needs the matching `:list` or `:read` too: `secret:read` for a
`cicada_secret` that sets `data` (`secret:list` for one that does not: its refresh reads no value), `file:read` for
a `cicada_node` that sets `data` (`file:list` for a folder, or a file that does not), `role:read` for a role. A provider or an encryption key reads
redacted without `provider:read` / `encryption_key:read` on it, so managing (or even refreshing) it without them
produces spurious diffs.

| Resource                      | Capabilities                                                                                                                                                                                                                                                                     |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cicada_environment`          | `environment:create` / `update` / `delete`, plus `encryption_key:attach` on its `encryption_key` and `environment:attach` on its `parent`. A `name` change takes `environment:rename` and a `parent` change `environment:move`, each on every environment whose path changes. A `parent` change (to the root included) also needs `secret:read` on every environment whose path changes, since it hands them to the policies holding a subtree entry above the new place, and a new `parent` needs `secret:read` there too. While implied group access is on, the capabilities of implied group access (the `reader` role) are also necessary. For a new environment, you must have them on its `parent`. For a rename or a `parent` change, you must have them on each environment that gets a new path. A `checkpoint_retention` other than `0` (on a create too), or removing it, also takes `checkpoint:delete` on the environment (on a create, on every environment or by a subtree entry at or above its `parent`) |
| `cicada_secret`               | `secret:create` / `update` / `delete`; a `name` change takes `secret:rename`, and a move to another `environment` takes `secret:move` and `secret:read` on the old one and `secret:create` on the new one; a `checkpoint_retention` other than `0` (on a create too), or removing it, also takes `checkpoint:delete` on the secret's environment |
| `cicada_environment_env_file` | `secret:read` and `secret:create` / `update` / `delete`                                                                                                                                                                                                                          |
| `cicada_secret_mapping`       | `mapping:create` / `update` / `delete`, plus `provider:attach` on its `provider_id`; a move to another `environment` takes `mapping:move` on the old one and `mapping:create` on the new one |
| `cicada_filesystem`           | `filesystem:create` / `update` / `delete`, plus `provider:attach` on its `provider_id` for a source (and `filesystem:source` to change the source later), and `encryption_key:attach` on its `encryption_key`. A create needs nothing more, sourced or not. For a `name` change, you must have `filesystem:rename`. While implied group access is on, you must also have the capabilities of implied group access (the `reader` role) on the filesystem. Updates send only the changed attributes, so a rename alone needs no `filesystem:update`. A `checkpoint_retention` other than `0` (on a create too), or removing it, also takes `checkpoint:delete` on the whole filesystem (on a create, on every filesystem) |
| `cicada_node`                 | `file:create` covering the node's path (the filesystem, or a path entry on the parent or above it), `file:update` and `file:delete` on the node. A `name` change takes `file:rename` and a `parent` change `file:move`, each on the node and everything below a folder, with `file:read` on them and `file:create` covering the new path (for a folder, the new path and everything below it), since a rename or a move hands the node to the new path's readers. Only the other attributes take `file:update`. A `checkpoint_retention` other than `0` (on a create too), or removing it, also takes `checkpoint:delete` on the node's path (for a folder, on it and everything below it) |
| `cicada_filesystem_folder`    | `file:read` covering the target folder and everything below it, then `file:create` / `update` / `delete` covering what the apply adds, changes and archives. A path entry on the folder's contents (`<path>/*`) is enough. A destroy also needs `file:list` there |
| `cicada_provider`             | `provider:create` / `delete`, plus `encryption_key:attach` on the key its inline credential rests under. `provider:update` to change its `name`, `cache_ttl_secs`, `poll_interval_secs` or that key (`encryption_key`), and `provider:connect` to change its connection (endpoint, credential, settings), with `encryption_key:custody` on the keys living on it. Updates send only the changed attributes, so a credential rotation alone needs no `provider:update` |
| `cicada_encryption_key`       | `encryption_key:create` / `update` / `delete`, plus `provider:attach` on its `provider_id` and `encryption_key:attach` on each of its `parts`. Moving it to another provider needs `encryption_key:custody`, and so does a change of its `parts`, which also needs `encryption_key:attach` on each added part. A `name` change takes `encryption_key:rename`. Updates send only the changed attributes, so a rename alone needs no `encryption_key:update`. To set the `default` flag on a key, or to remove it from the key that has it, you must have `encryption_key:update` on all keys. You must also have it to make a key with `default = true`. An update that does not change the flag does not send it |
| `cicada_device`               | `device:create` / `update` / `delete`, plus `device:credential` to change `public_keys` and `device:read` for `current_public_keys` (empty without it), within `managed_groups`. If a `cicada_trusted_issuer` names the device as `review_device`, only an admin key can change its `public_keys` or `delete_after_disconnect_secs`, or delete it |
| `cicada_recovery_key`         | `device:credential` on its `device` (create, delete; a delete out of reach is a `403`, and the key stays), whose groups must grant nothing the provider's key lacks, and `device:read` on the device for every refresh (without it the plan fails with a `403`). An admin key for a device a `cicada_trusted_issuer` names as `review_device`. Never a workload identity (`403`) |
| `cicada_onboarding_key`       | `onboarding_key:create` / `update` / `delete`, plus `onboarding_key:read` to read `public_key` back (cleared without it), within `managed_groups`                                                                                                                                |
| `cicada_user`                 | `user:create` / `update` / `delete`, within `managed_groups`, on users without admin                                                                                                                                                                                             |
| `cicada_policy`               | `policy:create` / `update` / `delete` over its `groups`, which must all fall within `managed_groups` (`["*"]` for `groups = ["*"]` or no groups), and everything the policy grants                                                                                              |
| `cicada_role`                 | `role:create` / `update` / `delete`; an update also takes `policy:update` reaching every policy granting the role (a narrowing one included), and everything it adds to them, over their scopes                                                                                                                                                |
| `cicada_builtin_role`         | `role:update`, destroying (a reset) included, plus `policy:update` reaching every policy granting the role, and everything the change adds to them, over their scopes                                                                                                                                               |

The rest takes an **admin** key whatever the policies. An admin holds every capability, custody included,
and the powers no capability grants. These are `cicada_login_provider`, `cicada_trusted_issuer` and its rules,
`cicada_supporter_key` / `cicada_supporter_branding`, a `cicada_user`'s `admin` and any write on an admin user, the
attributes naming a file on the Core host, and an encryption key's `app` flag. The paragraphs below give
the details.

`cicada_user` takes an **admin** key to create a user with `admin` set, to flip the flag on an existing user, and for
any update or delete of a user who is an admin — Cicada answers 403 otherwise. Users without admin take `user:*`
alone: the provider sends `admin` on an update only when the value actually changes, so renaming or regrouping such a
user does not need an admin key.

Attributes naming a file on the Cicada Core host need an **admin** key to set or change, since Core
reads the file (and sends a credential file's contents to the provider's endpoint): `token_path`, `certificate_path` /
`certificate_key_path` and `jwt_path` (the workload identity token file, see the `cicada_provider` row) on
`cicada_provider`, an absolute `path` on a `Disk` `cicada_encryption_key` (a relative one, or none, names a file in
Core's key directory and needs no elevation), and a `Git` `cicada_provider` `endpoint` that is a local path or `file://`
URL instead of https. Cicada answers 403 otherwise. The provider sends them only when they change (or with a new
endpoint, below), so other updates of such resources (a rename, a new poll interval) work without one, and
removing one needs none either (a `cicada_provider` encryption keys live on takes `encryption_key:custody` on them,
below; a removed `jwt_path` must be replaced by a credential in the same apply, since Core refuses to leave a provider
without one, a `Git` host aside).

Changing where a stored credential is sent needs the credential again in the same request, so Core never sends the
stored one to a new endpoint: a `cicada_provider`'s `endpoint`, and the `auth_endpoint` of a `Barbican` provider (the
Keystone application credential secret is sent there) or an `OvhKms` provider (a service account's client secret is
sent to its token endpoint). So does a `Cicada` provider's `credential_id` (another remote api key, or the auth mode:
the stored credential belongs to the old one). Cicada answers 400 otherwise. The provider sends the configured
credential along with such a change. An inline `credential` (with `certificate` / `certificate_key` for `OvhKms`)
counts from any key holding `provider:connect`, but the credential file paths (`token_path`, `certificate_path` /
`certificate_key_path`) and a workload identity's `jwt_path` (re-sent the same way: the token file's contents go to
the endpoint like a credential) count only from an **admin** key, even unchanged. So without an admin key, repoint
a provider that reads its credential from files by switching it to an inline `credential` in the same apply
(a provider encryption keys live on also takes `encryption_key:custody` on them, below). A provider holding no credential (a `Git`
provider for public repositories) changes its endpoint freely, and a `Git` config dropping its credential in the same
apply sends `clear_credential` along, which Core accepts: the stored credential is dropped, never sent to the new
endpoint (the other kinds always hold one).

`cicada_encryption_key`'s `app` flag needs an admin key to change (setting it moves every app secret onto the key),
and so does destroying the app key; the provider sends `app` only when it changes, so other updates of the key work
without it. To change the `kms` flag, you must have `encryption_key:custody` on the key (setting it opens the key to the users a `cicada_policy` grants
`encryption_key:wrap` on it through the WrapKey / UnwrapKey api; unsetting it cuts the Cores
wrapped under it off): sent only when it changes. Moving an `External` key to another `provider_id` takes
`encryption_key:custody` on the key (every load of the key goes through its provider, which is handed the key's
location on the KMS, or its wrapped material), and creating a `Vault` key whose `path` already holds a key, or a
`Disk` key whose key file already exists, takes an admin key (the create adopts that key and returns its material).
Changing a `Split` key's `parts` needs `encryption_key:custody` on the key and `encryption_key:attach` on each added
part, since the parts decide who can load the key (a key the app secrets load through needs an admin key); the
provider sends `parts` only when the set changes.
While any encryption key lives on a `cicada_provider` (archived ones included), changing its `endpoint`,
`auth_endpoint`, `credential_id`, a `Vault` provider's `namespace` / `kv_mount` / `auth_mount` (a new namespace or KV
mount also relocates every key, see the `cicada_provider` row), inline credential parts, credential file paths
(removing one included) or workload identity (`jwt_path`, `role`, the federation settings) takes
`encryption_key:custody` on those keys, and every update but a rename or a new `cache_ttl_secs` / `poll_interval_secs`
of a `cicada_provider` the app key (or a key holding a login provider's client secret) loads through, directly or down
its chain, takes an admin key; the provider sends a provider's `endpoint`, `auth_endpoint`, `credential_id`, Vault
settings, workload identity and inline credential only when they change (the credential, or `jwt_path`, also with a
new endpoint), so a rename needs neither. It sends `name`, `cache_ttl_secs`, `poll_interval_secs` and `encryption_key`
only when they change too, so a change of the connection or the credential alone needs no `provider:update`. A new
`encryption_key` alone sends no credential either: the provider moves the stored credential onto it with
`UpdateProviderEncryptionKey`, which takes `provider:update` and `encryption_key:attach` on the new key (on a
provider the app secrets load through, an admin key) and syncs no sourced filesystem. An update stores the
connection and does not verify it. Use `TestProvider` to verify it.

`cicada_login_provider` and `cicada_trusted_issuer` always need an admin key, and so do their data
sources and refreshes (the listings carry the configuration): a login
provider can sign users up, a trusted issuer hands out tokens. Neither makes anyone an admin: an OIDC login maps its
groups onto the user's groups, and a rule's user holds the rule's `groups`, which grant access through the policies
naming them. They send the auth api's own management requests (`/auth/manage/...`), which take an api key or a
signing key for these alone; with `jwt` auth they only work within the reauthentication window of a fresh login (for
a token from a token exchange, such as `POST /auth/token` or the Vault `auth/jwt/login`, the window counts from the
user's login at the external provider, not from when Cicada issued the token).

`cicada_supporter_key` and `cicada_supporter_branding` need an admin key too, and so does the `cicada_supporter_key`
data source (the branding is readable by every user): they send the supporter api's own requests (`/supporter/write/...`,
`/supporter/read/GetSupporterKeyInfo`), which take an api key or a signing key like `/auth/manage` does, and refuse a
workload's credential.

## Resources

| Resource                 | Notes                                                                                                                   |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------- |
| `cicada_filesystem`      | Destroying archives it; purging it (Archive page, or a second delete through the API, which takes `filesystem:purge`) deletes every node on it. Renaming it needs `filesystem:rename`, and while implied group access is on the capabilities of implied group access (the `reader` role) on it: devices mount it by name, and the group named like it reads it without a policy. `provider_id` (a `cicada_provider` serving filesystems: a `Git` host or another Cicada Core) + `repo` source it from a git repository (`git_ref` / `subpath` refine it) or from a filesystem on another Cicada Core (`repo` = the remote filesystem's id or name, `subpath` a remote folder or file; the interpolation defaults to the remote filesystem's). A `Cicada` source syncs raw templates, interpolated locally, unless `source_environments` lists remote environments (ids or paths, in order, at most 32) for the remote to render the files with: rendered files hold the resolved remote secrets, readable by anyone who can read the filesystem, and never interpolate again locally. |
| `cicada_node`            | A file or folder. `parent` is an inode number (`1` = root, or `cicada_node.dir.inode`). `perm` is an octal string of 3 or 4 digits, at most `7777` (Cicada refuses more with 400; checked at plan time). Destroying a folder is recursive. Changing `filesystem` or `kind` replaces the node. |
| `cicada_filesystem_folder` | Bulk manage a filesystem folder's files from a local folder — `files = { for f in fileset("${path.module}/configs", "**") : f => file("${path.module}/configs/${f}") }` — replacing one `cicada_node` per file. `path` picks the target folder (default `""`, the filesystem root; created with its ancestors when missing; changing either it or `filesystem` replaces the resource). `permissions` / `interpolation` set per-path permission bits (octal strings of 3 or 4 digits, at most `7777`, like a `cicada_node`'s `perm`) and interpolation modes; their keys must name paths in `files`, and files without an entry are reset to the defaults (no perm, which tmpfs mounts deliver as `0600` / `Inherit` — an explicit `Inherit` entry is refused, since Cicada cannot tell it from none). Applying only writes (and audit-logs) the files whose contents, perm or mode actually changed. Contents are UTF-8 text and the whole declaration travels in one request under Core's 2 MiB body cap: config-sized text trees, not bulk data. `delete_unlisted = true` makes the declaration authoritative for the folder (topmost unlisted nodes are archived, subtrees along); a node in the way of a declared path under the other kind is archived and replaced either way; devices writing the same files over their mounts are reverted on the next apply (checkpointing keeps their history). Destroying deletes (archives) the declared files and prunes the folders they implied when emptied, never the target folder itself. Same migration rule as the env file: when replacing `cicada_node` resources, drop them from state rather than destroying them. Provider-sourced filesystems refuse the sync. Import by `<filesystem>` or `<filesystem>:<path>`. |
| `cicada_environment`     | A secret environment: the container secrets live in, holding the environment-wide `encryption_key`. Environments form a tree: `parent` (an `env_...` id; paths are refused at plan time) nests one under another, `name` is the leaf name (unique among siblings) and the computed `path` (`app/prod`) is how interpolation, the Vault API and the data source lookups address it. A child inherits its parent's secrets: interpolation (`cicada_node` with `environments`), mounts and the Vault API reading `app/prod` see `app`'s secrets beneath its own, while the `cicada_secret` data source looks a secret up only in the environment that holds it. Renaming or reparenting moves the whole subtree in place, changing which groups read it without a policy (the group named like an environment's `path` reads it); reparenting also changes which policies reach it through a subtree entry (`"<id>/*"` in `cicada_policy.environments`) above it. The descendants' `path` in state only follows on the next refresh (they are not part of the apply): reference child environments by `id` where the value matters within the apply, and record the new paths with `tofu apply -refresh-only` (or the next apply) afterwards. An update of a resource plans what another resource may change in the same apply as known after apply: an environment's `path`, a secret's / secret mapping's `environment_name`, a secret's / node's `encryption_key` and a filesystem's `link`. Destroying archives it, after which it reads as gone (Cicada does not read archived environments), so Terraform never purges it: purge it with its secrets and mappings from the Archive page, or with a second delete through the API. Archiving is refused (409) while active children remain, so destroy the children first. |
| `cicada_secret`          | `data` is sensitive. Secrets are unique by `name` + `environment` (an `env_...` id) and encrypt under the environment's key. `environment_name` reports the environment's path. The data source's name + environment lookup is local to that environment (no inheritance). A secret whose environment was archived outside Terraform takes no writes (400) until the environment is restored, so the plan recreating the environment cannot move the secret into it: restore the environment, or drop the secret from state. |
| `cicada_environment_env_file` | Bulk manage an environment's local secrets from a `.env` file (`env_file = file("${path.module}/.env")`, keep it gitignored). `#` comments directly above an entry are the secret's description. Only changed secrets are written (and audit-logged). `delete_unlisted = true` makes the file authoritative for the whole environment; leave it `false` next to `cicada_secret` resources. Destroying deletes (archives) the secrets named in the file. Only the environment's own secrets are in scope: it reads the environment `local_only`, so entries inherited from parent environments are never part of it. When replacing existing `cicada_secret` resources with it, drop them from state (`removed` block with `destroy = false`, or `terraform state rm`) rather than letting Terraform destroy them in the same apply. Import by environment id. |
| `cicada_secret_mapping`  | One resolution rule on a provider serving secrets (`provider_id`: a `Vault`, `Barbican` or `Cicada` `cicada_provider`): which remote location (`mode` + `path`) serves the `environment` (an `env_...` id), at `position` (`0` or more) in its fallback chain. On a `Cicada` provider, `mode` is `Map` and `path` names one remote environment (by id, recommended, or path; surrounding slashes are tolerated — Core stores the path trimmed, state keeps the configured spelling), served with everything the remote resolves for it. Names are unique per environment only. Creating it, and changing `provider_id`, `mode` or `path`, verifies against the remote store (a failure changes nothing); a rename or a new `environment`, `position` or `field` never contacts it. Destroying deletes it permanently. |
| `cicada_policy`          | Grants `groups` (`["*"]` alone: everyone, users and devices alike) capabilities named `area:verb` (`secret:read`, `file:move`, `provider:attach`) through `roles` (built-in ones by name: `base`, `reader`, `editor`, `writer`, `key-manager`, `manager`, ..., listed with their capabilities on the docs' [Roles and Capabilities](https://docs.mogh.tech/cicada/docs/access-control/roles-and-capabilities) page; custom ones, `cicada_role`, by id; Core refuses an unknown one, and a built-in one by id) and explicit `capabilities` (checked at plan time against the catalog Cicada's code writes). Each capability applies to the scope of its kind: `secret:*` / `environment:*` / `mapping:*` to `environments`, `file:*` / `filesystem:*` to `filesystems`, `encryption_key:*` (`encryption_key:wrap` is the WrapKey / UnwrapKey api of encryption keys holding the `kms` flag: this Core as a KMS, see `cicada_encryption_key`) to `encryption_keys`, `provider:*` to `providers`, and `device:*` / `onboarding_key:*` / `user:*` to the principals whose groups all fall within `managed_groups` (never an admin; one of no group takes `["*"]`), and `policy:read` / `create` / `update` / `delete` to the policies whose `groups` all fall within them (a policy for everyone, or of no group, takes `["*"]`). The global ones (creating environments, filesystems, keys and providers, `role:*`, `log:read`, ...) need no scope. An explicit capability without a scope of its kind is refused at plan time; a role's reaches nothing. Core refuses (403) a policy granting more than the caller holds. Every list is a set. A scope holds ids (group names for `managed_groups`), or `["*"]` alone for everything of its kind, current and future (`"*"` next to other entries is refused at plan time). `environments` also takes subtree entries, an environment id followed by `/*`: every environment below that one, at any depth, current and future, but not the environment itself (`environments = [cicada_environment.app.id, "${cicada_environment.app.id}/*"]` covers both). A subtree entry by path, or one on another scope, is refused at plan time. `filesystems` also takes path entries, a filesystem id followed by `/` and a path inside it: `"<id>/<path>"` covers the node at the path (a file, or a folder itself: its modes and settings, not its contents nor its name, which changes everything below it), and `"<id>/<path>/*"` everything below the folder at the path, at any depth, current and future, archived nodes included, but not the folder itself (`filesystems = ["${cicada_filesystem.tls.id}/certs/*"]` next to a `cicada_filesystem_folder` syncing `certs/` reads that folder's files alone; list both entries to cover the folder and its contents). The filesystem is held by id and the path by its text, which need not exist yet: a folder renamed or moved away leaves the entry, and one placed at the path takes it. Every `file:*` capability and the file side of the checkpoint capabilities apply through a path entry, `filesystem:*` stays per whole filesystem, and a path entry's holder lists the filesystem and the folders on the way down to the entry. Granting one takes holding the capabilities on the filesystem, on the same entry, or on a folder entry above it (403); entries on every current child cover no folder entry. `"<id>/*"` is refused (write the id), and so are a trailing slash, an empty, `.`, `..` or `*` component, and a path entry on another scope, all at plan time. `effective_capabilities` (the roles' and the explicit ones, minus those without a scope) and `role_names` are read-only, unknown in the plan of every update. An edit of a role (`cicada_role`, `cicada_builtin_role`) reaches the policy at once, and its `effective_capabilities` in state on the next refresh. `secret:read` (in `reader` and the roles above it) lets the groups read the secrets' values (secret reads, env file exports, the Vault API), not only interpolate them. Grants flow up the environment tree: granting `app/prod` brings what it inherits from `app` along, granting `app` grants nothing below it. A subtree entry grants down: `app/*` covers every environment below `app`, one created there later included, and follows `app` through renames and moves. Granting it takes holding the capabilities over it, over a subtree above it, or over every environment (403); grants on each current child do not count. A group already reads the environment whose `path` is its name and the filesystem of its name without a policy (implied group access, values included, unless the Core config sets `disable_implied_group_access`): group `app/prod` reads `app/prod`, group `app` reads `app` alone. A policy grants the rest, and access to anything named otherwise. |
| `cicada_role`            | A custom role: a named set of `capabilities` (`area:verb`, checked at plan time against the catalog, which the docs' [Roles and Capabilities](https://docs.mogh.tech/cicada/docs/access-control/roles-and-capabilities) page lists) which a `cicada_policy` grants by the role's `id`, next to the built-in roles it grants by name (`roles = ["writer", cicada_role.release_manager.id]`). The capabilities apply to the scopes of each policy granting the role, like the policy's own: one whose scope a policy lacks reaches nothing there. Editing the role reaches every policy granting it at once, so Core refuses (403) an update adding a capability the caller does not hold over the scopes of each such policy, and any update (a narrowing one included) unless the caller's `policy:update` reaches each such policy. `name` is unique among roles and takes no built-in role's (400); a rename keeps the grants, which go by id. Destroying deletes the role permanently, which Core refuses (409, naming them) while a policy grants it: Terraform updates or destroys the `cicada_policy` resources referencing it first. `policies` (read-only) lists the ids of the policies granting it. Importing a built-in role here is refused: see `cicada_builtin_role`. |
| `cicada_builtin_role`    | Overrides one of Cicada's built-in roles (`name`: `reader`, `writer`, `manager`, ...; checked when applied, and another name replaces the resource): its `description` and `capabilities`, which reach every policy granting the role. Every built-in role exists already, so creating the resource adopts the role and applies what is configured; an attribute left out keeps the role's current value. While managed, Core stops keeping the role at its built-in definition (`auto_update` is `false`, and a reset outside Terraform plans it back off), so upgrading Cicada leaves the role as configured. Destroying resets the role to Cicada's definition, `auto_update` on again: to stop managing it and keep the override, drop it from state instead (`removed` with `destroy = false`). Import by name or id. |
| `cicada_device`          | Prepare a device ahead of its machine without `public_keys` (its name, groups and settings: a `cicada_recovery_key`, set as `CICADA_RECOVERY_KEY` on the machine, then gives it its first key), register one with known public keys (`public_keys`, at least one; any of them authenticates it), or import an onboarded device to manage its settings (no `public_keys` needed). Each is an Ed25519 public key as the base64 of its SPKI der, the 60 character line `openssl pkey -in device.key -pubout` prints between BEGIN and END (checked at plan time; Core stores this form, so the PEM itself is refused), or its registration string `<public key>.<fingerprint>` (the fingerprint of the post-quantum key derived from its private key, see [Post-quantum signatures](#post-quantum-signatures); a Periphery logs its own as `Public Key` at startup), which enrolls the key from the start: Core then takes its requests only signed with both keys. A key given alone is enrolled by its first request signed with both keys. `current_post_quantum` maps each enrolled key the device holds to its fingerprint. Use the device's own key pair, never an onboarding key's public key: every holder of that private key would authenticate as the device. Devices are normally onboarded via an onboarding key instead. `public_keys` is what Terraform sets: it is sent at creation, and again only when the configuration changes it. The new keys then replace the ones the device holds (the plan warns), unless it holds exactly them already: each key configured with a fingerprint enrolled with that one, a key configured alone whether it is enrolled or not (Core keeps a key's fingerprint through a write naming it alone). Configuring the fingerprint of a held key which is not enrolled sends the keys to enroll it (the plan warns). Another fingerprint than the one a key is enrolled with is refused by Core (`409`, the plan warns): to change it, apply another key first, then this one again, or replace the device (`-replace`). A recovery key and a Periphery rotating its own key change the keys server side, which is no change of the configuration: no apply sets them back, `current_public_keys` reports the keys the device holds, and removing `public_keys` from the config keeps them. `cidr_whitelist` restricts the source ips its requests are accepted from (CIDR ranges / bare ips; empty allows all). `key_max_age_secs` expires each public key that long after it was added (`0`, the default, never expires; otherwise 3600 up to 3153600000): the Periphery rotates its key on its own once a third of the lifetime is left, and the lifetime counts from the later of the key's creation and the last change of this value, so a change never expires a key at once. |
| `cicada_recovery_key`    | A single-use recovery key of a `device`: its Periphery, started with `private_key` as `CICADA_RECOVERY_KEY`, generates a key pair and registers it as the device's only key (the first key of a device created without `public_keys`, or a new one after an expired or lost key). `private_key` is returned once at creation and kept in state (sensitive, in plain text in the state file): until the key is used, whoever reads the state can take the device over, so protect the state and set `expires` (unix ms, kept to the second; `0`, the default, never expires). Core enrolls the key it generates for post-quantum signatures (`post_quantum`, the fingerprint of its ML-DSA-65 key). The device's machine uses the key, not Terraform: `consumed_at` reports it, and a used or expired key stays until it is destroyed or replaced (`-replace`, or another `device` or `expires`: nothing of a key changes in place). A key deleted outside Terraform reads as gone and the next apply creates a new, unused one, so remove the resource from the config once its key has done its work. Import it as `<device id>/<recovery key id>`. |
| `cicada_provider`        | The connection to an external system: `endpoint` + one credential, whose `kind` decides what it serves (`serves`, read-only): `OvhKms` (an OVHcloud KMS domain) serves encryption keys; `Barbican` (an OpenStack Key Manager) and `Vault` (HashiCorp Vault / OpenBao) serve encryption keys and secrets; `Cicada` (another Cicada Core) serves encryption keys, secrets and filesystems; `Git` (a git host) serves filesystems. The linked resources name it as `provider_id`: an `External` `cicada_encryption_key`, a `cicada_secret_mapping`, a sourced `cicada_filesystem`. The credential is supplied as `credential` (stored encrypted on the Cicada database under an `encryption_key` bootstrap key of any kind — the default key when left out, as for environments and filesystems, read back as `encryption_key` — and never read back itself; each inline part has a `_wo` twin, see [Write-only credentials](#write-only-credentials); a chain looping back to the provider is refused) or `token_path` / `certificate_path` (files on the Core host; setting or changing a path needs an admin key, see [Authentication](#authentication)), or replaced by a workload identity (`Vault`, `Barbican` and `Cicada` only): `jwt_path` (a file on the Core host, the same admin rule, no bootstrap key) names a JWT the platform issues and rotates (a projected Kubernetes service account token), which a `Vault` provider logs in with at `auth_mount` (`auth/kubernetes` when unset) as `role`, a `Barbican` provider presents to Keystone's federated login (`federation_idp`, `project_id`, optional `federation_protocol`, `openid` when unset) and a `Cicada` provider exchanges at the remote's `/auth/token` (a trusted issuer rule there names the workload user); never with a credential, `encryption_key` or `credential_id`, and each companion only with `jwt_path` on its kind (all checked at plan time). Every kind but `Git` needs one of the three; a `Git` host without one serves public repositories. Per kind: an `OvhKms` provider takes `kms_id` (fixed at creation) and authenticates with a bearer token, an mTLS certificate (`certificate` / `certificate_key`, or `certificate_path` / `certificate_key_path`) or a service account: `credential_id` is its OAuth2 client id and the credential (never a certificate) its client secret, exchanged at `auth_endpoint` (the OAuth2 token endpoint, only with `credential_id`; unset, the EU region's `https://www.ovh.com/auth/oauth2/token`). A `Barbican` provider needs `auth_endpoint` (Keystone) and `credential_id` (the application credential id) unless it logs in with a workload identity. A `Vault` provider logs in with a token, via AppRole when `credential_id` (the role id) is set, or via the JWT login, and takes three optional settings refused on the other kinds: `namespace` (sent as `X-Vault-Namespace` with every request: `admin` on HCP Vault Dedicated, or a Vault Enterprise namespace; printable ASCII), `kv_mount` (a KV v2 mount at a nested path, eg. `teams/a`: an `External` key's or a mapping's `path` is then the location under it, while unset the path's first segment names the mount) and `auth_mount` (the AppRole or JWT auth method mounted elsewhere than `auth/approle` / `auth/kubernetes`, `auth/` included, eg. `auth/team-approle`). Each is written as Core requires, checked at plan time (without surrounding slashes or whitespace, every `/`-separated segment plain, never empty: leave it out for the default), and sent only when it changes, a removed one as a clear; a new `namespace` or `kv_mount` relocates every key living on the provider, archived ones included (Core never rewrites a key's stored `path`, so one whose secret was not moved there in Vault first fails to load; the plan warns) and reinterprets every mapping's `path`. A `Cicada` provider authenticates as a user of the remote Core (a dedicated non-admin one, granted exactly what it serves): `credential_id` = that user's api key (`K_..._K`) with its secret (`S_..._S`) as the credential, or no `credential_id` and the private key of one of its signing keys (both checked against the mode at plan time; a signing key is an Ed25519 key, and Core signs its requests for the host of `endpoint`, which the remote has to know itself by: its `host` or one of its `extra_hosts`), or the workload identity; `http://` is accepted with a plan warning (the secret values, file contents and wrapped keys travel unencrypted), never a local path, and `kms_id`, `auth_endpoint` and the certificate fields never apply. A `Git` provider takes an https `endpoint` (`http://` is refused at plan time; a local path / `file://` URL on the Core host needs an admin key) and an optional https token as the credential, and never `credential_id`. `cache_ttl_secs` (`0` or more; the kinds serving secrets) and `poll_interval_secs` (`0`, manual Refresh only, up to 3153600000; the kinds serving filesystems) are refused on the other kinds at plan time. Creating a `Vault` / `Barbican` / `Cicada` provider verifies the credential against the remote (a `Cicada` provider never accepts this Core's own address), so it must be reachable from Cicada Core at apply time then; an `OvhKms` provider's service account login is verified at create and the KMS itself when its first key is created, a `Git` host when a filesystem sources a repository. An update stores the change and does not verify it. After an update, use `TestProvider` to make sure that the connection is correct. Core never returns the inline credential, so an update sends it only when a part (or a twin's version) or the endpoint changes (or the provider switches from files or a workload identity), under the planned `encryption_key`; one changed outside Terraform is not restored by unrelated updates, and a rename never contacts the remote. A new `encryption_key` alone moves the stored credential onto it (`UpdateProviderEncryptionKey`) without sending it, syncing no filesystem; removed from the configuration, the credential stays under the key it rests under (no change is planned). Changing `endpoint` (or a `Barbican` / `OvhKms` provider's `auth_endpoint`, or a `Cicada` provider's `credential_id`) sends the configured credential, or `jwt_path`, along (see [Authentication](#authentication)); `jwt_path` and its companions are otherwise sent only when they change, a dropped `jwt_path` as a clear next to the credential replacing it. Changing the endpoint, the credential, `credential_id` or `jwt_path` syncs every sourced filesystem during the apply; other updates do not. Only `kind` and `kms_id` force a replacement. Removing a credential part (`credential` / `certificate`), a path or an `OvhKms` `auth_endpoint` from the config clears it in place, eg. an `OvhKms` provider dropping `token_path` for mTLS only; an `OvhKms` inline credential is sent as exactly the configured parts, so a stored part the config leaves out is cleared, including one stored before an import; a `Git` config dropping its credential sends `clear_credential`. While encryption keys live on it (archived ones included), changing its connection or credential (`endpoint`, `auth_endpoint`, `credential_id`, the Vault settings, the inline parts, the paths, the workload identity) takes `encryption_key:custody` on them (see [Authentication](#authentication)). Destroying archives it, which is refused while an active key lives on it; while archived its mappings stop resolving and its filesystems stop syncing (keeping their last synced content), until it is restored or permanently deleted from the Archive page (which deletes the mappings and releases the filesystems with their content). |
| `cicada_encryption_key`  | `Memory`, `Disk`, `Database`, `External` or `Split`. `External` keys live in the KMS of the `cicada_provider` set as `provider_id` (one serving encryption keys, never a `Git` host; setting it is what makes a key `External`, so `kind` may be omitted then), whose kind decides the store: `OvhKms` generates the key inside the KMS, wrapped by the service key `key_id`; `Barbican` stores it as a secret; `Vault` holds it in the KV secret at `path` (fixed at creation, never read back; a `path` already holding a key is adopted, which needs an admin key); `Cicada` wraps it through the remote Core's WrapKey api under the remote encryption key `key_id` (id or name; it must hold the `kms` flag there — a provided `key` is allowed, `path` is not), keeping only the wrapped blob. `Split` keys build their master key from shares, one per part: `parts` names two to eight other encryption keys by id, of any kind (setting it is what makes a key `Split`, so `kind` may be omitted then). Each share rests on the database encrypted under its part, so the key loads only when every part does (a `Memory` part awaiting initialization keeps it unloaded), and the database with only some of the parts cannot decrypt. Losing any part loses everything under the key, so back every part up. Cicada hands no `Split` key's material out, so `keep_generated_key` is refused at plan time; a provided `key` is accepted, but whoever holds it holds the whole key. `cipher` picks `XChaCha20Poly1305` (default) or `Aes256Gcm`. A change re-encrypts everything under the key with it (the items keep their `updated_at`). An update sends `cipher` only when it changes, or to finish an unfinished re-encryption: one failing part way fails the apply with the new cipher saved, `unconverted_items` counts what kept another cipher, and the next plan updates the key to re-encrypt the remainder. Only `name`, `default`, `app`, `kms`, `cipher`, `provider_id` (same provider kind, sent only when it changes; moving a key takes `encryption_key:custody` on it and `provider:attach` on the new provider), `parts` (`Split` kind, sent only when the set changes: Cicada splits the same master key across the new parts, so nothing under the key changes; the key and its new parts must be loaded, and the change needs `encryption_key:custody` on the key and `encryption_key:attach` on each added part) and (`Disk` kind) `path` update in place, and an update sends only the attributes that changed (a rename alone takes `encryption_key:rename` alone); a `Disk` key's `path` is optional (omitted, Core names the file `<name>.ec` in its key directory and the provider reads it back, so a key named `.` or `..`, or with a `/` in its name, needs a `path`: refused at plan time without one; a relative path is a file in that directory; an absolute path on the Core host needs an admin key to set or change, and so does a key file which already exists, which the create adopts), and removed from the configuration the stored path is kept (a `path` on a `Memory`, `Database` or `Split` key is refused at plan time). Likewise refused at plan time: `provider_id` removed from an `External` key, `provider_id` or `key_id` on a key of another kind, `parts` removed from a `Split` key, fewer than two or more than eight parts, `parts` on a key of another kind, and `keep_generated_key` on a `Split` key. `kms` flags the key for the WrapKey / UnwrapKey api: other Cicada Cores (`Cicada` kind providers) wrap their keys under it, and the users a `cicada_policy` grants `encryption_key:wrap` on it (in `capabilities`, scoped by `encryption_keys`) may call the api naming it (admins always; each call audited), so flag dedicated keys. Any number of keys may hold the flag, it survives the archive, changing it needs `encryption_key:custody` on the key (the provider sends it only when it changes; creating a flagged key needs custody on every key), and unsetting it cuts the wrapped Cores off. `app` makes it the app key, the one users' TOTP secrets and login providers' client secrets rest under: setting it moves every app secret onto the key, and a move failing part way keeps the flag, leaving the remainder counted by `unrotated_app_secrets` (the apply warns when a create leaves some behind, and fails when an update does). A re-apply does **not** finish the move: `app` only goes out when it changes, and the flag is already set. Finish it once the cause is fixed by setting the app key again from the key's page in the UI, or with `UpdateEncryptionKey` `{ id, app: true }`. `unrotated_app_secrets` and `initialized` are unknown in the plan of every update of the key: Cicada changes the count on its own, and an update can load the key (a change of `cipher`, setting `app`, new `parts`). Set it on at most one managed key. `Memory` keys must be initialized with their material after each Core restart (a `Memory` app key leaves TOTP to recovery codes and stored login providers disabled until then), so creating one needs `key`, see [Memory keys](#memory-keys). Always set `create_before_destroy` (see below). |
| `cicada_onboarding_key`  | `private_key` is returned once at creation and kept in state (sensitive): an Ed25519 key, which Cicada generates as a raw `O_..._O` string of 32 characters (the seed itself, not PKCS#8) unless you set one. A key of your own is PKCS#8 of an Ed25519 key (PEM or base64 DER) or exactly 32 raw bytes: a shorter raw value (zero padded into the seed, so guessable) or one reading as a file path is refused at plan time, as Cicada refuses it (400). `expires` cannot be changed: a configured different value replaces the key, an omitted one keeps the stored expiry. `cidr_whitelist` restricts the source ips the key may onboard devices from (CIDR ranges / bare ips; empty allows all); onboarded devices inherit it unless they declare their own. `device_key_max_age_secs` is the `key_max_age_secs` onboarded devices get (`0`, the default, never expires); changing it leaves devices already onboarded as they are. `post_quantum` is the fingerprint of the key's post-quantum key: Core enrolls a key pair it generates or derives from `private_key` at creation, and then takes onboarding requests only signed with both. |
| `cicada_user`            | Local user. `password` is only set at creation (no request sets or clears another user's password): a configured different one replaces the user, while removing it from the config keeps the stored password and the user (an in-place update which only drops it from state). A user created without one cannot log in: a login through an external provider never adopts an existing user, it signs up a user of its own. `password_wo` keeps the password out of the state (see [Write-only credentials](#write-only-credentials)). It must be 8 characters up to 72 bytes (bcrypt ignores the rest, so Cicada refuses longer ones with 400; characters outside of ASCII take 2 to 4 bytes each) with no control characters (tabs, newlines), checked at plan time whenever the plan creates or replaces the user. A user created with a longer password before that limit keeps it, and keeps planning cleanly, as long as the plan does not replace it. `admin` makes the user an admin (every capability, and the powers no capability grants), needs an admin key (see [Authentication](#authentication)) and defaults to `false`: removing it from the config demotes the user, an imported admin included. `cidr_whitelist` restricts the source ips the user's logins and API calls are accepted from (CIDR ranges / bare ips; empty allows all); the provider's own user cannot whitelist itself out (400), nor change its own `enabled` / `admin` (Cicada drops them from the update and applies the rest; the apply fails saying so). The user of a workload identity rule cannot be imported: the rule creates and deletes it, its groups and enabled state follow the rule and its issuer (Cicada refuses edits of them, and of its admin flag, on the user with 400), and it is never an admin, so manage it through its `cicada_trusted_issuer` rule. |
| `cicada_login_provider`  | An external login provider users log in with (`kind` = `Oidc`, `Github` or `Google`; only `kind` forces a replacement), `enabled` by default, with `registration_disabled` to stop sign ups. `client_secret` is never read back (`client_secret_wo` keeps it out of the state too, see [Write-only credentials](#write-only-credentials)), stored encrypted under the app key (reported as the computed `encryption_key`, which follows the app key); dropping it from the config clears the stored secret, while a secret Terraform never held (an imported provider's, or one entered on the provider's page while the config sets none) is kept. An update sends it only when it changes or with a new `provider_url` (which the auth api accepts only with the secret again), so one rotated outside Terraform (on the provider's page) is not reverted by unrelated updates; while Cicada cannot decrypt the stored secret (its encryption key unavailable), it refuses (409) an update keeping it: make the key available, or enter the secret again on the provider's page. `slug` names the provider in its urls: derived from `name` at creation unless set, then kept across renames; `redirect_uri` is the callback to register at the provider. The OIDC attributes (`provider_url`, `groups_claim`, `allowed_groups`, ...) only apply to `Oidc`. Cicada makes no user an admin through a login, so the auth api's `admin_groups` is not an attribute: it is always sent empty. Changing `provider_url` in place keeps every user's link to the provider (users are matched by their subject at the new issuer), so only repoint it at the same identity provider at a new address; for another identity provider, create a new provider. `token_exchange_*` lets CLIs exchange the provider's tokens. `id` is the auth id, `record_id` the `loginprov_...` id the audit log and the encryption key requests use; import takes either. Needs an **admin** key. Destroying deletes the provider and every user's link to it. |
| `cicada_trusted_issuer`  | A token issuer trusted for [workload identity](https://docs.mogh.tech/cicada/docs/setup/authentication#trusted-issuers): `issuer_url`, `keys_source` (`Discovery`, `JwksUri` or `Static` with `keys`, or `TokenReview`: the cluster verifies its own tokens through `review_url` with a `review_token` — a reviewer service account's credential, stored like a login provider's `client_secret`, `review_token_wo` included — or through the Periphery named by `review_device`, or Cicada's own mounted service account when it runs in the cluster itself (`review_in_cluster`), storing no keys and no credential), `audiences` (1 to 16), `max_token_age_secs` and up to 64 `rules` (name, at least one `claims` pattern, `groups`, `token_ttl_secs`, `enabled`). A workload user is never an admin, so a rule has no `admin`: it is always sent `false`. Each rule needs a claim identifying the workload (eg. `sub`, `repository`, `repository_id`): a rule of only the claims every accepted token has (`iss`, `aud`, `exp`, `iat`, `nbf`, `jti`) would accept every token of the issuer, and is refused at plan time (Cicada answers 400), as are patterns of only `*`. Rules keep their identity, and their user, by `name` across updates, so renaming a rule replaces its user. Saving the issuer syncs the users of its rules, reaching the tokens they already hold: removing a rule deletes its user, a rule's `groups` apply at once, and disabling a rule (or the issuer) disables its user until it is enabled again, the way to switch a workload off (a workload user's groups and enabled state cannot be edited on the user). Narrowing a rule's `claims` only stops new exchanges: tokens already issued to workloads it no longer matches keep acting as its user until they expire, so disable or remove the rule to cut them off. A failed update still records the issuer as it is stored: the auth api stores an update before it syncs the users, so a failed sync fails an update already in effect. `id` is the auth id, `record_id` the `issuer_...` id the audit log uses; import takes either. Needs an **admin** key. Destroying deletes the issuer and the users of its rules. |
| `cicada_supporter_key`   | The [Mogh supporter key](https://mogh.tech/supporter) of the Core, which shows the supporter badge in the UI: one per Core (`id` is always `supporter_key`; import with any id). `key` is never read back (`key_wo` keeps it out of the state too, see [Write-only credentials](#write-only-credentials)) and is stored encrypted under the app key as an [app secret](https://docs.mogh.tech/cicada/docs/encryption#app-secrets); Core refuses with 400, changing nothing, a key which does not parse or verify (another app, a root key it does not trust). What is read back is the supporter the stored key names: `name`, `tier` (`individual`, `organization` or `sponsor`), `since`, `covers`, `key_id` and `root_key_id`, plus `problem` when the key stopped verifying under a later Core release (a refresh warns). A key replaced or removed on the Supporter settings tab in the UI reads as gone, so the next apply sets the configured key again; a changed `key` is set in place. Destroying removes the key while it is still the one set here. Needs an **admin** key. |
| `cicada_supporter_branding` | How the UI shows the badge of an organization's or sponsor's supporter key: `icon` (an `https://` / `http://` image url, a `/path` on the UI, or the image itself as a `data:image/...;base64,` url of at most 256 KiB, eg. `"data:image/png;base64,${filebase64("logo.png")}"`), `icon_width` (8 to 240) and `icon_height` (8 to 56) in pixels, `link` (the web address a click on the badge opens), `replace_home`, `hide_name` (needs an `icon`) and `uppercase_name`. One per Core (`id` is always `supporter_branding`; import with any id), stored unencrypted since every browser reads it. Core takes a branding other than the default only while an organization's or sponsor's key is in use and verifies (400 otherwise): set the key first, and give the branding a `depends_on` on it. What Core would trim or refuse is refused at plan time, so the state matches the configuration. A branding changed on the Supporter settings tab reads as drift and is set again. Destroying clears it (the heart, as a badge). Needs an **admin** key. |

Names are checked against Core's rules at plan time: at most 255 bytes for a filesystem, node or environment
(one path component: not `.` or `..`, no `/`), 1024 for a secret (characters outside ASCII take 2 to 4 bytes
each); environment names also refuse `+ , & | ; ? =`, filesystem names `, | ; ?`, and secret names (also each one
in an env file) `:` and what env files cannot hold. Every name, `groups` entry, policy `roles` entry and issuer rule
claim refuses surrounding whitespace; the names of environments, filesystems, nodes, secrets, secret mappings,
encryption keys, providers, devices, onboarding keys, policies and roles also refuse control characters (line
breaks, tabs, escapes) anywhere,
and a node is not named `*`. The path of a node in its filesystem can have a maximum of 4096 bytes. This path is the
names of its folders and its name, with `/` between them. Core does not accept a longer path (`400`). For a
`cicada_filesystem_folder`, the plan checks this limit. Usernames
take 1 to 100 of ASCII letters, digits, `.`, `_`, `-` and `@`, and a policy's scopes take ids (`env_...`, `fs_...`,
`enckey_...`, `prov_...`) or `"*"` alone. An attribute that takes an id (`provider_id`, `encryption_key`, `parts`,
`parent`, `environment`, `filesystem`, `review_device`, the policy scopes and a custom role in `roles`) refuses an id
in capitals at plan time: Core reads an id in any letter case, but reports it back in lowercase.

All resources support `import` by id, eg. `tofu import cicada_filesystem.app fs_01m0...` (`cicada_builtin_role` also
by name: `tofu import cicada_builtin_role.reader reader`; a `cicada_recovery_key` by its device and its id,
`dev_01m0.../reckey_01m0...`, since Cicada lists recovery keys by device).
Importing a `cicada_secret` / `cicada_node` never adopts the stored `data` (the provider only tracks a value it
wrote), so a config that sets `data` plans one write of that value after the import.
The same goes for the fields the API never returns: `credential` (and `certificate` /
`certificate_key`) on providers, `client_secret` on login providers, `key` on
encryption keys, `password` on users and `private_key` on onboarding keys and recovery keys (which is computed: an
imported recovery key holds none), and the versions of their write-only twins.
After an import the first plan shows them as additions: a provider
re-sends its credential in place (left out of the config, an imported login provider keeps its stored
`client_secret`), while `key`, `password` and `private_key` cannot change after creation, so
a config setting them schedules a replacement — leave them out of an imported resource's config to keep it
(`password_wo` with its version does not replace an imported user, see
[Write-only credentials](#write-only-credentials)).
`avatar` on users and `expires` on onboarding keys cannot change either, but they are read back: left out of the
config they keep the stored value (eg. the avatar an external sign up recorded), and only a configured different
value replaces the resource.
A device's keys are read back as `current_public_keys` (and their enrollments as `current_post_quantum`), never as
`public_keys`: left out of the config, an imported device (eg. one that onboarded with an onboarding key) keeps the
keys it holds, and so does a config setting exactly those, alone or as their registration strings. Other configured
keys replace them (the plan warns).
A device's other settings take their defaults when the config leaves them out: `enabled` `true`, `groups` and
`cidr_whitelist` empty, `key_max_age_secs` and `delete_after_disconnect_secs` `0`. An onboarding key gives the
devices it onboards its `groups`, `device_key_max_age_secs` and `device_delete_after_disconnect_secs`, and its
`cidr_whitelist` when the device asks for none, so importing such a device with a config that leaves them out plans
them back to the defaults: no group, keys that never expire, no deletion once the device is gone, and requests from
any ip. Copy the device's values (its page shows them) into the config to keep them.
A user's `admin` defaults to `false`, so importing an admin user whose config leaves it out plans a demotion
(`admin: true → false`): set it in the config to keep the user an admin.

Archiving: destroying an archivable resource (filesystem, node, environment, secret, providers, keys) archives it
in Cicada. A resource archived outside Terraform reads as gone, so the next plan recreates it; data sources
refuse archived records ("not found (archived)"). To a non-admin key an archived record is a 404 like a missing
one, with the same outcome.

Only active records keep an encryption key from archiving, so destroying a whole configuration (eg. `tofu destroy`
of [examples/](examples/)) archives the key along with everything encrypted under it. The archived records still
reference the key: restoring one needs the key restored first (409), and purging the key needs them purged first.

A `Disk` key without `path` uses the file `<name>.ec` in the key directory. A `destroy` archives the key and keeps
the file. Two keys cannot use the same file, also when one of them is archived (409). Because of this, you cannot
apply the same configuration again after a `destroy`. To apply it again, first purge the archived key on the
Archive page. Then delete its file on the Cicada Core host. If the file stays, the next key with that name uses the
key material in the file. To prevent this problem, put a version in the key name (`main-v2`). You can also set a
`path` that has a version (`main-v2.ec`). Before you apply the configuration again, change the version (see
[Rotating encryption keys](#rotating-encryption-keys)).

### Write-only credentials

Core never returns a credential once it is stored, so the provider keeps the value it sent in the state to tell
when it changes: `Sensitive` only hides it from the CLI output, and it sits in plain text in every state file and
backend snapshot. With Terraform 1.11 or later, set the write-only twin instead, which Terraform hands to the
provider without keeping it in the plan or the state:

| Attribute (kept for older Terraform / OpenTofu) | Write-only twin |
| ----------------------------------------------- | --------------- |
| `credential` on `cicada_provider` | `credential_wo` + `credential_wo_version` |
| `certificate` / `certificate_key` on an `OvhKms` `cicada_provider` | `certificate_wo` / `certificate_key_wo` + their `_wo_version` |
| `client_secret` on `cicada_login_provider` | `client_secret_wo` + `client_secret_wo_version` |
| `key` on `cicada_supporter_key` | `key_wo` + `key_wo_version` |
| `password` on `cicada_user` | `password_wo` + `password_wo_version` |

```hcl
resource "cicada_provider" "vault" {
  name                  = "vault"
  kind                  = "Vault"
  endpoint              = "https://vault.example.com:8200"
  credential_wo         = var.vault_token # or an ephemeral value
  credential_wo_version = 2               # change it to send a new token
  # encryption_key: the bootstrap key the token is sealed under; the default key when left out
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
  counts wherever the plain attribute does: a required credential, the bootstrap key an inline provider credential
  may name, a `Cicada` credential's format check (on the twin's value), a `password`'s rules.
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
environment, inherited secrets are not found), `cicada_provider` (id / name; `serves` lists what its kind serves,
`credential_set` whether an inline credential is stored, `last_sync` when its filesystems last synced),
`cicada_secret_mapping` (id, or name plus an optional `environment` by id or path),
`cicada_policy` (id / name), `cicada_role` (id / name, built-in or custom: `builtin` tells them apart, as policies
grant a built-in role by `name` and a custom one by `id`; `auto_update` and `includes` show whether a built-in
one is kept at its definition, and what it builds on), `cicada_device` (id; `agent` tells a Periphery from a
`cicada_loader` application), `cicada_encryption_key` (id / name),
`cicada_onboarding_key` (id), `cicada_user` (id / username), `cicada_environment` (id / path / name — `name`
only finds a root environment),
`cicada_login_provider` (id / slug / name), `cicada_trusted_issuer` (id / name), `cicada_supporter_key` and
`cicada_supporter_branding` (no arguments: Cicada holds one of each per Core) and `cicada_environments`.
The login provider, trusted issuer and supporter key data sources need an admin key (the listings carry their
configuration, and the key's request is an admin's); the branding is readable by every user.
Data sources also expose the state the resources leave out: a device's `mounts` (live) and `public_key_details`
(each key's `created_at` / `expires_at`, and `post_quantum`, its fingerprint once it is enrolled), an onboarding key's
`post_quantum`, a filesystem's sync status (`synced_commit`, `last_sync`, `last_error`), an
encryption key's `self_loading` and `part_names` (the names of a `Split` key's `parts`, listed in order), a user's
`password_set`, `totp`, `passkey`, `external_skip_2fa`, `external_logins` and `workload` (with its `last_subject`), a
trusted issuer's `rules` in full, and the supporter key's `source` (`Stored`, or `None` without a key).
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
`InitializeEncryptionKey`). Creating one therefore needs `key`, or `keep_generated_key = true`, and the plan
refuses one with neither: Core would generate the material and return it only in the create response, which
Terraform keeps only when asked, so the next restart would lose the data. Generate the key with the `random`
provider, converted to the base64url alphabet Cicada takes, or let Core generate it and keep it in the state as
`generated_key`:

```hcl
resource "terraform_data" "main_key_version" {
  input = 1 # bump to rotate the key, see Rotating encryption keys
}

resource "random_bytes" "main" {
  length = 32
  # New material with each version: the same material under a new key rotates nothing.
  lifecycle {
    replace_triggered_by = [terraform_data.main_key_version]
  }
}

resource "cicada_encryption_key" "main" {
  name = "main-key-v${terraform_data.main_key_version.input}"
  kind = "Memory"
  key  = replace(replace(random_bytes.main.base64, "+", "-"), "/", "_")
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.main_key_version]
  }
}

# Submit it with Initialize after a Core restart: tofu output -raw main_key
output "main_key" {
  value     = cicada_encryption_key.main.key
  sensitive = true
}

# Or let Core generate the material and keep it as generated_key (sensitive).
resource "terraform_data" "generated_key_version" {
  input = 1 # bump to rotate the key
}

resource "cicada_encryption_key" "generated" {
  name               = "generated-key-v${terraform_data.generated_key_version.input}"
  kind               = "Memory"
  keep_generated_key = true
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.generated_key_version]
  }
}
```

- The material then lives in the state (sensitive), as `key` or as `generated_key`, which becomes the key's
  backup: keep the state encrypted, and another copy somewhere you can reach when Core restarts. Losing every
  copy loses the data.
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
`create_before_destroy` on the key resource produces the correct order. A version held by a `terraform_data`
resource then triggers the replacement through `replace_triggered_by`, so a rotation is a one-line change that a
plain apply carries out, in CI as anywhere:

```hcl
resource "terraform_data" "main_key_version" {
  input = 2 # bumped from 1: the next apply rotates the key
}

resource "cicada_encryption_key" "main" {
  name = "main-key-v${terraform_data.main_key_version.input}" # names are unique and both keys briefly coexist
  kind = "Memory"
  key  = replace(replace(random_bytes.main.base64, "+", "-"), "/", "_") # see Memory keys
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.main_key_version]
  }
}
```

The `random_bytes` holding a `Memory` key's material takes the same trigger (see Memory keys): the same
material under a new key would rotate nothing. The name carries the version, so the old and new keys never share
one; a `Disk` key with an explicit `path`, or a `Vault` key, needs the version in its `path` as well, since it
loads what is already stored there (without `path`, a `Disk` key's new name names a new file). Adding the version
to an existing key replaces it once, the new `terraform_data` counting as a change: apply the `terraform_data`
resource alone first, then add `replace_triggered_by`. Without a version, `tofu apply
-replace=cicada_encryption_key.main` rotates by hand after a `name` change (a `name` change alone renames the key
in place). Swapping references to a new key resource works as well.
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
  `interpolation`, an encryption key's `cipher`, a provider's `cache_ttl_secs` / `poll_interval_secs` and the
  `encryption_key` an inline provider credential rests under (the default key when left out at creation, as for
  environments and filesystems). Set the value explicitly to change it back. A user's `admin` is the exception: it defaults
  to `false`, so removing it from the configuration demotes the user.
- `checkpoint_retention` on a secret, an environment, a node or a filesystem sets how many checkpoints without a
  name Cicada keeps. `0` keeps all checkpoints, and the maximum value is `100000`. It is different from the
  attributes above. If you remove it from the configuration, Cicada uses the value from the level above again. For
  a secret, that is its environment. For a node, that is its folders and its filesystem. At the top, that is the
  Cicada default (`default_checkpoint_retention`, `10` if not set). A value other than `0`, or removing it, lets
  the next writes delete checkpoints, so it also takes `checkpoint:delete` (see the table above); `0` does not.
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
