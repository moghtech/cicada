# API

Everything the Cicada UI does goes through the HTTP API, so anything you can do in the browser, you can automate.

Cicada Core exposes an RPC-like API, JSON `POST`ed to `/read` or `/write`. Put the request type in the body or in the URL.

```bash
# Type in the body...
curl https://cicada.example.com/read \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "type": "GetFilesystem", "params": { "id": "app" } }'

# ...or type in the URL
curl https://cicada.example.com/write/CreateFilesystem \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "name": "new-filesystem" }'
```

Requests authenticate with an **API key pair** (`X-Api-Key` / `X-Api-Secret`, created from your user profile, optionally with an expiry, carrying the full permissions of its user), a login **JWT** (`Authorization`, bare or after the `Bearer` scheme, which is matched in any case), or a **signed request** made with an Ed25519 key pair. Users sign with a [signing key](#signing-keys) (`X-API-TYPE: User`, or no type at all), and devices, onboarding keys and recovery keys with their own key pairs (`X-API-TYPE: Device`, `OnboardingKey` or `RecoveryKey`), which the Periphery agent and the Rust client's `ClientType` use. The signature (`X-API-SIGNATURE`) is an Ed25519 signature, which Core verifies with the signer's public key (`X-API-PUBLIC-KEY`) alone. It covers the host of the Core address the client uses (`X-API-HOST`), the request's method, path and query, its timestamp (`X-API-TIMESTAMP`, in unix milliseconds, which must be within `signed_request_timestamp_tolerance_ms` of Core's clock, a second by default, so keep clocks synchronized), a nonce (`X-API-NONCE`) and the SHA-256 of its exact body bytes. A captured request can therefore not be altered or used at another Core, nor replayed: Core refuses a signature it has already seen, and one whose timestamp has aged out (see [Signed requests](#signed-requests)). A request failing any part of the check is a `401`. Core reads at most 2 MiB of a signed request's body to check it, and answers a larger one with `413`. The signature format stays stable across releases, so Core, Periphery and applications embedding the [loader](../setup/application-loader.md) [upgrade independently](../setup/connect-devices.mdx#upgrading-core-and-devices). Periphery tunnels its read/write traffic over a websocket at `/ws` (the upgrade request signed the same way), which also carries Core's pushed change notifications, and the signed HTTP form stays valid for device clients. A websocket message is capped at 64 MiB both ways: a tunneled request whose response would exceed it (a very large file, once JSON encoded) is answered with `413` instead, so the one request fails rather than the whole connection, and the content stays readable over HTTP.

Account self-service (password changes, two-factor enrolment, linking OAuth providers, creating and deleting your own API keys and signing keys) lives under **`/auth`** rather than the RPC surface. `/auth/manage` is for **login sessions** (JWTs). An API key pair or a signing key is refused with `403` on everything that changes how its user can log in (passwords, usernames, 2FA, creating API keys or signing keys, linked logins), having no login to be recent, whatever `reauthentication_window_seconds` is set to. The exception is the [login provider and trusted issuer requests](#other-requests-worth-knowing), which take a super admin's API key or signing key, along with the few requests that need no recent login (`GetUserId`, the provider and issuer listings, deleting an API key or a signing key). A device, onboarding or recovery key's signature is refused with `403`, and an API token (read there as a malformed JWT) or a disabled user's credentials with `401`. Administrators manage keys through the RPC surface instead (`UpdateApiKey` / `BatchDeleteApiKeys` and `UpdateSigningKey` / `BatchDeleteSigningKeys`, below).

## Short-lived API tokens

An API key is durable, so a leak is permanent until the key is disabled. `CreateApiToken` exchanges the pair for a **short-lived token**, so the key travels only to this one request and everything else presents an expiring, revocable credential.

```bash
curl -X POST https://cicada.example.com/write/CreateApiToken \
  --header "Content-Type: application/json" \
  --header "X-API-KEY: your_api_key" \
  --header "X-API-SECRET: your_api_secret" \
  --data '{ "ttl_seconds": 3600 }'
# => { "token": "T_.._T", "expires": ..., "max_expires": ..., "renewable": true }
```

The token is returned exactly once (only its hash is stored) and rides in the **`X-API-TOKEN`** header, or as an `Authorization` bearer (the scheme in any case), anywhere the API accepts credentials. `ttl_seconds` defaults to **1 hour**, clamped between 60 seconds and **24 hours**. Minting requires the API key credentials themselves, so any other authentication (JWT, signature, or a token, which must not mint further tokens) is refused.

Three requests act on the token they authenticate with (`X-API-TOKEN`).

- `/read/GetApiTokenInfo` returns the token's `expires`, `max_expires`, and remaining `ttl_seconds`.
- `/write/RenewApiToken` extends the token by `increment_seconds` from now (default 1 hour), never past `max_expires`, the **24 hour hard cap** set at mint time. For longer, re-authenticate with the API key for a fresh token.
- `/write/RevokeApiToken` makes the token stop authenticating immediately.

Tokens are also manageable without presenting them. `/read/ListApiTokens` lists the live tokens minted from the calling user's API keys — never the token strings themselves, which are returned exactly once at mint time — with an `api_key` filter, `terms` matching the mint-time `name` label, and the usual pagination and sorting. `/write/RevokeApiToken` with an `id` from that listing revokes that token from any credential of the owning user: the way to cut off a token you no longer hold. Expired tokens no longer authenticate and are purged lazily, so they never appear in the listing.

Revocation is immediate and server-side, and every token-authenticated request re-checks the parent key and user, so disabling either, or changing either's [source IP whitelist](../access-control.md#source-ip-whitelists), cuts its tokens off at once. Minting is refused from outside the whitelists. The [Vault compatible API](./vault-api.md)'s AppRole login mints these same tokens under Vault's lease model.

Both typed clients cover the flow, `create_api_token` / `api_token_info` / `renew_api_token` / `revoke_api_token` on Rust, `createToken` / `tokenInfo` / `renewToken` / `revokeToken` on TypeScript (`createToken` needs api-key credentials).

## Signing keys

A **signing key** is an Ed25519 key pair a user authenticates requests with, the way devices do. Core stores only the public key, which verifies the key's signatures and can make none, and each request is signed with the private key, which is never sent. A captured request is therefore good for nothing but itself, where an API key's secret travels with every request. Like an API key, a signing key carries the full permissions of its user, and can be disabled, expire and be restricted to source IPs. The Rust client, the [Terraform provider](./terraform.md) and another Cicada Core's [Cicada providers](../access-control.md#remote-cicada-identities) sign with one. The TypeScript client authenticates with a JWT or an API key pair only.

### Creating a signing key

Create one on your profile page (**Signing Keys**), or with the auth API's `CreateSigningKey` from a login session.

```bash
curl https://cicada.example.com/auth/manage/CreateSigningKey \
  --header "Content-Type: application/json" \
  --header "Authorization: Bearer $CICADA_JWT" \
  --data '{ "name": "terraform", "expires": 0, "cidr_whitelist": [] }'
# => { "private_key": "MC4CAQAwBQYDK2VwBCIEI..." }
```

- **Generated or your own.** Without a `public_key`, Core generates the pair and returns the private key (PKCS#8, base64) exactly once. To keep the private key off the network entirely, generate the pair yourself and send only its public key, as PEM or base64 SPKI. The response's `private_key` is then `null`.

  ```bash
  openssl genpkey -algorithm ed25519 -out cicada.key  # the private key, which stays here
  openssl pkey -in cicada.key -pubout                 # the public key to send
  ```

  The profile page offers both. Once the key is created, it shows a snippet with the key for the Terraform provider, as environment variables or a provider block.
- **Fields.** `name` must not be empty, can be at most 200 characters, and must be unique among your signing keys (`409` otherwise). `expires` is a unix timestamp in milliseconds, and `0`, the default, never expires. The profile page offers 90 days by default, plus 180 days, 1 year, or never. `cidr_whitelist` restricts the source IPs requests signed with the key are accepted from, on top of your own [whitelist](../access-control.md#source-ip-whitelists).
- **Who.** You create signing keys for yourself only, from a session with a [recent login](../setup/advanced.mdx#sessions). An API key or signing key cannot create one (`403`), so a leaked key cannot mint its replacement. Neither can a [workload identity](../setup/advanced.mdx#workload-identity) user (`403`).
- **Refusals.** A value that is not an Ed25519 public key is a `400`, including a low order point, a non-canonical encoding, and a key of another algorithm (an X25519 key gets `Invalid public key: signing keys are Ed25519 keys`). A public key already held by any credential, whether a signing key (yours or anyone's), a device, an onboarding key or a recovery key, is a `409`, which does not say whose. Requests are recognized by their public key alone, so each public key belongs to exactly one credential.

Core stores the public key in its canonical base64 SPKI form (60 characters, starting `MCowBQYDK2VwAyEA`), which is what `ListSigningKeys` returns. Creating, updating and deleting a key are recorded in the [audit logs](../audit-logs.md), targeting the key.

### Signed requests

A request signed with a signing key carries these headers. The first five are what the signature rests on: each is given once, in one form.

- `X-API-PUBLIC-KEY` is the signing key's public key, in base64 SPKI DER, as `ListSigningKeys` returns it.
- `X-API-HOST` is the host the request is signed for, the `{host}` line of the message below.
- `X-API-TIMESTAMP` is the time of signing, in unix milliseconds, as plain digits.
- `X-API-NONCE` is a random value, new for every request: 16 to 64 characters of `A-Z`, `a-z`, `0-9`, `-` and `_`. The Rust client and the Terraform provider send 16 random bytes as 32 hex characters.
- `X-API-SIGNATURE` is the Ed25519 signature of the message below, made with the signing key's private key: 64 bytes, in standard padded base64.
- `X-API-TYPE` is `User`, or left out. The signature does not cover it (see below).

The signed message binds the signature to one request, at one Core. It is these seven lines, joined by `\n` with no trailing newline.

```text
mogh-signed-request-v1
{host}
{METHOD}
{path_and_query}
{timestamp}
{nonce}
{sha256(body)}
```

- `{host}` is the host of the Core address the client is configured with, the value of `X-API-HOST`: its `host[:port]` in lowercase, without the port when it is the scheme's default. `https://Cicada.Example.com/` is signed as `cicada.example.com`, and `http://10.0.0.5:9220` as `10.0.0.5:9220`. An IPv4 address is written as its four decimal numbers, an IPv6 address in brackets and in its shortest form (`[::1]:9220`), and a name outside of ASCII in its punycode (`xn--`) form. Core accepts the request only when that is the host of its `host` or of one of its `extra_hosts` (see [Signed request hosts](../setup/advanced.mdx#signed-request-hosts)). It goes by the host the client signed, never by where the request arrived (its `Host` header).
- `{METHOD}` is the method as it is sent (`POST`), and `{path_and_query}` the path Core receives (`/read/GetVersion`, `/auth/manage/CreateTrustedIssuer`), with its query.
- `{timestamp}` and `{nonce}` are the values of their headers.
- `{sha256(body)}` is the lowercase hex SHA-256 of the exact body bytes sent, and of empty input for a request without a body (a `GET`, the websocket upgrade `GET /ws` included).

Ed25519 signing is deterministic, so an implementation can check itself against a fixed case. A `POST` to `/read?x=1` at `https://example.com` with the body `{"type":"GetUserId","params":{}}`, the timestamp `1718000000000` and the nonce `0123456789abcdef0123456789abcdef` signs this message.

```text
mogh-signed-request-v1
example.com
POST
/read?x=1
1718000000000
0123456789abcdef0123456789abcdef
1063e6f54ccbb0c3e238533021c0952c1cd6c646f177a3bd44b396d640d8a0d8
```

With the example key of [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410), `MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC` (public key `MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=`), the signature is `Njr3/bBJ/8KlrrnfSauEu0CQZg8NvcK1WIeNqfC6kXri2ZHm3whO7Z8JINSNeknfgE4kFv9gfJbt4bu9TW1kAw==`.

The Rust client and the Terraform provider sign the path relative to their configured address. Behind a proxy serving Core under a path prefix, which the proxy must strip, give them the address with the prefix. A request that also carries `Authorization`, `X-Api-Key` or `X-Api-Token` is authenticated by those, and its signature is not checked.

Core verifies the signature with the public key the request names, and with nothing else, then looks that key up among its credentials. A client needs no key of Core's to sign, and no key Core holds can make a signature for a client.

Core checks a signed request in this order.

1. **The headers**, as soon as they arrive, before the body is read. A refusal here is a `401` which says what is refused, and does not count against the [rate limit](#error-responses).
   - The timestamp must be within `signed_request_timestamp_tolerance_ms` of Core's clock, a second by default (see [Signed request timestamps](../setup/advanced.mdx#signed-request-timestamps)). Otherwise the error starts `Signed at a time too far from the clock of this server`. The Rust client and the Terraform provider then sign the request anew and send it once more, since the first may only have been slow to connect.
   - The host must be one Core is configured with. Otherwise the error starts `Signed for a host this server is not configured as: '<host>'`: the address belongs in Core's [`extra_hosts`](../setup/advanced.mdx#signed-request-hosts), and no other key would get through.
   - Each header must be there once, in its form: an Ed25519 public key in base64 SPKI, a nonce as above, a signature of 64 bytes.

   The body then has until 30 seconds past the timestamp's window to arrive (the tolerance plus 30 seconds after the timestamp), enough for 2 MiB at about 70 KB/s; a body still arriving then is refused with `408`.
2. **The body and the signature.** Core reads at most 2 MiB of the body (`413` otherwise), and verifies the signature over it (`401 Invalid client credentials` when it does not verify).
3. **That the signature is new.** Core remembers each signature that verified for as long as a request carrying it could still complete (the tolerance plus 30 seconds after its timestamp), and refuses it a second time with `401`, however slowly the repeat sends its body. Every request, a retry included, must be signed anew, with a nonce of its own. The memory is per Core instance and does not survive a restart. Behind a load balancer spreading requests over several instances, a replay can land on one that has not seen the signature, so TLS stays the protection against capturing requests in the first place.
4. **The key.** An unknown, disabled or expired signing key is a `401`. A request from outside the key's or its user's [source IP whitelist](../access-control.md#source-ip-whitelists) is a `403`. A disabled user's key is a `401`, except on `/user`, which lets a disabled user read their own account, as the other credentials do. Deleting a user deletes their signing keys.

`X-API-TYPE` is not covered by the signature. It only tells Core which kind of credential to look the public key up in. A public key belongs to one credential of any kind, so a request relabeled with another type finds nothing (`401`), and an unknown type is a `401` too.

A signing key works on `/read`, `/write` and `/user`. On `/auth/manage` it can do what an API key can: the caller's id (`GetUserId`), the provider and issuer listings and management for a super admin's key, and deleting an API key or signing key. It does not work on the [Vault compatible API](./vault-api.md), whose clients send a token, and it cannot mint [API tokens](#short-lived-api-tokens).

With `curl` and OpenSSL 3, for a key file made as [above](#creating-a-signing-key):

```bash
address=https://cicada.example.com
host=cicada.example.com  # the host of the address, as it is signed
path=/read
body='{"type":"GetVersion","params":{}}'

public_key=$(openssl pkey -in cicada.key -pubout -outform DER | openssl base64 -A)
body_sha256=$(printf '%s' "$body" | openssl dgst -sha256 -r | cut -d' ' -f1)
# Sign right before sending: Core only takes the timestamp for about a second.
timestamp=$(date +%s%3N)  # unix milliseconds (GNU date)
nonce=$(openssl rand -hex 16)
printf 'mogh-signed-request-v1\n%s\nPOST\n%s\n%s\n%s\n%s' \
  "$host" "$path" "$timestamp" "$nonce" "$body_sha256" > message
signature=$(openssl pkeyutl -sign -rawin -inkey cicada.key -in message | openssl base64 -A)

curl "$address$path" \
  --header "Content-Type: application/json" \
  --header "X-API-PUBLIC-KEY: $public_key" \
  --header "X-API-HOST: $host" \
  --header "X-API-TIMESTAMP: $timestamp" \
  --header "X-API-NONCE: $nonce" \
  --header "X-API-SIGNATURE: $signature" \
  --data "$body"
```

With the Rust client:

```rust
use cicada_client::{
  CicadaClient,
  api::{auth::manage::GetUserId, read::GetVersion},
};
// The key types cicada_client takes.
use mogh_pki::Pkcs8PrivateKey;

// The private key CreateSigningKey returned, or your own (PKCS#8, PEM or base64).
let private_key = Pkcs8PrivateKey::from(std::env::var("CICADA_SIGNING_KEY")?);
// Requests are signed for the host of this address. Building the
// client makes no request to Core.
let client = CicadaClient::signing_key("https://cicada.example.com", &private_key)
  .build()?;

let version = client.read(GetVersion {}).await?;
// The auth API's requests are signed too.
let me = client.auth_manage(GetUserId {}).await?;
```

The Terraform provider takes the private key as [`signing_key`](./terraform.md#signing-keys).

### Managing signing keys

`ListSigningKeys` lists your own signing keys, with the usual [pagination and sorting](#pagination-search-and-sorting). `UpdateSigningKey` renames a key, disables or re-enables it, or changes its `cidr_whitelist`. The public key never changes, so replace a key by creating another. `BatchDeleteSigningKeys` deletes by id. The auth API's `DeleteSigningKey` (`{ "public_key": "..." }`) deletes one of your own keys by its public key, from a session, an API key or a signing key, with no recent login needed. It answers `403` for another user's key and `404` for an unknown one.

The rules are the ones for [API keys](#other-requests-worth-knowing). You manage your own keys, and admins manage anyone's. A super admin's key can manage login providers and trusted issuers, so only a super admin may re-enable it, rename it or change its whitelist. Any admin may still disable it (`enabled: false` sent alone) or delete it. A non-admin touching someone else's key gets a `403` whether the key exists or not, and a batch delete drops the keys the caller may not manage.

## Pagination, search, and sorting

`List*` requests accept `limit` (items per page, default `30`, an explicit `0` disabling pagination), `page` (zero-indexed), and `terms`, a server-side search returning only entries whose name contains every term as a case-insensitive substring. Responses stay bare arrays, so omitting the params keeps the pre-pagination behavior.

Most also take `sort_by`, one of the resource's sortable columns, and `sort_desc`. Sorting happens server-side **before** paging, so page 2 really is the next slice of the same ordering, and the UI tables' column headers drive these same params. Omitting `sort_by` keeps each listing's default order. Omitting `sort_desc` uses the column's natural direction (names, endpoints and paths ascending case-insensitively, timestamps newest first, flags with `true` first), while passing it forces descending or ascending. The exceptions are the provider and encryption key listings, whose default `CreatedAt` order is oldest first.

```bash
curl https://cicada.example.com/read/ListSecrets \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "terms": ["db"], "sort_by": "UpdatedAt", "limit": 50, "page": 0 }'
```

| Request | `sort_by` (default first) |
|---|---|
| `ListFilesystems` | `Name`, `Repo` (source repository or remote filesystem, local filesystems last), `CreatedAt`, `UpdatedAt` |
| `ListNodes` | `Name`, `Kind`, `Size` (plaintext bytes, largest first), `CreatedAt`, `UpdatedAt`. Folders group before files under every sort, and `Kind` is the one that controls the grouping (descending, its default, folders first) |
| `ListEnvironments` | `Name`, `CreatedAt`, `UpdatedAt` |
| `ListSecrets` | `Name`, `Environment`, `CreatedAt`, `UpdatedAt` |
| `ListSecretMappings` | `Position` (interpolation precedence, grouped by environment, chain order within it), `Name`, `Mode`, `Path`, `UpdatedAt` |
| `ListCheckpoints` | `CreatedAt` (newest first), `Name`, `Description`, `UpdatedAt` |
| `ListSecretProviders` | `CreatedAt` (oldest first), `Name`, `Kind`, `Endpoint`, `UpdatedAt` |
| `ListFilesystemProviders` | `CreatedAt` (oldest first), `Name`, `Kind`, `Endpoint`, `UpdatedAt` |
| `ListKeyProviders` | `CreatedAt` (oldest first), `Name`, `Kind`, `Endpoint`, `UpdatedAt` |
| `ListEncryptionKeys` | `CreatedAt` (oldest first), `Name`, `Kind`, `UpdatedAt` |
| `ListUsers` | `Username`, `Enabled`, `Admin`, `SuperAdmin`, `CreatedAt`, `UpdatedAt` |
| `ListDevices` | `Name`, `Enabled`, `Connected` (live connections first, then by last seen, most recent first, never-connected last), `CreatedAt`, `UpdatedAt` |
| `ListPolicies` | `Name`, `Enabled`, `FilesystemWrite`, `SecretWrite`, `CreatedAt`, `UpdatedAt` |
| `ListOnboardingKeys` | `Name`, `ExpiresAt` (soonest first, never-expiring last), `CreatedAt`, `UpdatedAt` |
| `ListApiKeys` | `Name`, `Key`, `Enabled`, `ExpiresAt` (soonest first, never-expiring last), `CreatedAt`, `UpdatedAt` |
| `ListSigningKeys` | `Name`, `PublicKey`, `Enabled`, `ExpiresAt` (soonest first, never-expiring last), `CreatedAt`, `UpdatedAt` |
| `ListLogs` | `CreatedAt` (most recent first), `Method` |

`ListGroups` and the `ListArchived*` listings take `terms` / `limit` / `page` but have a fixed order, and `ListArchive` takes no params at all. See [Archive](../checkpoints.md#the-archive-page).

## Batch requests

Every kind with a multi-select in the UI has a `BatchDelete*` write taking `ids`. `BatchDeleteUsers`, `BatchDeleteDevices`, `BatchDeleteOnboardingKeys`, `BatchDeleteRecoveryKeys`, `BatchDeleteApiKeys`, `BatchDeleteSigningKeys`, `BatchDeletePolicies`, `BatchDeleteSecretMappings`, and `BatchDeleteCheckpoints` delete outright, while the archive-aware `BatchDeleteFilesystems`, `BatchDeleteNodes`, `BatchDeleteEnvironments`, `BatchDeleteSecrets`, `BatchDeleteSecretProviders`, `BatchDeleteFilesystemProviders`, `BatchDeleteKeyProviders`, and `BatchDeleteEncryptionKeys` archive active ids and purge archived ones, paired with `BatchRestore*`. Semantics, ordering and permissions are in [Batch restore and delete](../checkpoints.md#batch-restore-and-delete), and each affected resource gets its own [audit log](../audit-logs.md) record.

## Name rules

Names that end up in a filesystem path or an env file are checked on write, so a name that cannot be delivered is refused at the source rather than breaking a mount later. All are trimmed first, so surrounding whitespace is never stored.

Every name also has a length cap, counted in bytes after trimming. Filesystem, node and environment names can be at most 255 bytes, a file name's limit on most filesystems, since each becomes one path component. Secret names can be at most 1024 bytes, which leaves room for Vault style paths (`db/password`). A longer name is a `400 Invalid <kind> name: N bytes long, at most M allowed.`

Where a request takes a resource by id or name (filesystems, environments, policies, users), an exact id match wins, so a resource named like another one's id (`fs_01m0...`) never shadows it.

- **Filesystems** (`CreateFilesystem` / `UpdateFilesystem`) must be non-empty, contain no `/` or NUL byte, and not be `.` or `..`, since Periphery mounts at `<default_mount_root>/<name>` and the name must be a single path component. They also cannot contain `,`, `|`, `;`, `?` or a line break, which separate [mount specs](../mounts.md), their parameters and hook selectors, and start the query of a `cicada://` path. A `=` or a bare `*` stays legal, but a [hook](../mounts.md#reload-and-restart-hooks) selects such a filesystem by its mountpoint. Anything else is a `400 Invalid filesystem name: ...`.
- **Nodes** (`CreateNode`, `UpdateNode`, `CopyNode`) follow the same path component rule (the separators stay legal), since the name becomes a file or directory under the mount. Git-synced filesystems are unaffected, since their files keep the names they have in the repository. The sync skips only an entry whose name cannot be a path component at all (empty, `.`, `..`, or holding `/`, `\` or a NUL byte). A name over 255 bytes still syncs, and Periphery [skips it with a warning](../mounts.md#tmpfs-mounts). A [Cicada source](../filesystems.md#cicada-filesystems) skips every remote name these rules would refuse or change.
- **Environments** (`CreateEnvironment` / `UpdateEnvironment`) follow the path component rule too: the name is one segment of the environment's [path](../secrets.md#environments), which addresses it in mount specs (where it becomes a directory), over the [Vault API](./vault-api.md) and in interpolation requests. They also cannot contain `+`, `,`, `&`, `|`, `;`, `?`, `=` or a line break, the separators of the environment lists in mount specs (`env=app/prod+shared`), of the specs themselves, of `CICADA_ENVIRONMENTS` and of `cicada://…?env=` paths, none of which has an escape. Either refusal is a `400 Invalid environment name: ...`. Names are unique among siblings, not globally. Two more refusals keep the Vault paths unambiguous, since `<environment>/<name>` would address a child environment `<name>` before a secret: a child environment may not take a name the parent's active secrets already use, as a plain name or as a `/` folder (`db` under an environment holding `db` or `db/password`), and a secret's name, or its first `/` segment, may not be the name of an active child environment. Both are a `400` naming the collision, and restoring an archived secret or environment into such a collision is a `409`.
- **Secrets** (`CreateSecret` / `UpdateSecret`, and the [Vault API](./vault-api.md) writes that reach them) must be representable in a `.env` file, so non-empty, no `=`, CR or LF, and not starting with `#`, `export ` or a byte order mark (U+FEFF). They also cannot contain `:`, which every [template](../templates.md#missing-secrets) reference reads as the start of its missing value behaviour (`[[NAME:-default]]`), so such a secret could never be interpolated. Anything else is a `400 Invalid secret name: ...`, and `UpdateEnvironmentEnvFile` refuses such a name as a `400` (naming its line when env syntax cannot carry it). A secret named with a `:` before the rule still exports and imports unchanged; rename it to use it in templates. `/` stays legal for Vault-style folded names, though [secret directory mounts](../mounts.md#secret-directory-mounts) skip those with a warning.

## Other requests worth knowing

- `Search` takes one `keyword`, matched against names across every kind at once (environments by path, ranked by it, so a full path finds that environment first), narrowed to what the client may see (granted filesystems for filesystems and nodes, granted environments for environments, secrets and mappings), applied before the per-kind limit. Archived parents hide their children, as in `ListSecrets` and `GetCounts`. The admin-only kinds (policies, devices, onboarding keys, users by username) come back for admins and empty for everyone else.
- `GetCounts` returns counts of active resources for dashboards, cheaper than listing. Filesystem, file, environment, secret and mapping counts cover only what the client's policies grant, and the `access` counts (users, devices and live connections, onboarding keys, policies, api keys, signing keys) are admin only, null otherwise.
- `GetActivity` is admin only, summarizing the audit trail for dashboards. It returns a per-day series of successful reads, successful writes and failed requests over the last `days` (default 7, up to 90) in an IANA `timezone` (default UTC, unknown zones a 400), plus the busiest actors, methods, filesystems (a file's requests count for its filesystem) and environments (a secret's requests, and file reads interpolated with one), `top` entries each. Figures count audit records, so deduped reads count as their `count` and a request recorded against several resources counts once per resource.
- `SendDeviceCommand` delivers a command (`ForceSync`, or `RotateKey` to have the Periphery [rotate its key pair](../setup/connect-devices.mdx#key-rotation)) over a device's websocket. It is best-effort, so a disconnected device gets nothing queued and the response says `delivered: false`, leaving the reconcile sync as the durable path.
- `AddDevicePublicKey` and `RetireOtherDevicePublicKeys` are the device self-ops behind key rotation, for device clients only: each acts on the device the request was signed as (no id is taken). The add is idempotent, and refuses a key registered to another device (`409`) and what is no Ed25519 public key (`400`). The retirement removes every key of the device except the one the request was signed with, in one transaction, returns the removed keys, and closes any session opened with one of them. It is `404` when the signing key itself is already gone. A request tunneled over the websocket is signed with its session's key, so a rotation sends it over plain HTTP under the new key. Admins set a device's `public_keys` with `UpdateDevice` instead. The read `GetDevicePublicKeyInfo`, also device-only, returns the key the request was signed with, its `created_at`, its `age_seconds` by Core's clock (what `key_rotation_interval` counts from), the device's `max_age_seconds` (`0` when keys never expire) and the key's `expires_at`.
- `CreateRecoveryKey` (taking a `device` and an optional `expires` in unix ms), `ListRecoveryKeys` (a device's keys, newest first), `DeleteRecoveryKey` and `BatchDeleteRecoveryKeys` are admin only. The create response carries the `R_..._R` private key once. `RecoverDevice { public_key }` is the one request a recovery key can sign. In one transaction it makes `public_key` the device's only key and sets the recovery key's `consumed_at`. It is `401` for an unknown, consumed or expired recovery key. A disabled device (`403`) and a `public_key` which is no Ed25519 public key (`400`) leave the recovery key unused. An onboarding key's `public_key` (`UpdateOnboardingKey`) is an Ed25519 public key too, `400` otherwise. `CreateDevice` / `UpdateDevice` take `key_max_age_secs`, and onboarding keys take `device_key_max_age_secs`: `0` means keys never expire, otherwise the value is 3600 (an hour) to 100 years. A device onboarding with an onboarding key always gets the key's value.
- `CopyNode` copies a file or folder recursively, server side, re-encrypting each file since envelopes bind to node ids. It is not transactional, so a failure part way leaves the copies made so far. The [audit record](../audit-logs.md) targets the copy, not the source.
- `MoveNode` moves a file or folder within a filesystem or into another. The destination must be an active folder (an unknown or archived filesystem, or an unknown folder, is a `404`; an archived folder or a file is a `400`). An archived node is not moved (`400`, restore it first), nor a folder into its own subtree (`400`). Every check runs under the locks of the move's own transaction, so a move racing another write on the same part of the tree waits for it and then decides on the result. Some of those races end in a retryable `409`, such as a node another request moved to a different filesystem meanwhile: read the tree again and retry. The same holds for an `UpdateNode` changing `parent` and a `DeleteNode` with `move_children`. A cross-filesystem move re-wraps the subtree under the destination's [encryption key](../encryption.md), so it is never left reporting unrotated files.
- `UpdateNodeDataBytes` writes `data` at an `offset` by filesystem + inode instead of resending the whole contents, which FUSE writes use. File contents are text, so a write that would leave them invalid UTF-8 (binary data, or a chunk ending inside a multi-byte character) is refused with `400` and nothing is stored. Like every file write, it is audited against the file itself.
- `GetEncryptionKeyUsage` is admin only, and returns everything encrypted under a key, including archived items still holding ciphertext. Its `in_use` flag says whether any **active** item references the key, which is what keeps an active key from being [archived](../encryption.md#deleting-is-archiving).
- `WrapKey` and `UnwrapKey` are the key-wrapping reads of a Core [serving as a KMS](../encryption.md#serving-as-a-kms), what another Core's [Cicada key provider](../encryption.md#cicada-keys) calls. `WrapKey` takes `key`, an encryption key holding the `kms` flag (by id or name), `plaintext` (standard base64, decoding to 1 to 512 bytes) and an optional `context` (at most 256 bytes, bound into the blob), and returns an opaque `blob` (`ck1:…`, at most 8 KiB); `UnwrapKey` takes `key`, `blob` and `context`, and returns the `plaintext`, under the same key and context only. Any enabled user may call both against a flagged key: without the flag `403`, archived or awaiting initialization `409` (an archived key's name a `404`, since names address active keys), oversized or malformed input `400` naming the field or limit, and a blob that does not unwrap `400` as well ("wrong key, blob or context", deliberately no more specific). Every call is audited against the key, refused ones included.
- `UpdateApiKey` / `BatchDeleteApiKeys` let a user manage **their own** API keys, while admins manage anyone's, except that a super admin's key, which can manage login providers and trusted issuers, is a super admin's to update: another admin may only disable it (`enabled: false` sent alone) or delete it, and gets a `403` for anything else. A rename is validated like the name at creation: not empty, at most 200 characters (`400`), and unique among the owner's keys (`409`). A non-admin touching someone else's gets a `403`, and a batch delete silently drops keys the caller does not own, per the [batch rule](../checkpoints.md#batch-restore-and-delete) that only permission failures are skipped. `ListApiKeys` is scoped to the calling user, and creating or deleting your own from the profile page goes through `/auth/manage`. `UpdateSigningKey` / `BatchDeleteSigningKeys` follow the same rules for [signing keys](#managing-signing-keys).
- The auth API's [login provider](../setup/advanced.mdx#stored-login-providers) and [trusted issuer](../setup/advanced.mdx#workload-identity) management (`/auth/manage/{Create,Update,Delete}ExternalLoginProvider` and `...TrustedIssuer`) takes the **API key or signing key of a super admin** (`X-Api-Key` / `X-Api-Secret`, or a [signed request](#signed-requests), as on `/read` and `/write`) next to a login session: it manages resources, not the caller's account, so it is what the [Terraform provider](./terraform.md) and scripts use. The account requests (passwords, 2FA, creating API keys or signing keys, linked logins) take a session only, never an API key or signing key, whatever the reauthentication window is set to, and a session needs a recent login for them and for the provider and issuer requests alike. An issuer or provider whose URLs carry credentials (`https://user:password@host` as the issuer, a `JwksUri`, an OIDC `provider` or `redirect_host`) is refused with `400`, since those endpoints are public and the configuration is stored in plain text. The stored providers and issuers are listed, configuration included, with the super-admin-only `ListLoginProviders` and `ListTrustedIssuers` reads. `UpdateTrustedIssuer` also applies the issuer's rules to their users (a removed rule's user is deleted, a disabled rule's user disabled, and with a disabled issuer all of them, see [Workload identity](../setup/advanced.mdx#workload-identity)). An update answered with an error may already be in effect, since the auth server stores the issuer before its last step, so read it back before retrying. A workload user's `groups`, `admin` and `enabled` are its rule's, and `UpdateUser` refuses them (and `super_admin`) with `400`.

`Search`, `GetCounts`, `ListArchive`, `ListSecrets`, `GetSecretInfo`, `GetUsername`, `WrapKey` / `UnwrapKey`, and the instance-metadata reads (encryption keys, the secret, filesystem and key provider reads, and the secret mapping reads) are user-only, so device and onboarding-key clients get a `403`. `ListGroups`, `ListLogs` and `GetActivity` are admin-only; `ListLoginProviders` and `ListTrustedIssuers` are super-admin-only (they carry the providers' and issuers' configuration; `GetEncryptionKeyUsage` hands admins the login providers without it).

## Plain endpoints

Core answers two unauthenticated `GET`s. **`/version`** returns the Core version string, and **`/public_key`** returns Core's own public key, which only identifies a Core to other Cores (see [Core key pair](../setup/advanced.mdx#core-key-pair)): no request is signed for it or verified with it. Both are also available as the `GetVersion` and `GetCoreInfo` reads (the latter also returns the deployment `title`). There is no dedicated health route, since `/version` is the cheapest liveness probe, and load balancers speaking Vault can use `/vault/v1/sys/health`.

## OpenAPI docs

Core serves its own interactive API reference at **`/docs`**, every read and write request with schemas, generated from the same types the server is built from. The spec also powers docs on [docs.rs](https://docs.rs/cicada_client/latest/cicada_client/api/index.html).

## Client libraries

The **Rust** client is [`cicada_client`](https://crates.io/crates/cicada_client).

```rust
use cicada_client::{CicadaClient, ClientType, api::read::GetNode};

let client = CicadaClient::builder(
  "https://cicada.example.com",
  ClientType::Device,
  &private_key,
).build()?;

let node = client.read(GetNode {
  id: node_id,
  interpolated: true,
  // By id or path; app/prod's ancestors (app) are included.
  environments: vec!["app/prod".into()],
}).await?;
```

To act as a user, build it with `CicadaClient::signing_key(address, &private_key)` and a [signing key](#signed-requests) instead. Either way the private key is an Ed25519 key, and `build()` makes no request to Core: it is synchronous in the async and the blocking client alike.

The **TypeScript** client is [`cicada_client`](https://www.npmjs.com/package/cicada_client) on NPM, fully typed from the same source. It authenticates with a JWT or an API key pair, and does not sign requests.

```ts
import { CicadaClient } from "cicada_client";

const cicada = CicadaClient("https://cicada.example.com", {
  type: "api-key",
  params: { key: "your_api_key", secret: "your_api_secret" },
});

// environments by id or path, ancestors included
const node = await cicada.read("GetNode", { id, interpolated: true, environments: ["app/prod"] });
await cicada.write("UpdateSecretData", { id: secretId, data: "new-value" });
```

The node reads returning file contents, `GetNode` (by id), `FindNode` (by filesystem + inode, or parent inode + name) and `FindNodeWithPath` (by filesystem + path), decrypt the file, interpolate secrets when `interpolated` is set, and are audited. `FindNodeMetadata` takes the same parameters as `FindNode` but returns only metadata (a `NodeListItem`, no contents), including `size`, the stored plaintext byte length or, with `interpolated`, the length after interpolation, which Core measures without returning the result. It reveals no contents, so it is not audited, and Periphery's FUSE mounts use it for `stat`-style reads.

## Error responses

Failed requests return a JSON body with the error and its trace.

```json
{
  "error": "top level error message",
  "trace": ["first traceback message", "second traceback message"]
}
```

The status codes follow one convention across the whole API.

| Status | Meaning |
|---|---|
| `400` | Something about the request is wrong, such as an invalid [name](#name-rules), an `expires` value outside the range Core can represent (never silently treated as "never expires"), another number outside its range (a filesystem provider's `poll_interval_secs` over 100 years, a secret mapping's `position` or a secret provider's `cache_ttl_secs` over 2^63 - 1), a provider endpoint change (or a Cicada provider's `credential_id` change) that does not [re-enter the credential](../access-control.md#changing-a-providers-endpoint), or any reference naming a resource that does not exist. A write that slips past these checks but breaks one of the database's own consistency rules is a `400` as well, naming the rule (the database constraint). |
| `401` | The credentials do not authenticate, whether unknown, expired, revoked, or belonging to a deleted or disabled user, or a signed request is refused: its signature does not match (another body, path or host), it is signed for a host Core is [not configured with](../setup/advanced.mdx#signed-request-hosts) or at a time further off Core's clock than [the tolerance](../setup/advanced.mdx#signed-request-timestamps) (both say so), one of its headers is missing or malformed, it repeats a signature Core has already seen, or it names an unknown `X-API-TYPE`. A correct password from outside the user's [source IP whitelist](../access-control.md#source-ip-whitelists) is answered like a wrong one. An unknown device key is a `401` too, and it is the signal Periphery onboards on. |
| `403` | The credentials authenticate but lack the privilege, such as a non-admin on an admin-only request, an admin on a write only a super admin may make (user flags, the [app key](../encryption.md#app-secrets) and the keys and key providers guarding the login providers' client secrets, a super admin's API keys and signing keys, [paths on the Core host](../access-control.md#paths-on-the-core-host)), a device on a [user-only](#other-requests-worth-knowing) one, an API key or signing key on an account request of `/auth/manage`, a device, onboarding or recovery key on `/auth/manage` at all, a disabled device, or a request from outside a [source IP whitelist](../access-control.md#source-ip-whitelists) (except a password login's, a `401`). On the requests that address an environment for its secrets (`GetEnvironment`, `FindSecret`, the env file, secrets and fingerprint reads, interpolated reads, and the secret writes), a client whose policies grant specific environments gets it for any environment outside its grants whether or not that environment exists, so it cannot probe paths it is not granted. |
| `404` | The addressed resource does not exist, or, for the kinds whose reads hide archived records (filesystems, environments), is archived. |
| `409` | A conflict with the current state, such as a name already taken, a public key already in use by another credential, a write that would leave the installation without a super admin, or a write that lost a race with a concurrent change to the same resources (its transaction rolled back, so it can be retried). Setting a key's *Default* or *App Key* flag while another request archives the key is one such race. |
| `429` | Too many failed authentication attempts from the client IP. Failures are counted per client IP, against `auth_rate_limit_max_attempts` within `auth_rate_limit_window_seconds`, on logins, API keys, session JWTs, request signatures (signing keys and devices alike, except what Core refuses on the headers alone, before any work: a timestamp off its clock, a host it is not configured with, a malformed header), and the [Vault compatible API](./vault-api.md)'s static tokens, AppRole logins and JWT logins, which pass the `429` through rather than reporting a bad request. Password logins keep a separate counter with the same limits. An IPv6 client counts per `/64`, and the password, second factor and passkey steps of a login also count the attempts still running, so more than the limit sent at once wait instead of all being tried. A user's TOTP and recovery codes get a `429` of their own, after 10 failures within 15 minutes from any IP (see [Two-factor authentication](../setup/advanced.mdx#two-factor-authentication)). Short lived `T_.._T` [API tokens](#short-lived-api-tokens) are not counted, and neither is a session JWT presented to the Vault API as its token: both are high entropy and cost no bcrypt to check, so a wrong or expired one is simply refused (`401`, or the Vault API's `403`). |
| `508` | A read that arrives after more than 3 hops between Cores along [Cicada providers](../secrets.md#cicada-secrets) (counted in its `x-cicada-hops` header), refused so that secret mappings, rendered sources or [wrapped keys](../encryption.md#cicada-keys) between Cores that form a loop fail fast. A malformed `x-cicada-hops` header is a `400`. |
