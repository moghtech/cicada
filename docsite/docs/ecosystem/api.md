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

Requests authenticate with either an **API key pair** (`X-Api-Key` / `X-Api-Secret`, created from your user profile, optionally with an expiry, carrying the full permissions of its user) or a login **JWT** (`Authorization`). Devices, onboarding keys and recovery keys use a third mechanism, signed requests over their X25519 keypairs (`X-API-TYPE: Device`, `OnboardingKey` or `RecoveryKey`), which the Periphery agent and the Rust client's `ClientType` use. Periphery tunnels its read/write traffic over a websocket at `/ws` (the upgrade request signed the same way), which also carries Core's pushed change notifications, and the signed HTTP form stays valid for device clients. A websocket message is capped at 64 MiB both ways: a tunneled request whose response would exceed it (a very large file, once JSON encoded) is answered with `413` instead, so the one request fails rather than the whole connection, and the content stays readable over HTTP.

Account self-service (password changes, two-factor enrolment, linking OAuth providers, minting and deleting your own API keys) lives under **`/auth`** rather than the RPC surface. `/auth/manage` is for **login sessions** (JWTs). An API key pair is refused with `403` on everything that changes how its user can log in (passwords, usernames, 2FA, minting API keys, linked logins), having no login to be recent, whatever `reauthentication_window_seconds` is set to. The exception is the [login provider and trusted issuer requests](#other-requests-worth-knowing), which take a super admin's API key, along with the few requests that need no recent login (`GetUserId`, the provider and issuer listings, deleting an API key). A device signature is refused with `403`, and an API token (read there as a malformed JWT) or a disabled user's credentials with `401`. Administrators manage keys through the RPC surface instead (`UpdateApiKey` / `BatchDeleteApiKeys`, below).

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

The token is returned exactly once (only its hash is stored) and rides in the **`X-API-TOKEN`** header, or as an `Authorization` bearer, anywhere the API accepts credentials. `ttl_seconds` defaults to **1 hour**, clamped between 60 seconds and **24 hours**. Minting requires the API key credentials themselves, so any other authentication (JWT, signature, or a token, which must not mint further tokens) is refused.

Three requests act on the token they authenticate with (`X-API-TOKEN`).

- `/read/GetApiTokenInfo` returns the token's `expires`, `max_expires`, and remaining `ttl_seconds`.
- `/write/RenewApiToken` extends the token by `increment_seconds` from now (default 1 hour), never past `max_expires`, the **24 hour hard cap** set at mint time. For longer, re-authenticate with the API key for a fresh token.
- `/write/RevokeApiToken` makes the token stop authenticating immediately.

Revocation is immediate and server-side, and every token-authenticated request re-checks the parent key and user, so disabling either, or changing either's [source IP whitelist](../access-control.md#source-ip-whitelists), cuts its tokens off at once. Minting is refused from outside the whitelists. The [Vault compatible API](./vault-api.md)'s AppRole login mints these same tokens under Vault's lease model.

Both typed clients cover the flow, `create_api_token` / `api_token_info` / `renew_api_token` / `revoke_api_token` on Rust, `createToken` / `tokenInfo` / `renewToken` / `revokeToken` on TypeScript (`createToken` needs api-key credentials).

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
| `ListFilesystems` | `Name`, `Repo` (source repository, local filesystems last), `CreatedAt`, `UpdatedAt` |
| `ListNodes` | `Name`, `Kind`, `Size` (plaintext bytes, largest first), `CreatedAt`, `UpdatedAt`. Folders group before files under every sort, and `Kind` is the one that controls the grouping (descending, its default, folders first) |
| `ListEnvironments` | `Name`, `CreatedAt`, `UpdatedAt` |
| `ListSecrets` | `Name`, `Environment`, `CreatedAt`, `UpdatedAt` |
| `ListSecretMappings` | `Position` (interpolation precedence, grouped by environment, chain order within it), `Name`, `Mode`, `Path`, `UpdatedAt` |
| `ListCheckpoints` | `CreatedAt` (newest first), `Name`, `Description`, `UpdatedAt` |
| `ListSecretProviders` | `CreatedAt` (oldest first), `Name`, `Kind`, `Endpoint`, `UpdatedAt` |
| `ListFilesystemProviders` | `CreatedAt` (oldest first), `Name`, `Endpoint`, `UpdatedAt` |
| `ListKeyProviders` | `CreatedAt` (oldest first), `Name`, `Kind`, `Endpoint`, `UpdatedAt` |
| `ListEncryptionKeys` | `CreatedAt` (oldest first), `Name`, `Kind`, `UpdatedAt` |
| `ListUsers` | `Username`, `Enabled`, `Admin`, `SuperAdmin`, `CreatedAt`, `UpdatedAt` |
| `ListDevices` | `Name`, `Enabled`, `Connected` (live connections first, then by last seen, most recent first, never-connected last), `CreatedAt`, `UpdatedAt` |
| `ListPolicies` | `Name`, `Enabled`, `FilesystemWrite`, `SecretWrite`, `CreatedAt`, `UpdatedAt` |
| `ListOnboardingKeys` | `Name`, `ExpiresAt` (soonest first, never-expiring last), `CreatedAt`, `UpdatedAt` |
| `ListApiKeys` | `Name`, `Key`, `Enabled`, `ExpiresAt` (soonest first, never-expiring last), `CreatedAt`, `UpdatedAt` |
| `ListLogs` | `CreatedAt` (most recent first), `Method` |

`ListGroups` and the `ListArchived*` listings take `terms` / `limit` / `page` but have a fixed order, and `ListArchive` takes no params at all. See [Archive](../checkpoints.md#the-archive-page).

## Batch requests

Every kind with a multi-select in the UI has a `BatchDelete*` write taking `ids`. `BatchDeleteUsers`, `BatchDeleteDevices`, `BatchDeleteOnboardingKeys`, `BatchDeleteRecoveryKeys`, `BatchDeleteApiKeys`, `BatchDeletePolicies`, `BatchDeleteSecretMappings`, and `BatchDeleteCheckpoints` delete outright, while the archive-aware `BatchDeleteFilesystems`, `BatchDeleteNodes`, `BatchDeleteEnvironments`, `BatchDeleteSecrets`, `BatchDeleteSecretProviders`, `BatchDeleteFilesystemProviders`, `BatchDeleteKeyProviders`, and `BatchDeleteEncryptionKeys` archive active ids and purge archived ones, paired with `BatchRestore*`. Semantics, ordering and permissions are in [Batch restore and delete](../checkpoints.md#batch-restore-and-delete), and each affected resource gets its own [audit log](../audit-logs.md) record.

## Name rules

Names that end up in a filesystem path or an env file are checked on write, so a name that cannot be delivered is refused at the source rather than breaking a mount later. All are trimmed first, so surrounding whitespace is never stored.

- **Filesystems** (`CreateFilesystem` / `UpdateFilesystem`) must be non-empty, contain no `/` or NUL byte, and not be `.` or `..`, since Periphery mounts at `<default_mount_root>/<name>` and the name must be a single path component. They also cannot contain `,`, `|`, `;`, `?` or a line break, which separate [mount specs](../mounts.md), their parameters and hook selectors, and start the query of a `cicada://` path. A `=` or a bare `*` stays legal, but a [hook](../mounts.md#reload-and-restart-hooks) selects such a filesystem by its mountpoint. Anything else is a `400 Invalid filesystem name: ...`.
- **Nodes** (`CreateNode`, `UpdateNode`, `CopyNode`) follow the same path component rule (the separators stay legal), since the name becomes a file or directory under the mount. Git-synced filesystems are unaffected, since the sync validates what it imports.
- **Environments** (`CreateEnvironment` / `UpdateEnvironment`) follow the path component rule too: the name is one segment of the environment's [path](../secrets.md#environments), which addresses it in mount specs (where it becomes a directory), over the [Vault API](./vault-api.md) and in interpolation requests. They also cannot contain `+`, `,`, `&`, `|`, `;`, `?`, `=` or a line break, the separators of the environment lists in mount specs (`env=app/prod+shared`), of the specs themselves, of `CICADA_ENVIRONMENTS` and of `cicada://…?env=` paths, none of which has an escape. Either refusal is a `400 Invalid environment name: ...`. Names are unique among siblings, not globally. Two more refusals keep the Vault paths unambiguous, since `<environment>/<name>` would address a child environment `<name>` before a secret: a child environment may not take a name the parent's active secrets already use, as a plain name or as a `/` folder (`db` under an environment holding `db` or `db/password`), and a secret's name, or its first `/` segment, may not be the name of an active child environment. Both are a `400` naming the collision, and restoring an archived secret or environment into such a collision is a `409`.
- **Secrets** (`CreateSecret` / `UpdateSecret`, and the [Vault API](./vault-api.md) writes that reach them) must be representable in a `.env` file, so non-empty, no `=`, CR or LF, and not starting with `#`, `export ` or a byte order mark (U+FEFF). They also cannot contain `:`, which every [template](../templates.md#missing-secrets) reference reads as the start of its missing value behaviour (`[[NAME:-default]]`), so such a secret could never be interpolated. Anything else is a `400 Invalid secret name: ...`, and `UpdateEnvironmentEnvFile` refuses such a name as a `400` (naming its line when env syntax cannot carry it). A secret named with a `:` before the rule still exports and imports unchanged; rename it to use it in templates. `/` stays legal for Vault-style folded names, though [secret directory mounts](../mounts.md#secret-directory-mounts) skip those with a warning.

## Other requests worth knowing

- `Search` takes one `keyword`, matched against names across every kind at once (environments by path, ranked by it, so a full path finds that environment first), narrowed to what the client may see (granted filesystems for filesystems and nodes, granted environments for environments, secrets and mappings), applied before the per-kind limit. Archived parents hide their children, as in `ListSecrets` and `GetCounts`. The admin-only kinds (policies, devices, onboarding keys, users by username) come back for admins and empty for everyone else.
- `GetCounts` returns counts of active resources for dashboards, cheaper than listing. Filesystem, file, environment, secret and mapping counts cover only what the client's policies grant, and the `access` counts (users, devices and live connections, onboarding keys, policies, api keys) are admin only, null otherwise.
- `GetActivity` is admin only, summarizing the audit trail for dashboards. It returns a per-day series of successful reads, successful writes and failed requests over the last `days` (default 7, up to 90) in an IANA `timezone` (default UTC, unknown zones a 400), plus the busiest actors, methods, filesystems (a file's requests count for its filesystem) and environments (a secret's requests, and file reads interpolated with one), `top` entries each. Figures count audit records, so deduped reads count as their `count` and a request recorded against several resources counts once per resource.
- `SendDeviceCommand` delivers a command (`ForceSync`, or `RotateKey` to have the Periphery [rotate its key pair](../setup/connect-devices.mdx#key-rotation)) over a device's websocket. It is best-effort, so a disconnected device gets nothing queued and the response says `delivered: false`, leaving the reconcile sync as the durable path.
- `AddDevicePublicKey` and `RetireOtherDevicePublicKeys` are the device self-ops behind key rotation, for device clients only: each acts on the device the request was signed as (no id is taken). The add is idempotent and refuses a key registered to another device (`409`). The retirement removes every key of the device except the one the request was signed with, in one transaction, returns the removed keys, and closes any session opened with one of them. It is `404` when the signing key itself is already gone. A request tunneled over the websocket is signed with its session's key, so a rotation sends it over plain HTTP under the new key. Admins set a device's `public_keys` with `UpdateDevice` instead. The read `GetDevicePublicKeyInfo`, also device-only, returns the key the request was signed with, its `created_at`, its `age_seconds` by Core's clock (what `key_rotation_interval` counts from), the device's `max_age_seconds` (`0` when keys never expire) and the key's `expires_at`.
- `CreateRecoveryKey` (taking a `device` and an optional `expires` in unix ms), `ListRecoveryKeys` (a device's keys, newest first), `DeleteRecoveryKey` and `BatchDeleteRecoveryKeys` are admin only. The create response carries the `R_..._R` private key once. `RecoverDevice { public_key }` is the one request a recovery key can sign. In one transaction it makes `public_key` the device's only key and sets the recovery key's `consumed_at`. It is `401` for an unknown, consumed or expired recovery key, and `403` for a disabled device, which leaves the recovery key unused. `CreateDevice` / `UpdateDevice` take `key_max_age_secs`, and onboarding keys take `device_key_max_age_secs`: `0` means keys never expire, otherwise the value is 3600 (an hour) to 100 years. A device onboarding with an onboarding key always gets the key's value.
- `CopyNode` copies a file or folder recursively, server side, re-encrypting each file since envelopes bind to node ids. It is not transactional, so a failure part way leaves the copies made so far. The [audit record](../audit-logs.md) targets the copy, not the source.
- `MoveNode` moves a file or folder within a filesystem or into another. The destination must be active (unknown or archived is a `404`), and a cross-filesystem move re-wraps the subtree under the destination's [encryption key](../encryption.md), so it is never left reporting unrotated files.
- `UpdateNodeDataBytes` writes `data` at an `offset` by filesystem + inode instead of resending the whole contents, which FUSE writes use. File contents are text, so a write that would leave them invalid UTF-8 (binary data, or a chunk ending inside a multi-byte character) is refused with `400` and nothing is stored. Like every file write, it is audited against the file itself.
- `GetEncryptionKeyUsage` is admin only, and returns everything encrypted under a key, including archived items still holding ciphertext. Its `in_use` flag says whether any **active** item references the key, which is what keeps an active key from being [archived](../encryption.md#deleting-is-archiving).
- `UpdateApiKey` / `BatchDeleteApiKeys` let a user manage **their own** API keys, while admins manage anyone's. A non-admin touching someone else's gets a `403`, and a batch delete silently drops keys the caller does not own, per the [batch rule](../checkpoints.md#batch-restore-and-delete) that only permission failures are skipped. `ListApiKeys` is scoped to the calling user, and creating or deleting your own from the profile page goes through `/auth/manage`.
- The auth API's [login provider](../setup/advanced.mdx#stored-login-providers) and [trusted issuer](../setup/advanced.mdx#workload-identity) management (`/auth/manage/{Create,Update,Delete}ExternalLoginProvider` and `...TrustedIssuer`) takes the **API key of a super admin** (`X-Api-Key` / `X-Api-Secret`, as on `/read` and `/write`) next to a login session: it manages resources, not the caller's account, so it is what the [Terraform provider](./terraform.md) and scripts use. The account requests (passwords, 2FA, minting API keys, linked logins) take a session only, never an API key, whatever the reauthentication window is set to, and a session needs a recent login for them and for the provider and issuer requests alike. An issuer or provider whose URLs carry credentials (`https://user:password@host` as the issuer, a `JwksUri`, an OIDC `provider` or `redirect_host`) is refused with `400`, since those endpoints are public and the configuration is stored in plain text. The stored providers are listed, configuration included, with the super-admin-only `ListLoginProviders` read, the issuers with the admin-only `ListTrustedIssuers`.

`Search`, `GetCounts`, `ListArchive`, `ListSecrets`, `GetSecretInfo`, `GetUsername`, and the instance-metadata reads (encryption keys, the secret, filesystem and key provider reads, and the secret mapping reads) are user-only, so device and onboarding-key clients get a `403`. `ListGroups`, `ListLogs`, `GetActivity` and `ListTrustedIssuers` are admin-only; `ListLoginProviders` is super-admin-only (it carries the providers' configuration; `GetEncryptionKeyUsage` hands admins the providers without it).

## Plain endpoints

Core answers two unauthenticated `GET`s. **`/version`** returns the Core version string, and **`/public_key`** returns Core's X25519 public key, which Periphery fetches to pin the Noise handshake. Both are also available as the `GetVersion` and `GetCoreInfo` reads (the latter also returns the deployment `title`). There is no dedicated health route, since `/version` is the cheapest liveness probe, and load balancers speaking Vault can use `/vault/v1/sys/health`.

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
).build().await?;

let node = client.read(GetNode {
  id: node_id,
  interpolated: true,
  // By id or path; app/prod's ancestors (app) are included.
  environments: vec!["app/prod".into()],
}).await?;
```

The **TypeScript** client is [`cicada_client`](https://www.npmjs.com/package/cicada_client) on NPM, fully typed from the same source.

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
| `400` | Something about the request is wrong, such as an invalid [name](#name-rules), an `expires` value outside the range Core can represent (never silently treated as "never expires"), or any reference naming a resource that does not exist. |
| `401` | The credentials do not authenticate, whether unknown, expired, revoked, or belonging to a deleted or disabled user. An unknown device key is a `401` too, and it is the signal Periphery onboards on. |
| `403` | The credentials authenticate but lack the privilege, such as a non-admin on an admin-only request, a device on a [user-only](#other-requests-worth-knowing) one, a disabled device, or a request from outside a [source IP whitelist](../access-control.md#source-ip-whitelists). On the requests that address an environment for its secrets (`GetEnvironment`, `FindSecret`, the env file, secrets and fingerprint reads, interpolated reads, and the secret writes), a client whose policies grant specific environments gets it for any environment outside its grants whether or not that environment exists, so it cannot probe paths it is not granted. |
| `404` | The addressed resource does not exist, or, for the kinds whose reads hide archived records (filesystems, environments), is archived. |
| `409` | A conflict with the current state, such as a name already taken, a write that would leave the installation without a super admin, or a write that lost a race with a concurrent change to the same resources (its transaction rolled back, so it can be retried). |
| `429` | Too many failed authentication attempts from the client IP. Failures are counted per client IP, against `auth_rate_limit_max_attempts` within `auth_rate_limit_window_seconds`, on logins, API keys, session JWTs, device signatures, and the [Vault compatible API](./vault-api.md)'s static tokens, AppRole logins and JWT logins, which pass the `429` through rather than reporting a bad request. Password logins keep a separate counter with the same limits. Short lived `T_.._T` [API tokens](#short-lived-api-tokens) are not counted, and neither is a session JWT presented to the Vault API as its token: both are high entropy and cost no bcrypt to check, so a wrong or expired one is simply refused (`401`, or the Vault API's `403`). |
