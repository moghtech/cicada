# API

Everything the Cicada UI does goes through the HTTP API, so anything you can do in the browser, you can automate.

Cicada Core exposes an RPC-like API: JSON requests are `POST`ed to `/read` or `/write`. Either post the request type and params to the base path, or put the type in the URL:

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

Requests authenticate with either an **API key pair** (`X-Api-Key` / `X-Api-Secret` headers — create keys from your user profile, optionally with an expiry; a key carries the full permissions of its user) or a login **JWT** (`Authorization` header). Devices and onboarding keys use a third mechanism, signed requests over their X25519 keypairs — that's what the Periphery agent and the Rust client's `ClientType::Device` use. The Periphery agent itself tunnels its read/write traffic over a websocket at `/ws` (the upgrade request is signed the same way), which also carries Core's pushed change notifications; the signed HTTP form remains valid for device clients.

## Short-lived API tokens

An API key is a durable credential — anywhere it travels, a leak is permanent until the key is disabled. `CreateApiToken` exchanges the key pair for a **short-lived token** instead, so the key itself only ever travels to this one request and everything else presents an expiring, revocable credential:

```bash
curl -X POST https://cicada.example.com/write/CreateApiToken \
  --header "Content-Type: application/json" \
  --header "X-API-KEY: your_api_key" \
  --header "X-API-SECRET: your_api_secret" \
  --data '{ "ttl_seconds": 3600 }'
# => { "token": "T_.._T", "expires": ..., "max_expires": ..., "renewable": true }
```

The token is returned exactly once (only its hash is stored) and rides in the **`X-API-TOKEN`** header — or as an `Authorization` bearer — anywhere the API accepts credentials. `ttl_seconds` defaults to **1 hour** and is clamped to between 60 seconds and **24 hours**. Minting requires authenticating with the API key credentials themselves: requests authenticated any other way (JWT, signature, or a token — a token must not mint further tokens) are refused.

Three requests act on the token they authenticate with (`X-API-TOKEN`):

- `/read/GetApiTokenInfo` — the token's `expires`, `max_expires`, and remaining `ttl_seconds`.
- `/write/RenewApiToken` — extends the token by `increment_seconds` from now (default 1 hour), never past `max_expires`, the **24 hour hard cap** set at mint time. To keep a client working longer, re-authenticate with the API key for a fresh token.
- `/write/RevokeApiToken` — the token stops authenticating immediately.

Revocation is immediate and server-side, and every token-authenticated request re-checks the parent API key and user — disabling either, or changing either's [source IP whitelist](../access-control.md#source-ip-whitelists), cuts its tokens off on the spot (minting itself is refused from outside the whitelists). The [Vault compatible API](./vault-api.md)'s AppRole login mints these same tokens under Vault's lease model.

Both typed clients cover the flow: `create_api_token` / `api_token_info` / `renew_api_token` / `revoke_api_token` on the Rust client, and `createToken` / `tokenInfo` / `renewToken` / `revokeToken` on the TypeScript client (`createToken` works when the client is initialized with api-key credentials).

## Pagination, search, and sorting

`List*` requests accept a shared set of optional params: `limit` (items per page, default `30`; an explicit `0` disables pagination and returns everything), `page` (zero-indexed), and `terms` — server-side search returning only entries whose name contains every term as a case-insensitive substring. Responses stay bare arrays, so omitting the params keeps the pre-pagination behavior.

Most `List*` requests also take `sort_by` — one of the resource's sortable columns — and `sort_desc` (boolean). Sorting happens server-side **before** paging, so page 2 really is the next slice of the same ordering, and the UI tables' column headers drive these same params. Omitting `sort_by` keeps each listing's default order; omitting `sort_desc` uses the column's natural direction — names, endpoints, and paths ascending (case-insensitive), timestamps newest first, flags with `true` first — and passing it forces descending (`true`) or ascending (`false`). The exceptions are the provider and encryption key listings, whose default `CreatedAt` order is oldest first.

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
| `ListNodes` | `Name`, `Kind`, `Size` (plaintext bytes, largest first), `CreatedAt`, `UpdatedAt` — folders group before files under every sort; `Kind` is the one that controls the grouping (descending, its default, folders first) |
| `ListEnvironments` | `Name`, `CreatedAt`, `UpdatedAt` |
| `ListSecrets` | `Name`, `Environment`, `CreatedAt`, `UpdatedAt` |
| `ListSecretMappings` | `Position` (interpolation precedence: grouped by environment, chain order within it), `Name`, `Mode`, `Path`, `UpdatedAt` |
| `ListCheckpoints` | `CreatedAt` (newest first), `Name`, `Description`, `UpdatedAt` |
| `ListSecretProviders` | `CreatedAt` (oldest first), `Name`, `Kind`, `Endpoint`, `UpdatedAt` |
| `ListFilesystemProviders` | `CreatedAt` (oldest first), `Name`, `Endpoint`, `UpdatedAt` |
| `ListKeyProviders` | `CreatedAt` (oldest first), `Name`, `Kind`, `Endpoint`, `UpdatedAt` |
| `ListEncryptionKeys` | `CreatedAt` (oldest first), `Name`, `Kind`, `UpdatedAt` |
| `ListUsers` | `Username`, `Enabled`, `Admin`, `SuperAdmin`, `CreatedAt`, `UpdatedAt` |
| `ListDevices` | `Name`, `Enabled`, `CreatedAt`, `UpdatedAt` |
| `ListPolicies` | `Name`, `Enabled`, `FilesystemWrite`, `SecretWrite`, `CreatedAt`, `UpdatedAt` |
| `ListOnboardingKeys` | `Name`, `ExpiresAt` (soonest first, never-expiring last), `CreatedAt`, `UpdatedAt` |
| `ListApiKeys` | `Name`, `Key`, `Enabled`, `ExpiresAt` (soonest first, never-expiring last), `CreatedAt`, `UpdatedAt` |
| `ListLogs` | `CreatedAt` (most recent first), `Method` |

`ListGroups` and the `ListArchived*` listings take `terms` / `limit` / `page` but have a fixed order, and `ListArchive` returns the whole archive most recently archived first with no params at all — see [Archive](../checkpoints.md#the-archive-page).

## Batch requests

Every kind with a multi-select in the UI has a `BatchDelete*` write taking `ids` — `BatchDeleteUsers`, `BatchDeleteDevices`, `BatchDeleteOnboardingKeys`, `BatchDeleteApiKeys`, `BatchDeletePolicies`, `BatchDeleteSecretMappings`, `BatchDeleteCheckpoints`, which delete outright, and the archive-aware `BatchDeleteFilesystems`, `BatchDeleteNodes`, `BatchDeleteEnvironments`, `BatchDeleteSecrets`, `BatchDeleteSecretProviders`, `BatchDeleteFilesystemProviders`, `BatchDeleteKeyProviders`, `BatchDeleteEncryptionKeys`, which archive active ids and purge archived ones. The archivable kinds pair those with `BatchRestore*` requests. Semantics, ordering, and the permission rules are in [Batch restore and delete](../checkpoints.md#batch-restore-and-delete). Each affected resource gets its own [audit log](../audit-logs.md) record.

## Other requests worth knowing

- `Search` — one `keyword`, matched against names across every kind at once (filesystems, nodes, environments, secrets, secret mappings, providers, encryption keys), narrowed to what the client may see: granted filesystems for filesystems and nodes, granted environments for environments, secrets and mappings, both applied before the per-kind limit. The admin-only kinds — policies, devices, onboarding keys, and users (by username) — come back for admins and empty for everyone else.
- `GetCounts` — counts of active resources for dashboards, cheaper than listing; the filesystem, file, environment, secret and mapping counts cover only what the client's policies grant, and the `access` counts (users, devices and their live connections, onboarding keys, policies, api keys) are admin only (null otherwise).
- `GetActivity` — admin only; the audit trail summarized for dashboards: a per-day series of successful reads, successful writes and failed requests over the last `days` (default 7, up to 90) cut in an IANA `timezone` (default UTC; unknown zones are a 400), plus the busiest actors, methods, filesystems (a file's requests count for its filesystem) and environments (file reads interpolated with one count for it), `top` entries each. Figures count audit records: deduped reads count as their `count`, and a request recorded against several resources counts once per resource.
- `SendDeviceCommand` — delivers a command (currently `ForceSync`) over a device's websocket. Best-effort: a device that is not connected gets nothing queued, and the response says so with `delivered: false`; the device's reconcile sync is the durable path.
- `CopyNode` — copies a file or folder (recursively, server side, re-encrypting each file since envelopes bind to node ids). Not transactional: a failure part way leaves the nodes copied so far in place.
- `UpdateNodeDataBytes` — writes `data` at an `offset` into a file by filesystem + inode instead of resending the whole contents; what FUSE writes use.
- `GetEncryptionKeyUsage` — admin only; everything encrypted under a key, including archived items still holding ciphertext.

`Search`, `GetCounts`, `ListArchive`, `ListSecrets`, `GetSecretInfo`, and `GetUsername` are user-only surfaces: device clients are rejected. `ListGroups` is admin-only.

## Plain endpoints

Besides the RPC surface, Core answers two unauthenticated `GET`s: **`/version`** returns the Core version string, and **`/public_key`** returns Core's X25519 public key, which Periphery fetches to pin the Noise handshake. The same are available as the `GetVersion` and `GetCoreInfo` reads (the latter also returns the deployment `title`). There is no dedicated health route — `/version` is the cheapest liveness probe, and load balancers speaking Vault can use the [Vault compatible API](./vault-api.md)'s `/vault/v1/sys/health`.

## OpenAPI docs

Core serves its own interactive API reference at **`/docs`** on your deployment — every read and write request with schemas, generated from the same types the server is built from. The spec also powers docs on [docs.rs](https://docs.rs/cicada_client/latest/cicada_client/api/index.html).

## Client libraries

**Rust** — [`cicada_client`](https://crates.io/crates/cicada_client):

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
  environments: vec!["base".into(), "prod".into()],
}).await?;
```

**TypeScript** — [`cicada_client`](https://www.npmjs.com/package/cicada_client) on NPM, fully typed from the same source:

```ts
import { CicadaClient } from "cicada_client";

const cicada = CicadaClient("https://cicada.example.com", {
  type: "api-key",
  params: { key: "your_api_key", secret: "your_api_secret" },
});

const node = await cicada.read("GetNode", { id, interpolated: true, environments: ["base", "prod"] });
await cicada.write("UpdateSecretData", { id: secretId, data: "new-value" });
```

The node reads that return file contents — `GetNode` (by id), `FindNode` (by filesystem + inode, or parent inode + name) and `FindNodeWithPath` (by filesystem + path) — decrypt the file, interpolate secrets when `interpolated` is set, and are recorded in the audit log. `FindNodeMetadata` takes the same parameters as `FindNode` but returns only the node's metadata (a `NodeListItem`, no contents), including its `size`: the stored plaintext byte length, or — with `interpolated` — the length after interpolation, which Core measures without returning the result. It reveals no contents, so it is not audited; Periphery's FUSE mounts use it for `stat`-style attribute reads.

## Error responses

Failed requests return a JSON body with the error and its trace:

```json
{
  "error": "top level error message",
  "trace": ["first traceback message", "second traceback message"]
}
```
