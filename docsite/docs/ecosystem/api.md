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

Revocation is immediate and server-side, and every token-authenticated request re-checks the parent API key and user — disabling either cuts its tokens off on the spot. The [Vault compatible API](./vault-api.md)'s AppRole login mints these same tokens under Vault's lease model.

Both typed clients cover the flow: `create_api_token` / `api_token_info` / `renew_api_token` / `revoke_api_token` on the Rust client, and `createToken` / `tokenInfo` / `renewToken` / `revokeToken` on the TypeScript client (`createToken` works when the client is initialized with api-key credentials).

## Pagination, search, and sorting

`List*` requests accept a shared set of optional params: `limit` (items per page, default `30`; an explicit `0` disables pagination and returns everything), `page` (zero-indexed), and `terms` — server-side search returning only entries whose name contains every term as a case-insensitive substring. Responses stay bare arrays, so omitting the params keeps the pre-pagination behavior.

Most `List*` requests also take `sort_by` — a per-resource enum of sortable columns (e.g. `Name`, `CreatedAt`; see each request's schema) — and `sort_desc` (boolean). Sorting is applied server-side, so ordering stays accurate across pages. Omitting `sort_desc` uses the column's natural direction (ascending for names, newest-first for timestamps), and omitting both params keeps each listing's previous default order.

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

## Error responses

Failed requests return a JSON body with the error and its trace:

```json
{
  "error": "top level error message",
  "trace": ["first traceback message", "second traceback message"]
}
```
