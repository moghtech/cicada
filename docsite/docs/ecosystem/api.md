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

Requests authenticate with either an **API key pair** (`X-Api-Key` / `X-Api-Secret` headers — create keys from your user profile; a key carries the full permissions of its user) or a login **JWT** (`Authorization` header). Devices and onboarding keys use a third mechanism, signed requests over their X25519 keypairs — that's what the Periphery agent and the Rust client's `ClientType::Device` use.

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
