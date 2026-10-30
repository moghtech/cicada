# API

Cicada exposes an RPC-like HTTP API for external integrations. Every request is a JSON `POST` to `/read` or `/write`.

```bash
curl https://cicada.example.com/write/CreateFilesystem \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "name": "new-filesystem" }'
```

:::tip
Cicada also exposes a [Vault Compatible API](./vault-api.md) to use with tools that already integrate with Vault / OpenBao.
:::

## OpenAPI docs

Every Cicada instance serves the reference for its own API under **`/docs`**. Each request's entry gives its parameters, its response, the capability it requires, and its refusals. The OpenAPI json spec is served at `/docs/openapi.json`. The OpenAPI spec is generated from the Rust schemas and documentation, which is available on [docs.rs](https://docs.rs/cicada_client/latest/cicada_client/api/index.html).

## Authentication {#authentication}

Every request carries some kind of credential.

| Credential                              | What uses it                                                                                            | Description                                                                                                                                                                                                                                                                                                          |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Session JWT**                         | The UI                                                                                                  | A login session. Only a recently-issued session JWT is accepted for the account management requests under [`/auth/manage`](#auth-and-auth-manage).                                                                                                                                                                   |
| **Signing key**                         | The Rust client, the [Terraform provider](./terraform.md), [Cicada providers](../providers.md#cicada)   | Created on the profile page, optionally with an expiry and cidr whitelist. Only the public key is stored. Requests are signed with an Ed25519 private key. The public key is transmitted through the signature for authentication, while the private key never leaves the client. See [Signing keys](#signing-keys). |
| **API key**                             | Scripts, the TypeScript client, the Terraform provider                                                  | Created on the profile page, optionally with an expiry and cidr whitelist. Exchange it for a [short-lived token](#short-lived-api-tokens) to expose the secret less frequently.                                                                                                                                      |
| **API token**                           | Anything that would otherwise use an API key directly                                                   | Minted by `CreateApiToken`. 1 hour by default, 24 hours at most, revocable. A token cannot be used to mint further tokens.                                                                                                                                                                                           |
| **Device, onboarding, or recovery key** | [The Periphery agent](../setup/connect-devices.mdx), the [application loader](../application-loader.md) | Devices and device-related keys each get a unique public key. Requests are then signed with an Ed25519 private key. The public key is transmitted through the signature for authentication, while the private key never leaves the device.                                                                           |

### `/auth` and `/auth/manage` {#auth-and-auth-manage}

Account self-service lives under **`/auth`**. That covers password changes, two-factor enrolment, linking OAuth providers, and creating and deleting your own API keys and signing keys. Sensitive `/auth/manage` requests only accept **login sessions** (JWTs) with [recent logins](../setup/authentication.mdx#sessions) for authentication, with the exception of the [**admin only**](../access-control/index.md#admin-only-capabilities) `LoginProvider` / `TrustedIssuer` management APIs. They will accept key authentication so login providers and trusted issuers can be managed with [Terraform](./terraform.md).

| Surface                                                                                                                                    | Credentials accepted                                                                                                                                     | Used for                                                                                                                                          |
| ------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/auth/manage` account requests: passwords, usernames, 2FA, `CreateApiKey`, `CreateSigningKey`, linked logins                              | A session with a [recent login](../setup/authentication.mdx#sessions) only                                                                               | Changing how the caller can log in                                                                                                                |
| `/auth/manage/{Create,Update,Delete}ExternalLoginProvider` and `...TrustedIssuer`                                                          | [**Admin only**](../access-control/index.md#admin-only-capabilities). Requires a session with a recent login, or an API key or signing key for Terraform | Managing [login providers](../setup/authentication.mdx#stored-on-the-database) and [trusted issuers](../setup/authentication.mdx#trusted-issuers) |
| `/auth/manage/GetUserId`, `DeleteApiKey`, `DeleteSigningKey`, and the `ListExternalLoginProviders` / `ListTrustedIssuers` listings (admin) | A session, an API key, or a signing key, with no recent login needed                                                                                     | The caller's id, deleting one of your own keys, reading the stored providers and issuers                                                          |

## Short-lived API tokens

API keys are long lived and sent in plain text in the request headers, so it is best to limit the number of requests which use them for authentication directly. `CreateApiToken` exchanges the pair for a **short-lived token**. The API key is only sent to mint the token, and all other calls use an expiring, revocable credential. It also works for delegation patterns, where only a minter client holds the API key and distributes the short-lived tokens to other clients. The tokens cannot be used to mint other tokens, doing so requires the API key. The token is returned exactly once, and only its hash is stored by Cicada. It is sent in the **`X-Api-Token`** header to authenticate.

```bash
curl -X POST https://cicada.example.com/write/CreateApiToken \
  --header "Content-Type: application/json" \
  --header "X-API-KEY: your_api_key" \
  --header "X-API-SECRET: your_api_secret" \
  --data '{ "ttl_seconds": 3600, "name": "ci" }'
# => { "token": "T_.._T", "expires": ..., "max_expires": ..., "renewable": true }
```

## Signing keys

A **signing key** is an Ed25519 key pair used for signature based authentication. Cicada stores only the public key used to verify the key's signatures. The private key is never sent directly. It can be disabled, expire, and be restricted to source IPs. See [Managing keys](../access-control/index.md#managing-keys).

### Signed requests

This example creates a signed request using `curl` and OpenSSL 3. The private key must be available at `key_path`:

```bash
address=https://cicada.example.com
host=cicada.example.com  # the host of the address, as it is signed
path=/read
body='{"type":"GetVersion","params":{}}'
key_path=cicada.key

public_key=$(openssl pkey -in $key_path -pubout -outform DER | openssl base64 -A)
body_sha256=$(printf '%s' "$body" | openssl dgst -sha256 -r | cut -d' ' -f1)
# Sign right before sending: Core only accepts the timestamp for about a second.
timestamp=$(date +%s%3N)  # unix milliseconds (GNU date)
nonce=$(openssl rand -hex 16)
printf 'MOGH1-ED25519\n%s\nPOST\n%s\n%s\n%s\n%s' \
  "$host" "$path" "$timestamp" "$nonce" "$body_sha256" > message
signature=$(openssl pkeyutl -sign -rawin -inkey $key_path -in message | openssl base64 -A)

curl "$address$path" \
  --header "Content-Type: application/json" \
  --header "X-API-PUBLIC-KEY: $public_key" \
  --header "X-API-HOST: $host" \
  --header "X-API-TIMESTAMP: $timestamp" \
  --header "X-API-NONCE: $nonce" \
  --header "X-API-SIGNATURE: $signature" \
  --data "$body"
```

With the Rust client, [`cicada_client`](https://crates.io/crates/cicada_client):

```rust
use cicada_client::{
  CicadaClient,
  api::{auth::manage::GetUserId, read::GetVersion},
};
// The key types cicada_client accepts.
use mogh_pki::Pkcs8PrivateKey;

// The private key CreateSigningKey returned, or your own (PKCS#8, PEM or base64).
let private_key = Pkcs8PrivateKey::from(std::env::var("CICADA_SIGNING_KEY")?);
// Requests are signed for the host of this address. Building the
// client makes no request to Core.
let client = CicadaClient::signing_key("https://cicada.example.com", &private_key)
  .build()?;

let version = client.read(GetVersion {}).await?;
```

The Terraform provider accepts the private key as [`signing_key`](./terraform.md#signing-keys) (`CICADA_SIGNING_KEY`).

## Name rules

Names that end up in a filesystem path or an env file are checked on write. A name that cannot be delivered is refused at the source rather than breaking a mount later. All are trimmed first, so surrounding whitespace is never stored. Each has a length cap counted in bytes after trimming, and a longer name will fail the request.

| Kind                                            | Cap                                                          | Forbidden                                                                               |
| ----------------------------------------------- | ------------------------------------------------------------ | --------------------------------------------------------------------------------------- |
| **Filesystems**                                 | 255 bytes                                                    | Empty, `.`, `..`, `/`, a NUL byte, a line break; and `,`, `\|`, `;`, `?`                |
| **Files and folders**                           | 255 bytes                                                    | Empty, `.`, `..`, `/`, `*`, a NUL byte                                                  |
| **Environments**                                | 255 bytes                                                    | Empty, `.`, `..`, `/`, a NUL byte, a line break; and `+`, `,`, `&`, `\|`, `;`, `?`, `=` |
| **Devices, onboarding keys, policies, roles**   | 255 bytes                                                    | Empty, any control character (line break, tab, escape)                                  |
| **Secret mappings, encryption keys, providers** | 255 bytes for mappings (providers and keys: the index limit) | Empty, any control character (line break, tab, escape)                                  |
| **Secrets**                                     | 1024 bytes                                                   | Empty, `=`, CR, LF, a leading `#`, `export `, or byte order mark (U+FEFF); and `:`      |

## Client libraries

### Rust

The **Rust** client is published as the crate [`cicada_client`](https://crates.io/crates/cicada_client).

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

The crate contains a sync and async client.

| Feature           | Client                              | Requests       |
| ----------------- | ----------------------------------- | -------------- |
| `async` (default) | `cicada_client::CicadaClient`       | `async fn`s    |
| `sync`            | `cicada_client::sync::CicadaClient` | Blocking `fn`s |

### Typescript

The **TypeScript** client is published as the NPM package [`cicada_client`](https://www.npmjs.com/package/cicada_client). It authenticates with a JWT or an API key pair, and does not sign requests.

```ts
import { CicadaClient } from "cicada_client";

const cicada = CicadaClient("https://cicada.example.com", {
  type: "api-key",
  params: { key: "your_api_key", secret: "your_api_secret" },
});

// environments by id or path, ancestors included
const node = await cicada.read("GetNode", {
  id,
  interpolated: true,
  environments: ["app/prod"],
});
await cicada.write("UpdateSecretData", { id: secretId, data: "new-value" });
```

## Error responses

Failed requests return a JSON body with the error and its trace.

```json
{
  "error": "top level error message",
  "trace": ["first traceback message", "second traceback message"]
}
```

The status codes follow one convention across the whole API.

| Status | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `400`  | Something about the request is wrong. Examples are an invalid [name](#name-rules), a number outside its range, a reference to a resource that does not exist, or a write that breaks one of the database's own consistency rules (named in the error).                                                                                                                                                                                                        |
| `401`  | The credentials do not authenticate, or a signed request is refused. An unknown device key is a `401` too. It is the signal Periphery onboards on.                                                                                                                                                                                                                                                                                                            |
| `403`  | The credentials authenticate but lack the privilege, or the request comes from outside a [source IP whitelist](../access-control/index.md#source-ip-whitelists). A password login from outside is the exception, with a `401`.                                                                                                                                                                                                                                |
| `404`  | The addressed resource does not exist. For the kinds whose reads hide archived records (filesystems and the files on them, environments), it may be archived.                                                                                                                                                                                                                                                                                                 |
| `409`  | A conflict with the current state. Examples are a name or public key already taken, the last enabled admin, an encryption key that is archived or awaits initialization, or a write that lost a race with a concurrent change. Its transaction rolled back, so it can be retried.                                                                                                                                                                             |
| `422`  | The body does not fit the request. Examples are a request type that does not exist, a field of the wrong type, or a required field missing. A body that is not JSON at all is a `400`.                                                                                                                                                                                                                                                                        |
| `429`  | Too many failed authentication attempts from the client IP, meaning `auth_rate_limit_max_attempts` within `auth_rate_limit_window_seconds`.                                                                                                                                                                                                                                                                                                                   |
| `503`  | An encryption key the write needs fails to load. Its KMS or provider cannot be reached (or refuses), or its key file is missing. The error says why. Retry once it is back.                                                                                                                                                                                                                                                                                   |
| `508`  | A read along [Cicada providers](../environments.md#cicada-secrets) that comes back to a Core it passed through, or that arrives after more than 8 hops. Its id is in the request's `x-cicada-via` header (the ids of the Cores so far), and the hop count in `x-cicada-hops`. Secret mappings, rendered sources, or [wrapped keys](../encryption.md#cicada-keys) between Cores that form a loop therefore fail fast. A malformed header of either is a `400`. |
