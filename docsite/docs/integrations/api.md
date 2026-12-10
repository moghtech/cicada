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

Every Cicada instance serves the reference for its own API under **`/docs`**. Each request is named along with its parameters, response, any required capabilities, and error cases. The OpenAPI json spec is served at `/docs/openapi.json`. The OpenAPI spec is generated from the Rust schemas and inline documentation, which is available on [docs.rs](https://docs.rs/cicada_client/latest/cicada_client/api/index.html).

## Authentication {#authentication}

Every request must carry some kind of credential to authenticate.

| Credential                              | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Session JWT**                         | A login session. Only a recently-issued session JWT is accepted for the account management requests under [`/auth/manage`](#auth-and-auth-manage).                                                                                                                                                                                                                                                                                                                                           |
| **Signing key**                         | Created on the profile page, optionally with an expiry and cidr whitelist. Only the public key is stored. Requests are signed with an Ed25519 private key, plus a post-quantum key derived from the private key for additional security. The public key is transmitted through the signature for authentication, while the private key never leaves the client. See [Signing keys](#signing-keys). Use it to get a [short-lived token](#short-lived-api-tokens), and sign only that request. |
| **API key**                             | Created on the profile page, optionally with an expiry and cidr whitelist. Exchange it for a [short-lived token](#short-lived-api-tokens) to expose the secret less frequently.                                                                                                                                                                                                                                                                                                              |
| **API token**                           | Minted by `CreateApiToken` from an API key or a signing key. 1 hour by default, 24 hours at most, revocable. A token cannot be used to mint further tokens.                                                                                                                                                                                                                                                                                                                                  |
| **Device, onboarding, or recovery key** | Devices and device-related keys each get a unique public key and requests are signed with the private key plus the post-quantum key. The signature is validated against the public key for authentication, while the private key never leaves the device.                                                                                                                                                                                                                                    |

### `/auth` and `/auth/manage` {#auth-and-auth-manage}

Account self-service lives under **`/auth`**. That covers password changes, two-factor enrolment, linking OAuth providers, and managing your own signing and API keys. Sensitive `/auth/manage` requests only accept **login sessions** (JWTs) with [recent logins](../setup/authentication.mdx#sessions), with the exception of the [**admin only**](../access-control/index.md#admin-only-capabilities) `LoginProvider` / `TrustedIssuer` management APIs. They will accept key authentication so login providers and trusted issuers can be managed with [Terraform](./terraform.md#login-providers-and-trusted-issuers).

| Surface                                                                                                                                    | Credentials accepted                                                                                                                                                 | Used for                                                                                                                                          |
| ------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/auth/manage` account requests: passwords, usernames, 2FA, `CreateApiKey`, `CreateSigningKey`, linked logins                              | A session with a [recent login](../setup/authentication.mdx#sessions) only                                                                                           | Changing how the caller can log in                                                                                                                |
| `/auth/manage/{Create,Update,Delete}ExternalLoginProvider` and `...TrustedIssuer`                                                          | [**Admin only**](../access-control/index.md#admin-only-capabilities). Requires a session with a recent login, or an API key, signing key, or API token for Terraform | Managing [login providers](../setup/authentication.mdx#stored-on-the-database) and [trusted issuers](../setup/authentication.mdx#trusted-issuers) |
| `/auth/manage/GetUserId`, `DeleteApiKey`, `DeleteSigningKey`, and the `ListExternalLoginProviders` / `ListTrustedIssuers` listings (admin) | A session, an API key, a signing key, or an API token, with no recent login needed                                                                                   | The caller's id, deleting one of your own keys, reading the stored providers and issuers                                                          |

## Short-lived API tokens

API keys are long lived and sent in plain text in the request headers, so it is best to limit the number of requests which use them for authentication directly. `CreateApiToken` exchanges the pair for a **short-lived token**. The API key is only sent to mint the token, and all other calls use an expiring, revocable credential. It also works for delegation patterns, where only a minter client holds the API key and distributes the short-lived tokens to other clients. The tokens cannot be used to mint other tokens, doing so requires the API key or the signing key. The token is returned exactly once, and only its hash is stored by Cicada. It is sent in the **`X-Api-Token`** header to authenticate.

A signing key can also get a token. Sign a `CreateApiToken` request with the signing key, and use the token with the following requests. When you disable or delete a key, or when a key expires, Cicada also disables any tokens created with that key. The [Terraform provider](./terraform.md#authentication) uses tokens if you set `token_login = true`.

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

Signing keys have post-quantum protection. A sufficiently large quantum computer could make Ed25519 signatures with only the public key. To prevent this attack, clients also sign each request with a post-quantum (ML-DSA-65) key, which they calculate from the private key. The first request with the two signatures enrolls the signing key for post-quantum signatures: Cicada keeps the fingerprint of the post-quantum key. Cicada then accepts the requests of the signing key only with the two signatures. Refer to [Post-quantum signatures](../setup/advanced.mdx#post-quantum-signatures).

```bash
openssl genpkey -algorithm ed25519 -out cicada.key  # the private key. Keep it on the client.
openssl pkey -in cicada.key -pubout                 # the public key. Give it to Cicada.
```

When Cicada creates the signing key, its private key is given as one line of base64. This must be formatted as **PEM** for OpenSSL to be able to read. To do so, put the line in the file `saved.key`, and use the command:

```bash
openssl base64 -d -A -in saved.key | openssl pkey -inform DER -out cicada.key
```

You can give a public key with the fingerprint of its post-quantum key: `<public key>.<fingerprint>` (105 characters). The key is then enrolled for post-quantum signatures from the start, and Cicada accepts its requests only with the two signatures. This is necessary for each key when `signed_request_post_quantum_signatures` is `required`. You can also give a device key and the public key of an onboarding key as `<public key>.<fingerprint>`.

Only a client that has the private key can calculate the fingerprint:

- Periphery writes its `Public Key` with the fingerprint to the log when it starts.
- The TypeScript client gives the value with `hybridPublicKey(await signingKeys(privateKey))`.

With OpenSSL 3.5 or a subsequent version (`openssl version`), these commands calculate the value for the key from the commands above:

```bash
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

Each command starts only if the previous command had no error. As a result, an OpenSSL version without ML-DSA-65 shows errors and does not show a value. Cicada and the UI reject the example fingerprint `47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`.

### Signed requests

This example creates a signed request using `curl` and OpenSSL 3. The private key must be available as a PEM file at `key_path`. The example signs with only the Ed25519 key. Cicada only accepts this for a key that is not [enrolled for post-quantum signatures](../setup/advanced.mdx#post-quantum-signatures) (see post-quantum example below):

```bash
address=https://cicada.example.com
host=cicada.example.com  # the host of the address, as it is signed
path=/read
body='{"type":"GetVersion","params":{}}'
key_path=cicada.key

public_key=$(openssl pkey -in $key_path -pubout -outform DER | openssl base64 -A)
body_sha256=$(printf '%s' "$body" | openssl dgst -sha256 -r | cut -d' ' -f1)
# Sign right before sending: Cicada accepts the timestamp for 10 seconds by default.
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

#### Post-quantum example

This example signs the same request including the post quantum key (requires OpenSSL 3.5+). A post quantum enrolled key _must_ sign each request with both keys. When `signed_request_post_quantum_signatures` is `required`, Cicada rejects the request of a key that is not enrolled for post-quantum signatures. The commands calculate the post-quantum key as shown above:

```bash
address=https://cicada.example.com
host=cicada.example.com  # the host of the address, as it is signed
path=/read
body='{"type":"GetVersion","params":{}}'
key_path=cicada.key

public_key=$(openssl pkey -in $key_path -pubout -outform DER | openssl base64 -A)
# The post-quantum key. Keep pq.key as secret as the private key.
# Each command starts only if the previous command had no error.
# Without the seed, genpkey makes a random key.
rm -f pq.key
seed=$(openssl pkey -in $key_path -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n') &&
[ ${#seed} -eq 64 ] &&
pq_seed=$(openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:"$seed" -kdfopt salt: \
  -kdfopt info:'mogh_pki ML-DSA-65 seed v1' HKDF | tr -d :) &&
[ ${#pq_seed} -eq 64 ] &&
openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:"$pq_seed" -out pq.key
pq_public_key=$(openssl pkey -in pq.key -pubout -outform DER | openssl base64 -A)
fingerprint=$(openssl pkey -in pq.key -pubout -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
body_sha256=$(printf '%s' "$body" | openssl dgst -sha256 -r | cut -d' ' -f1)
# Sign right before sending: Cicada accepts the timestamp for 10 seconds by default.
timestamp=$(date +%s%3N)  # unix milliseconds (GNU date)
nonce=$(openssl rand -hex 16)
printf 'MOGH2-ED25519-MLDSA65\n%s\n%s\n%s\nPOST\n%s\n%s\n%s\n%s' \
  "$public_key" "$fingerprint" "$host" "$path" "$timestamp" "$nonce" "$body_sha256" > message
# The Ed25519 signature (64 bytes), then the ML-DSA-65 signature.
signature=$({
  openssl pkeyutl -sign -rawin -inkey $key_path -in message
  openssl pkeyutl -sign -rawin -inkey pq.key -in message
} | openssl base64 -A)

curl "$address$path" \
  --header "Content-Type: application/json" \
  --header "X-API-PUBLIC-KEY: $public_key" \
  --header "X-API-PQ-PUBLIC-KEY: $pq_public_key" \
  --header "X-API-HOST: $host" \
  --header "X-API-TIMESTAMP: $timestamp" \
  --header "X-API-NONCE: $nonce" \
  --header "X-API-SIGNATURE: $signature" \
  --data "$body"
```

## Name rules

Names that end up in a filesystem path or an env file are checked on write. A name that cannot be delivered is refused at the source rather than breaking a mount later. All are trimmed first, so surrounding whitespace is never stored. Each has a length cap counted in bytes after trimming, and a longer name will fail the request.

| Kind                                            | Cap                                                          | Forbidden                                                                                         |
| ----------------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------- |
| **Filesystems**                                 | 255 bytes                                                    | Empty, `.`, `..`, `/`, any control character; and `,`, `\|`, `;`, `?`                             |
| **Files and folders**                           | 255 bytes, and 4096 bytes for the path                       | Empty, `.`, `..`, `/`, `*`, any control character (line break, tab, escape)                       |
| **Environments**                                | 255 bytes                                                    | Empty, `.`, `..`, `/`, any control character; and `+`, `,`, `&`, `\|`, `;`, `?`, `=`              |
| **Devices, onboarding keys, policies, roles**   | 255 bytes                                                    | Empty, any control character (line break, tab, escape)                                            |
| **Secret mappings, encryption keys, providers** | 255 bytes for mappings (providers and keys: the index limit) | Empty, any control character (line break, tab, escape)                                            |
| **Secrets**                                     | 1024 bytes                                                   | Empty, `=`, any control character, a leading `#`, `export `, or byte order mark (U+FEFF); and `:` |

A secret name can have a `/`. A [secret directory](../delivery/mounts.md#secret-directory-mounts) and a [Kubernetes Secret](../delivery/mounts.md#kubernetes-secret-mounts) then write the secret with a modified name (`/` becomes `_`). A Kubernetes Secret also writes `_` for each other character that a secret key cannot contain. An env file keeps each secret name as it comes in.

## Client libraries

### Rust

The **Rust** client is published as the crate [`cicada_client`](https://crates.io/crates/cicada_client).

```rust
use cicada_client::{CicadaClient, api::read::GetNode, entities::ClientType};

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

The **TypeScript** client is published as the NPM package [`cicada_client`](https://www.npmjs.com/package/cicada_client).

```ts
import { CicadaClient } from "cicada_client";

const cicada = CicadaClient("https://cicada.example.com", {
  type: "signing-key",
  // Also signs with the post-quantum key if WebCrypto has ML-DSA-65
  // (for example Node 24.7+ with OpenSSL 3.5+, or Deno 2.9).
  params: { privateKey: process.env.CICADA_SIGNING_KEY },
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

The status codes follow this convention:

| Status                     | Meaning                                                                                                                                                                                                                                                                            |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `400 Bad Request`          | Something about the request is wrong. Examples are an invalid [name](#name-rules), a number outside its range, a reference to a resource that does not exist, or a write that breaks one of the database's own consistency rules (named in the error).                             |
| `401 Unauthorized`         | The credentials do not authenticate, or a signed request is refused. An unknown device key is a `401` too.                                                                                                                                                                         |
| `403 Forbidden`            | The credentials authenticate but lack the privilege, or the request comes from outside a [source IP whitelist](../access-control/index.md#source-ip-whitelists). A password login from outside is the exception, with a `401`.                                                     |
| `404 Not Found`            | The addressed resource does not exist. For the kinds whose reads hide archived records (filesystems and the files on them, environments), it may be archived.                                                                                                                      |
| `409 Conflict`             | A conflict with the current state. Examples are a name or public key already taken, the last enabled admin, an encryption key that is archived or awaits initialization, or a write that lost a race with a concurrent change. Its transaction rolled back, so it can be retried.  |
| `422 Unprocessable Entity` | The body does not match any request or is otherwise malformed. Examples are a request type that does not exist, a field of the wrong type, or a required field missing. A body that is not JSON at all is a `400`.                                                                 |
| `429 Too Many Requests`    | Too many failed authentication attempts from the client IP, meaning more than [`auth_rate_limit_max_attempts`](../setup/advanced.mdx#rate-limiting) have been made within `auth_rate_limit_window_seconds`.                                                                        |
| `503 Service Unavailable`  | An encryption key needed to complete the request fails to load. Its KMS or provider cannot be reached or fails to authenticate. The error says why. Retry once it is back.                                                                                                         |
| `508 Loop Detected`        | A read along [Cicada providers](../environments.md#cicada-secrets) loops (`A -> B -> C -> A`), or hops more than 8 times. Its id is in the request's `x-cicada-via` header, which track the Cicada ids as requests pass through them, plus track the hop count in `x-cicada-hops`. |
