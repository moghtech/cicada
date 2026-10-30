# API

Cicada exposes an RPC-like HTTP API for external integrations. Every request is a JSON `POST` to `/read` or `/write`, with the request type in the body or in the URL.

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

A **signing key** is an Ed25519 key pair a user authenticates requests with, the way devices do. Core stores only the public key, which verifies the key's signatures and can make none. Each request is signed with the private key, which is never sent. Like an API key, a signing key carries the full permissions of its user. It can be disabled, expire, and be restricted to source IPs.

|                                             | API key                                                                                                                                       | Signing key                                                                                                          |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| What travels                                | The key and its secret, on every request                                                                                                      | A signature over the one request. The private key stays on the client                                                |
| A captured request                          | Reusable until the key is disabled                                                                                                            | Good for nothing but itself. Core refuses a replay, another host, and an altered body                                |
| Who can create one                          | Its owner, from a session with a [recent login](../setup/authentication.mdx#sessions)                                                         | The same, and never an API key or signing key (`403`)                                                                |
| Works on                                    | `/read`, `/write`, `/user`, `/auth/manage` (what a key may do there), and the [Vault API](./vault-api.md) as `key:secret` or an AppRole login | `/read`, `/write`, `/user`, `/auth/manage` (the same requests). Not the Vault API, whose clients send a token        |
| Mints [API tokens](#short-lived-api-tokens) | Yes                                                                                                                                           | No                                                                                                                   |
| Clients                                     | `curl`, the TypeScript client (which does not sign requests), the [Terraform provider](./terraform.md)                                        | `curl` + OpenSSL, the Rust client, the Terraform provider, another Core's [Cicada providers](../providers.md#cicada) |

### Creating a signing key

Create one on your profile page (**Signing Keys**), or with the auth API's `CreateSigningKey` from a login session with a [recent login](../setup/authentication.mdx#sessions).

```bash
curl https://cicada.example.com/auth/manage/CreateSigningKey \
  --header "Content-Type: application/json" \
  --header "Authorization: Bearer $CICADA_JWT" \
  --data '{ "name": "terraform", "expires": 0, "cidr_whitelist": [] }'
# => { "private_key": "MC4CAQAwBQYDK2VwBCIEI..." }
```

Without a `public_key`, Core generates the pair and returns the private key (PKCS#8, base64) exactly once. To keep the private key off the network entirely, generate the pair yourself and send only its public key, as PEM or base64 SPKI. The response's `private_key` is then `null`.

```bash
openssl genpkey -algorithm ed25519 -out cicada.key  # the private key, which stays here
openssl pkey -in cicada.key -pubout                 # the public key to send
```

The profile page offers both. Once the key is created, it shows a snippet with the key for the Terraform provider, as environment variables or a provider block.

- Only you create your own keys, from a session with a recent login. An API key or signing key cannot create one (`403`), so a leaked key cannot mint its replacement. Neither can a [workload identity](../setup/authentication.mdx#trusted-issuers) user.
- `expires` is a unix timestamp in milliseconds, and `0` (the default) never expires. The profile page offers 90 days by default. `cidr_whitelist` restricts the key on top of your own [whitelist](../access-control/index.md#source-ip-whitelists).
- A new install can create its first signing key from the config, together with the [init admin](../setup/index.mdx#first-login). `CICADA_INIT_ADMIN_SIGNING_KEY` accepts the public key, and the automation holding the private key has a credential before anyone logs in.
- Creating, updating, and deleting a key are recorded in the [audit logs](../audit-logs.md), targeting the key.

### Signed requests

A request signed with a signing key carries these headers, each given once, in one form. The first five are what the signature rests on.

| Header             | Value                                                                                                                                                                                 | In the signature |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- |
| `X-API-PUBLIC-KEY` | The signing key's public key, base64 SPKI DER, as `ListSigningKeys` returns it                                                                                                        | Verifies it      |
| `X-API-HOST`       | The host the request is signed for, the `{host}` line of the message below                                                                                                            | Signed           |
| `X-API-TIMESTAMP`  | The time of signing, in unix milliseconds, as plain digits                                                                                                                            | Signed           |
| `X-API-NONCE`      | A random value, new for every request: 16 to 64 characters of `A-Z`, `a-z`, `0-9`, `-`, and `_`. The Rust client and the Terraform provider send 16 random bytes as 32 hex characters | Signed           |
| `X-API-SIGNATURE`  | The Ed25519 signature of the message below, made with the private key: 64 bytes, in standard padded base64                                                                            | Is the signature |
| `X-API-TYPE`       | `User`, or left out                                                                                                                                                                   | No (see below)   |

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

| Line                     | Value                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `{host}`                 | The host of the Core address the client is configured with (the value of `X-API-HOST`). It is `host[:port]` in lowercase, without the port when it is the scheme's default. `https://Cicada.Example.com/` signs as `cicada.example.com`, `http://10.0.0.5:9220` as `10.0.0.5:9220`. IPv4 is four decimal numbers, IPv6 in brackets and in its shortest form (`[::1]:9220`), and a name outside ASCII in punycode (`xn--`) |
| `{METHOD}`               | The method as it is sent (`POST`)                                                                                                                                                                                                                                                                                                                                                                                         |
| `{path_and_query}`       | The path Core receives (`/read/GetVersion`, `/auth/manage/CreateTrustedIssuer`), with its query                                                                                                                                                                                                                                                                                                                           |
| `{timestamp}`, `{nonce}` | The values of their headers                                                                                                                                                                                                                                                                                                                                                                                               |
| `{sha256(body)}`         | The lowercase hex SHA-256 of the exact body bytes sent. For a request without a body (a `GET`, the websocket upgrade `GET /ws` included) it is the hash of empty input                                                                                                                                                                                                                                                    |

Core accepts the request only when `{host}` is the host of its `host` or of one of its `extra_hosts`. See [Signed request hosts](../setup/advanced.mdx#signed-request-hosts). It goes by the host the client signed, never by where the request arrived (its `Host` header). The Rust client and the Terraform provider sign the path relative to their configured address. Behind a proxy serving Core under a path prefix, which the proxy must strip, give them the address with the prefix.

Core verifies the signature with the public key the request names, and with nothing else. It then looks that key up among its credentials. A client needs no key of Core's to sign, and no key Core holds can make a signature for a client.

Core checks a signed request in this order.

1. **The headers**, as soon as they arrive, before the body is read. The timestamp must be within the tolerance, the host one Core is configured with, and each header present once in its form. A refusal here is a `401` which says what is refused, and does not count against the [rate limit](#error-responses).
2. **The body and the signature.** Core reads at most 2 MiB of the body (`413` otherwise), and verifies the signature over it. `401 Invalid client credentials` when it does not verify.
3. **That the signature is new.** A signature Core has already seen is a `401`. Every request, a retry included, must be signed anew, with a nonce of its own.
4. **The key.** An unknown, disabled, or expired signing key is a `401`. A request from outside the key's or its user's [source IP whitelist](../access-control/index.md#source-ip-whitelists) is a `403`.

With `curl` and OpenSSL 3, for a key file made as [above](#creating-a-signing-key):

```bash
address=https://cicada.example.com
host=cicada.example.com  # the host of the address, as it is signed
path=/read
body='{"type":"GetVersion","params":{}}'

public_key=$(openssl pkey -in cicada.key -pubout -outform DER | openssl base64 -A)
body_sha256=$(printf '%s' "$body" | openssl dgst -sha256 -r | cut -d' ' -f1)
# Sign right before sending: Core only accepts the timestamp for about a second.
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
// The key types cicada_client accepts.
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

The Terraform provider accepts the private key as [`signing_key`](./terraform.md#signing-keys).

### Managing signing keys

You manage your own keys with the rules of API keys. The profile page's inline edits (rename, enable, source IPs) are `UpdateSigningKey`, and `DeleteSigningKey` on `/auth/manage` deletes one of your own keys by its public key, with no recent login needed. A client holding [`user:credential`](../access-control/roles-and-capabilities.md#users) also manages the keys of users without admin in its [managed groups](../access-control/index.md#identity-scope), and admins manage every key. Only an admin manages another admin's key. The public key never changes, so replace a key by creating another. See [Managing keys](../access-control/index.md#managing-keys).

## Pagination, search, and sorting

`List*` requests accept `limit`, `page`, and `terms`. `limit` is the items per page, default `30`, and an explicit `0` disables pagination. `page` is zero-indexed. `terms` is a server-side search returning only entries whose name contains every term as a case-insensitive substring. It accepts at most 10 terms of at most 256 characters each, and a `400` otherwise. Responses are bare arrays with no total. A listing without `limit` returns only its first 30 entries, so pass `limit: 0` for everything, or page until a page comes back short.

```bash
curl https://cicada.example.com/read/ListSecrets \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "terms": ["db"], "sort_by": "UpdatedAt", "limit": 50, "page": 0 }'
```

Most listings also accept `sort_by`, one of the resource's sortable columns, and `sort_desc`. Sorting happens server-side **before** paging, so page 2 really is the next slice of the same ordering. The UI tables' column headers drive these same params. Omitting `sort_by` keeps each listing's default order. Omitting `sort_desc` uses the column's natural direction, and passing it forces descending or ascending. Each listing's columns, its default order, and its filters (by group, by provider) are in the [reference](#openapi-docs).

- `ListLogs` is the exception. It answers at most 1000 entries per request, since the audit trail grows without bound. `limit: 0` and any larger limit page by 1000, so page through the rest.
- A filter runs in the query, before paging. An empty list means no filter. A group filter accepts at most 100 groups of at most 256 characters each, and a `400` otherwise.
- The policies applying to a user are those of its groups and of `*`. Filter `ListPolicies` with `[...groups, "*"]`. A device's are those of its groups alone.
- `ListGroups` and the `ListArchived*` listings accept `terms` / `limit` / `page` but have a fixed order. `ListArchive`, `ListRoles`, and `ListCapabilities` accept no parameters and return every entry.

## Batch requests

Every kind with a multi-select in the UI has a `BatchDelete*` write accepting `ids`. For the kinds with an [archive](../checkpoints.md#archive) (filesystems, files, environments, secrets, providers, and encryption keys) it archives active ids and purges archived ones, paired with a `BatchRestore*`. The other kinds are deleted outright.

- **Restores are all or nothing.** A `BatchRestore*` applies its ids in order, in one transaction. Any failure rolls back the whole batch, such as an id that is not archived, or an item whose encryption key is archived.
- **Deletes are decided per id.** Active ids are archived, which requires the `:delete` capability on each. Already archived ids are deleted permanently, which requires the `:purge` capability alone. A batch delete is refused with `403` when the caller holds neither anywhere. It then leaves out the ids it lacks the needed one on.
- **Permissions follow the single requests.** A batch needing a capability the caller holds nowhere is refused with `403`. Otherwise the batch silently drops the ids the caller lacks permission for, rather than failing. Check the response for what happened. The dropped ids include the [delegation](../access-control/index.md#delegation) refusals, such as a policy outside the caller's [policy scope](../access-control/index.md#identity-scope) or a restore the [naming rule](../access-control/index.md#naming) refuses.
- **Some batches are all or nothing instead.** `BatchDeleteRoles` deletes in one transaction, and a built-in role (`400`) or a role a policy still grants (`409`) refuses the whole batch. `BatchDeleteEncryptionKeys` refuses the whole batch with `403` for the app key without an admin, or for a key holding the `kms` flag without `encryption_key:custody` on it.
- Each affected resource gets its own [audit log](../audit-logs.md) record.

## Name rules

Names that end up in a filesystem path or an env file are checked on write. A name that cannot be delivered is refused at the source rather than breaking a mount later. All are trimmed first, so surrounding whitespace is never stored. Each has a length cap counted in bytes after trimming, and a longer name is a `400`.

| Kind                                            | Cap                                                          | Forbidden                                                                               | Why                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ----------------------------------------------- | ------------------------------------------------------------ | --------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Filesystems**                                 | 255 bytes                                                    | Empty, `.`, `..`, `/`, a NUL byte; and `,`, `\|`, `;`, `?`, a line break                | Periphery mounts at `<default_mount_root>/<name>`, so the name must be a single path component. The separators split [mount specs](../mounts.md), their parameters and hook selectors, and start the query of a `cicada://` path                                                                                                                                                                                        |
| **Files and folders**                           | 255 bytes                                                    | Empty, `.`, `..`, `/`, `*`, a NUL byte (the separators stay legal)                      | The name becomes a file or directory under the mount. `*` is the trailing "everything below" of a policy's [path entry](../access-control/index.md#filesystem-path-entries), so no node may be one                                                                                                                                                                                                                      |
| **Environments**                                | 255 bytes                                                    | Empty, `.`, `..`, `/`, a NUL byte; and `+`, `,`, `&`, `\|`, `;`, `?`, `=`, a line break | The name is one segment of the environment's [path](../environments.md#environments). The path addresses it in mount specs (where it becomes a directory), over the [Vault API](./vault-api.md) and in interpolation requests. The separators split the environment lists in mount specs (`env=app/prod+shared`), the specs themselves, `CICADA_ENVIRONMENTS`, and `cicada://…?env=` paths, none of which has an escape |
| **Devices, onboarding keys, policies, roles**   | 255 bytes                                                    | Empty, a control character (line break, tab, escape)                                    | The name only labels the record in lists, [audit logs](../audit-logs.md) and Core's log lines, so any printable character goes. `web` and `web ` are one name. A control character would forge log lines. This covers the name a Periphery onboards under (`CICADA_DEVICE_NAME`)                                                                                                                                        |
| **Secret mappings, encryption keys, providers** | 255 bytes for mappings (providers and keys: the index limit) | Empty, a control character (line break, tab, escape)                                    | Labels like the row above. Errors and Core's log lines name these records by them                                                                                                                                                                                                                                                                                                                                       |
| **Secrets**                                     | 1024 bytes                                                   | Empty, `=`, CR, LF, a leading `#`, `export `, or byte order mark (U+FEFF); and `:`      | The name must be representable in a `.env` file. Every [template](../templates.md#missing-secrets) reference reads `:` as the start of its missing value behaviour (`[[NAME:-default]]`), so such a secret could never be interpolated. The cap leaves room for Vault style paths (`db/password`)                                                                                                                       |

255 bytes is a file name's limit on most filesystems, since each of those names becomes one path component.

- Usernames are not trimmed. They are 1 to 100 ASCII letters, digits, `.`, `_`, `@`, or `-`, the [sign-up rule](../setup/authentication.mdx#local-login). Anything else is a `400`.
- A filesystem name may hold `=` or a bare `*`, but a [hook](../mounts.md#change-hooks) then selects it by its mountpoint.
- Git-synced filesystems are unaffected. Their files keep the names they have in the repository.
- Environment names are unique among siblings, not globally.
- A custom role cannot take a built-in role's name (`400`), since policies grant built-in roles by name.
- `/` stays legal in secret names, for Vault-style folded names. A [secret directory mount](../mounts.md#secret-directory-mounts) writes those with the `/` as `_`.

## Permissions

Every request needs a [capability](../access-control/roles-and-capabilities.md#capabilities) on its target. Policies grant capabilities, and admins hold every one. The [reference](#openapi-docs) names each request's requirement. The rules below cut across requests. See [Access Control](../access-control/index.md) for the model.

- **Devices** hold the `secret:` and `file:` capabilities and `filesystem:list` alone. Every other request answers a device with `403`. An onboarding key only creates its device, and a recovery key only recovers its device.
- **Four reads need no capability**: `GetVersion`, `GetCoreInfo`, `ListCapabilities`, and `GetMyAccess`, which returns every capability the caller holds and where. The [base policy](../access-control/index.md#the-base-policy) grants every user the `base` role for search, the dashboard, and the archive overview.
- **Admin-only** requests and fields answer everyone else with `403`, whatever their capabilities. These are listed under [Admin-only capabilities](../access-control/index.md#admin-only-capabilities).
- **A request setting several fields requires the capability of each.** Renames and moves have their own `:rename` and `:move` capabilities, and a name or a parent sent unchanged is no rename or move. See [Naming](../access-control/index.md#naming).
- **The first delete archives**, with the `:delete` capability. The permanent delete requires the `:purge` capability alone. See [Archive](../checkpoints.md#archive).
- **Out-of-scope targets are `403`, not `404`.** A client granted specific environments, filesystems, or keys gets `403` for one outside its grants, whether or not it exists, so it cannot probe for names. A client granted every one of them gets the `404` of a missing one.

## Plain endpoints

Core answers two unauthenticated `GET`s. There is no dedicated health route, since `/version` is the cheapest liveness probe. Load balancers speaking Vault can use `/vault/v1/sys/health`.

| Route          | Returns                                                                                                     | As a read                                                |
| -------------- | ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| `GET /version` | The Core version string                                                                                     | `GetVersion`                                             |
| `GET /id`      | Core's id, which only tells one Core from another. It is derived from its database, so it survives restarts | `GetCoreInfo`, which also returns the deployment `title` |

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

To act as a user, build it with `CicadaClient::signing_key(address, &private_key)` and a [signing key](#signed-requests) instead. Either way the private key is an Ed25519 key. `build()` makes no request to Core, and is synchronous in the async and the blocking client alike.

The crate has two clients with the same methods, each behind its own feature. The features are additive, so one build can use both.

| Feature           | Client                              | Requests                                                                                |
| ----------------- | ----------------------------------- | --------------------------------------------------------------------------------------- |
| `async` (default) | `cicada_client::CicadaClient`       | `async fn`s                                                                             |
| `sync`            | `cicada_client::sync::CicadaClient` | Blocking `fn`s, for code off an async runtime (or inside `tokio::task::spawn_blocking`) |

The **TypeScript** client is [`cicada_client`](https://www.npmjs.com/package/cicada_client) on NPM, fully typed from the same source. It authenticates with a JWT or an API key pair, and does not sign requests.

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
