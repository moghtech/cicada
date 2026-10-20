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

## Authentication {#authentication}

Every request carries one credential.

| Credential                             | Headers                                                                                                                   | Who uses it                                                              | Notes                                                                                                                                                                                              |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **API key pair**                       | `X-Api-Key` / `X-Api-Secret`                                                                                              | Scripts, the TypeScript client, the Terraform provider                   | Created from your user profile, optionally with an expiry. Carries the full permissions of its user. Exchange it for a [short-lived token](#short-lived-api-tokens) so the pair travels only once. |
| **Session JWT**                        | `Authorization`, bare or after the `Bearer` scheme (matched in any case)                                                  | The UI, the TypeScript client                                            | A login session. The only credential for the account requests under [`/auth/manage`](#auth-and-auth-manage).                                                                                       |
| **API token**                          | `X-API-TOKEN`, or `Authorization` as a bearer                                                                             | Anything that would otherwise hold an API key                            | Minted by `CreateApiToken`. 1 hour by default, 24 hours at most, revocable, and it cannot mint further tokens.                                                                                     |
| **Signing key**                        | `X-API-PUBLIC-KEY`, `X-API-HOST`, `X-API-TIMESTAMP`, `X-API-NONCE`, `X-API-SIGNATURE`, with `X-API-TYPE: User` or no type | The Rust client, the Terraform provider, another Core's Cicada providers | An Ed25519 key pair a user signs with. The private key never leaves the client. See [Signing keys](#signing-keys).                                                                                 |
| **Device, onboarding or recovery key** | The same signature headers with `X-API-TYPE: Device`, `OnboardingKey` or `RecoveryKey`                                    | The Periphery agent, the Rust client's `ClientType`                      | The key pairs devices own. A recovery key signs `RecoverDevice` and nothing else.                                                                                                                  |

Signed requests share four properties, detailed under [Signed requests](#signed-requests).

- The signature covers the host of the Core address the client uses, the method, path and query, a unix-millisecond timestamp, a nonce and the SHA-256 of the exact body bytes. The timestamp must be within `signed_request_timestamp_tolerance_ms` of Core's clock, a second by default, so keep clocks synchronized. Core verifies the signature with the signer's public key alone.
- A captured request can therefore not be altered, used at another Core or replayed. Core refuses a signature it has already seen and a timestamp that has aged out. Any failed check is a `401`.
- Core reads at most 2 MiB of a signed request's body to check it, and answers a larger one with `413`.
- The signature format stays stable across releases. Core, Periphery and applications embedding the [loader](../application-loader.md) [upgrade independently](../setup/connect-devices.mdx#upgrading-core-and-devices).

Periphery tunnels its read/write traffic over a websocket at `/ws`, with the upgrade request signed the same way. The websocket also carries Core's pushed change notifications. The signed HTTP form stays valid for device clients.

<details>
<summary>Mixed credentials and the websocket's message limits</summary>

- A request carrying `Authorization`, `X-Api-Key` or `X-Api-Token` is authenticated by it. Any signature headers it also carries are not checked.
- A websocket message is capped at 64 MiB both ways. A tunneled request whose response would exceed it (a very large file, once JSON encoded) is answered with `413` instead. The one request fails rather than the whole connection, and the content stays readable over HTTP.
- A tunneled request which doesn't parse is answered `422`, as the HTTP routes answer it.

</details>

## `/auth` and `/auth/manage` {#auth-and-auth-manage}

Account self-service lives under **`/auth`** rather than the RPC surface. That covers password changes, two-factor enrolment, linking OAuth providers, and creating and deleting your own API keys and signing keys. `/auth/manage` is built for **login sessions** (JWTs).

| Surface                                                                                                                                          | Credentials accepted                                                         | Used for                                                                                                                          |
| ------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `/auth/manage` account requests: passwords, usernames, 2FA, `CreateApiKey`, `CreateSigningKey`, linked logins                                    | A session with a [recent login](../setup/authentication.mdx#sessions) only   | Changing how the caller can log in                                                                                                |
| `/auth/manage/{Create,Update,Delete}ExternalLoginProvider` and `...TrustedIssuer`                                                                | A session with a recent login, or a **super admin's** API key or signing key | Managing [login providers and trusted issuers](#login-providers-and-trusted-issuers), what the Terraform provider and scripts use |
| `/auth/manage/GetUserId`, `DeleteApiKey`, `DeleteSigningKey`, and the `ListExternalLoginProviders` / `ListTrustedIssuers` listings (super admin) | A session, an API key or a signing key, with no recent login needed          | The caller's id, deleting one of your own keys, reading the stored providers and issuers                                          |

An API key or signing key is refused with `403` on everything that changes how its user can log in. It has no login to be recent, whatever `reauthentication_window_seconds` is set to. On the RPC surface, the writes granting lasting access ask a session for the same recent login, and pass an API key, its tokens or a signing key. These writes are an admin user, onboarding / recovery / device keys, enabling a user or key again, widening a whitelist, and granting admin. See [Recent login](../setup/authentication.mdx#recent-login). Administrators manage keys through the RPC surface instead, with `UpdateApiKey` / `BatchDeleteApiKeys` and `UpdateSigningKey` / `BatchDeleteSigningKeys`. See [API keys and signing keys](#api-keys-and-signing-keys).

<details>
<summary>Device keys, API tokens and disabled users on /auth/manage</summary>

A device, onboarding or recovery key's signature is refused with `403` on `/auth/manage` at all. An API token (read there as a malformed JWT) gets `401`. A disabled user's credentials get `403` _User is not enabled_, not counted against the IP's login attempts, since the credential itself is valid.

</details>

## `/supporter` {#supporter}

The Mogh supporter key shows a supporter badge in the UI. It has a small API of its own under `/supporter`. It is authenticated like `/auth/manage`, with a session, an API key or a signing key of an enabled user. It takes the request type in the body or the URL, as `/read` and `/write` do. The Terraform provider's `cicada_supporter_key` and `cicada_supporter_branding` use it, see [Terraform](./terraform.md#supporter-badge).

| Request                                                                             | Who          | Does                                                                                                                                                                                                                                  |
| ----------------------------------------------------------------------------------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/supporter/read`: `GetSupporterKey`, `GetSupporterBranding`                        | Every user   | The key in use, served only when it verifies, and its branding. This is what the badge shows                                                                                                                                          |
| `/supporter/read`: `GetSupporterKeyInfo`                                            | Super admins | The key in use, and why it does not verify when it does not                                                                                                                                                                           |
| `/supporter/write`: `SetSupporterKey`, `DeleteSupporterKey`, `SetSupporterBranding` | Super admins | Sets or removes the key, an [app secret](../encryption.md#app-secrets) sealed under the app key. Sets its branding (an icon, its size, and whether it takes the home button's place), stored unencrypted since every browser reads it |

## Short-lived API tokens

An API key is durable, so a leak is permanent until the key is disabled. `CreateApiToken` exchanges the pair for a **short-lived token**. The key travels only to this one request, and everything else presents an expiring, revocable credential.

```bash
curl -X POST https://cicada.example.com/write/CreateApiToken \
  --header "Content-Type: application/json" \
  --header "X-API-KEY: your_api_key" \
  --header "X-API-SECRET: your_api_secret" \
  --data '{ "ttl_seconds": 3600, "name": "ci" }'
# => { "token": "T_.._T", "expires": ..., "max_expires": ..., "renewable": true }
```

The token is returned exactly once, and only its hash is stored. It rides in the **`X-API-TOKEN`** header, or as an `Authorization` bearer (the scheme in any case), anywhere the API accepts credentials. `ttl_seconds` defaults to **1 hour**, clamped between 60 seconds and **24 hours**. `name` is an optional label for the listing. Minting requires the API key credentials themselves. Any other authentication is refused, including a token, which must not mint further tokens.

Three requests act on the token they authenticate with (`X-API-TOKEN`).

| Request                 | Does                                                                     | Notes                                                                                                                                               |
| ----------------------- | ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/read/GetApiTokenInfo` | Returns the token's `expires`, `max_expires` and remaining `ttl_seconds` |                                                                                                                                                     |
| `/write/RenewApiToken`  | Extends the token by `increment_seconds` from now                        | Default 1 hour, never past `max_expires`, the **24 hour hard cap** set at mint time. For longer, re-authenticate with the API key for a fresh token |
| `/write/RevokeApiToken` | Makes the token stop authenticating immediately                          | With an `id` from `ListApiTokens`, revokes that token from any credential of the owning user instead                                                |

Tokens are also manageable without presenting them. `ListApiTokens` lists the live tokens minted from the calling user's API keys. `RevokeApiToken` with an `id` from that listing cuts off a token you no longer hold. The profile page's **API Tokens** list does both for your own tokens.

```bash
# The live tokens of one of your API keys whose label contains "ci"
curl https://cicada.example.com/read/ListApiTokens \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "api_key": "apikey_...", "terms": ["ci"], "sort_by": "ExpiresAt" }'
# => [ { "id": "apitoken_...", "api_key": "apikey_...", "api_key_name": "...", "name": "ci",
#        "expires_at": "...", "max_expires_at": "...", "created_at": "...", "updated_at": "..." } ]

# Revoke one by id, from any credential of the owning user
curl https://cicada.example.com/write/RevokeApiToken \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "id": "apitoken_..." }'
```

The listing never holds the token strings themselves, which are returned exactly once at mint time. It takes an `api_key` filter (by id, one of your keys), `terms` matching the mint-time `name` label, and the usual [pagination and sorting](#pagination-search-and-sorting). Expired tokens no longer authenticate and are purged lazily, so they never appear in it.

Revocation is immediate and server-side. Every token-authenticated request re-checks the parent key and user. Disabling either, or changing either's [source IP whitelist](../access-control.md#source-ip-whitelists), cuts its tokens off at once. Minting is refused from outside the whitelists. The [Vault compatible API](./vault-api.md)'s AppRole login mints these same tokens under Vault's lease model.

Both typed clients cover the flow. Rust has `create_api_token` / `api_token_info` / `renew_api_token` / `revoke_api_token`. TypeScript has `createToken` / `tokenInfo` / `renewToken` / `revokeToken`, and `createToken` needs api-key credentials.

<details>
<summary>The label rule and failed tokens under the rate limit</summary>

- The `name` label follows the API key name rule: at most 200 characters, no control characters.
- A token that does not authenticate (unknown, expired or revoked) counts against the client's [auth rate limit](../setup/authentication.mdx#rate-limiting) like a wrong API key. A client over the limit is refused with `429` whatever it presents.

</details>

## Signing keys

A **signing key** is an Ed25519 key pair a user authenticates requests with, the way devices do. Core stores only the public key, which verifies the key's signatures and can make none. Each request is signed with the private key, which is never sent. Like an API key, a signing key carries the full permissions of its user. It can be disabled, expire and be restricted to source IPs.

|                                             | API key                                                                                                                                       | Signing key                                                                                                                                 |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| What travels                                | The key and its secret, on every request                                                                                                      | A signature over the one request. The private key stays on the client                                                                       |
| A captured request                          | Reusable until the key is disabled                                                                                                            | Good for nothing but itself. Core refuses a replay, another host and an altered body                                                        |
| Who can create one                          | Its owner, from a session with a [recent login](../setup/authentication.mdx#sessions)                                                         | The same, and never an API key or signing key (`403`)                                                                                       |
| Works on                                    | `/read`, `/write`, `/user`, `/auth/manage` (what a key may do there), and the [Vault API](./vault-api.md) as `key:secret` or an AppRole login | `/read`, `/write`, `/user`, `/auth/manage` (the same requests). Not the Vault API, whose clients send a token                               |
| Mints [API tokens](#short-lived-api-tokens) | Yes                                                                                                                                           | No                                                                                                                                          |
| Clients                                     | `curl`, the TypeScript client (which does not sign requests), the [Terraform provider](./terraform.md)                                        | `curl` + OpenSSL, the Rust client, the Terraform provider, another Core's [Cicada providers](../access-control.md#remote-cicada-identities) |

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

| Field            | Rule                                                                                                                                                                                                                                             |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `name`           | Not empty, at most 200 characters, unique among your signing keys (`409` otherwise)                                                                                                                                                              |
| `expires`        | A unix timestamp in milliseconds. `0`, the default, never expires. The profile page offers 90 days by default, plus 180 days, 1 year, or never                                                                                                   |
| `cidr_whitelist` | The source IPs requests signed with the key are accepted from, on top of your own [whitelist](../access-control.md#source-ip-whitelists)                                                                                                         |
| `public_key`     | Optional. Your own Ed25519 public key, PEM or base64 SPKI. Omit it to have Core generate the pair                                                                                                                                                |
| Who              | Yourself only, from a session with a recent login. An API key or signing key cannot create one (`403`), so a leaked key cannot mint its replacement. Neither can a [workload identity](../setup/authentication.mdx#trusted-issuers) user (`403`) |

Creating, updating and deleting a key are recorded in the [audit logs](../audit-logs.md), targeting the key.

<details>
<summary>Refused public keys and the stored form</summary>

- A value that is not an Ed25519 public key is a `400`. This includes a low order point, a non-canonical encoding, and a key of another algorithm. An X25519 key gets `Invalid public key: signing keys are Ed25519 keys`.
- A public key already held by any credential is a `409`, which does not say whose. That covers a signing key (yours or anyone's), a device, an onboarding key or a recovery key. Requests are recognized by their public key alone, so each public key belongs to exactly one credential.
- Core stores the public key in its canonical base64 SPKI form (60 characters, starting `MCowBQYDK2VwAyEA`), which is what `ListSigningKeys` returns.

</details>

### Signed requests

A request signed with a signing key carries these headers, each given once, in one form. The first five are what the signature rests on.

| Header             | Value                                                                                                                                                                                | In the signature |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------- |
| `X-API-PUBLIC-KEY` | The signing key's public key, base64 SPKI DER, as `ListSigningKeys` returns it                                                                                                       | Verifies it      |
| `X-API-HOST`       | The host the request is signed for, the `{host}` line of the message below                                                                                                           | Signed           |
| `X-API-TIMESTAMP`  | The time of signing, in unix milliseconds, as plain digits                                                                                                                           | Signed           |
| `X-API-NONCE`      | A random value, new for every request: 16 to 64 characters of `A-Z`, `a-z`, `0-9`, `-` and `_`. The Rust client and the Terraform provider send 16 random bytes as 32 hex characters | Signed           |
| `X-API-SIGNATURE`  | The Ed25519 signature of the message below, made with the private key: 64 bytes, in standard padded base64                                                                           | Is the signature |
| `X-API-TYPE`       | `User`, or left out                                                                                                                                                                  | No (see below)   |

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
4. **The key.** An unknown, disabled or expired signing key is a `401`. A request from outside the key's or its user's [source IP whitelist](../access-control.md#source-ip-whitelists) is a `403`.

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

<details>
<summary>Exact timings, limits, error texts and a test vector</summary>

- **Timestamp.** It must be within `signed_request_timestamp_tolerance_ms` of Core's clock, a second by default. See [Signed request timestamps](../setup/advanced.mdx#signed-request-timestamps). Otherwise the error starts `Signed at a time too far from the clock of this server`. The Rust client and the Terraform provider then sign the request anew and send it once more, since the first may only have been slow to connect.
- **Host.** Otherwise the error starts `Signed for a host this server is not configured as: '<host>'`. The address belongs in Core's [`extra_hosts`](../setup/advanced.mdx#signed-request-hosts), and no other key would get through.
- **Header form.** An Ed25519 public key in base64 SPKI, a nonce as above, a signature of 64 bytes, each header there once.
- **Body deadline.** The body has until 30 seconds past the timestamp's window to arrive, meaning the tolerance plus 30 seconds after the timestamp. That is enough for 2 MiB at about 70 KB/s. A body still arriving then is refused with `408`.
- **Replay memory.** Core remembers each signature that verified for as long as a request carrying it could still complete (the tolerance plus 30 seconds after its timestamp). It refuses it a second time with `401`, however slowly the repeat sends its body. The memory is held by the Core process (one Core serves a database, see [Database](../setup/advanced.mdx#database)) and does not survive a restart. A replay sent right after one is not recognized, so TLS stays the protection against capturing requests in the first place.
- **Disabled users.** A disabled user's key is a `403` _User is not enabled_, not counted against the IP's login attempts. The exception is `/user`, which lets a disabled user read their own account, as the other credentials do. Deleting a user deletes their signing keys.
- **`X-API-TYPE`.** Not covered by the signature. It only tells Core which kind of credential to look the public key up in. A public key belongs to one credential of any kind, so a request relabeled with another type finds nothing (`401`). An unknown type is a `401` too.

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

</details>

### Managing signing keys

You manage your own keys, and admins manage anyone's, with the rules of [API keys](#api-keys-and-signing-keys). The public key never changes, so replace a key by creating another.

| Request                  | Surface        | Does                                                                                                                                                                           |
| ------------------------ | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ListSigningKeys`        | `/read`        | Lists your own signing keys, with the usual [pagination and sorting](#pagination-search-and-sorting)                                                                           |
| `UpdateSigningKey`       | `/write`       | Renames a key (`name`), disables or re-enables it (`enabled`), or changes its `cidr_whitelist`                                                                                 |
| `BatchDeleteSigningKeys` | `/write`       | Deletes by `ids`                                                                                                                                                               |
| `DeleteSigningKey`       | `/auth/manage` | Deletes one of your own keys by `public_key`, from a session, an API key or a signing key, with no recent login needed. `403` for another user's key, `404` for an unknown one |

A super admin's key can manage login providers and trusted issuers, so only a super admin may re-enable it, rename it or change its whitelist. Any admin may still disable it (`enabled: false` sent alone) or delete it. A non-admin touching someone else's key gets a `403` whether the key exists or not. A batch delete drops the keys the caller may not manage.

## Pagination, search, and sorting

`List*` requests accept `limit`, `page` and `terms`. `limit` is the items per page, default `30`, and an explicit `0` disables pagination. `page` is zero-indexed. `terms` is a server-side search returning only entries whose name contains every term as a case-insensitive substring. It takes at most 10 terms of at most 256 characters each, and a `400` otherwise. Responses are bare arrays with no total. A listing without `limit` returns only its first 30 entries, so pass `limit: 0` for everything, or page until a page comes back short.

- `ListLogs` is the exception. It answers at most 1000 entries per request, since the audit trail grows without bound. `limit: 0` and any larger limit page by 1000, so page through the rest.

Most also take `sort_by`, one of the resource's sortable columns, and `sort_desc`. Sorting happens server-side **before** paging, so page 2 really is the next slice of the same ordering. The UI tables' column headers drive these same params. Omitting `sort_by` keeps each listing's default order. Omitting `sort_desc` uses the column's natural direction, and passing it forces descending or ascending. Names, endpoints and paths sort ascending case-insensitively, timestamps newest first, and flags with `true` first. The exceptions are the provider and encryption key listings, whose default `CreatedAt` order is oldest first.

```bash
curl https://cicada.example.com/read/ListSecrets \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "terms": ["db"], "sort_by": "UpdatedAt", "limit": 50, "page": 0 }'
```

| Request                   | `sort_by` (default first)                                                                                                                                                                                       |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ListFilesystems`         | `Name`, `Repo` (source repository or remote filesystem, local filesystems last), `CreatedAt`, `UpdatedAt`                                                                                                       |
| `ListNodes`               | `Name`, `Kind`, `Size` (plaintext bytes, largest first), `CreatedAt`, `UpdatedAt`. Folders group before files under every sort. `Kind` controls the grouping, with its default descending putting folders first |
| `ListEnvironments`        | `Name`, `CreatedAt`, `UpdatedAt`                                                                                                                                                                                |
| `ListSecrets`             | `Name`, `Environment`, `CreatedAt`, `UpdatedAt`                                                                                                                                                                 |
| `ListSecretMappings`      | `Position` (interpolation precedence, grouped by environment, chain order within it), `Name`, `Mode`, `Path`, `UpdatedAt`                                                                                       |
| `ListCheckpoints`         | `CreatedAt` (newest first), `Name`, `Description`, `UpdatedAt`                                                                                                                                                  |
| `ListSecretProviders`     | `CreatedAt` (oldest first), `Name`, `Kind`, `Endpoint`, `UpdatedAt`                                                                                                                                             |
| `ListFilesystemProviders` | `CreatedAt` (oldest first), `Name`, `Kind`, `Endpoint`, `UpdatedAt`                                                                                                                                             |
| `ListKeyProviders`        | `CreatedAt` (oldest first), `Name`, `Kind`, `Endpoint`, `UpdatedAt`                                                                                                                                             |
| `ListEncryptionKeys`      | `CreatedAt` (oldest first), `Name`, `Kind`, `UpdatedAt`                                                                                                                                                         |
| `ListUsers`               | `Username`, `Enabled`, `Admin`, `SuperAdmin`, `CreatedAt`, `UpdatedAt`                                                                                                                                          |
| `ListDevices`             | `Name`, `Enabled`, `Connected` (live connections first, then by last seen, most recent first, never-connected last), `CreatedAt`, `UpdatedAt`                                                                   |
| `ListPolicies`            | `Name`, `Enabled`, `FilesystemWrite`, `SecretWrite`, `CreatedAt`, `UpdatedAt`                                                                                                                                   |
| `ListOnboardingKeys`      | `Name`, `ExpiresAt` (soonest first, never-expiring last), `CreatedAt`, `UpdatedAt`                                                                                                                              |
| `ListApiKeys`             | `Name`, `Key`, `Enabled`, `ExpiresAt` (soonest first, never-expiring last), `CreatedAt`, `UpdatedAt`                                                                                                            |
| `ListApiTokens`           | `CreatedAt` (newest first), `Name`, `ApiKey` (the parent key's name), `ExpiresAt` (soonest first), `UpdatedAt` (last renewal, most recent first)                                                                |
| `ListSigningKeys`         | `Name`, `PublicKey`, `Enabled`, `ExpiresAt` (soonest first, never-expiring last), `CreatedAt`, `UpdatedAt`                                                                                                      |
| `ListLogs`                | `CreatedAt` (most recent first), `Method`                                                                                                                                                                       |

`ListGroups` and the `ListArchived*` listings take `terms` / `limit` / `page` but have a fixed order. `ListArchive` takes no params at all. See [Archive](../checkpoints.md#the-archive-page).

## Batch requests

Every kind with a multi-select in the UI has a `BatchDelete*` write taking `ids`.

| Behavior                                                                | Requests                                                                                                                                                                                                                       |
| ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Delete outright                                                         | `BatchDeleteUsers`, `BatchDeleteDevices`, `BatchDeleteOnboardingKeys`, `BatchDeleteRecoveryKeys`, `BatchDeleteApiKeys`, `BatchDeleteSigningKeys`, `BatchDeletePolicies`, `BatchDeleteSecretMappings`, `BatchDeleteCheckpoints` |
| Archive active ids and purge archived ones, paired with `BatchRestore*` | `BatchDeleteFilesystems`, `BatchDeleteNodes`, `BatchDeleteEnvironments`, `BatchDeleteSecrets`, `BatchDeleteSecretProviders`, `BatchDeleteFilesystemProviders`, `BatchDeleteKeyProviders`, `BatchDeleteEncryptionKeys`          |

Semantics, ordering and permissions are in [Batch restore and delete](../checkpoints.md#batch-restore-and-delete). Each affected resource gets its own [audit log](../audit-logs.md) record.

## Name rules

Names that end up in a filesystem path or an env file are checked on write. A name that cannot be delivered is refused at the source rather than breaking a mount later. All are trimmed first, so surrounding whitespace is never stored. Each has a length cap counted in bytes after trimming, and a longer name is a `400`.

| Kind (requests)                                                                                                                                          | Cap                                                          | Forbidden                                                                               | Why                                                                                                                                                                                                                                                                                                                                                                                                                    |
| -------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ | --------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Filesystems** (`CreateFilesystem` / `UpdateFilesystem`)                                                                                                | 255 bytes                                                    | Empty, `.`, `..`, `/`, a NUL byte; and `,`, `\|`, `;`, `?`, a line break                | Periphery mounts at `<default_mount_root>/<name>`, so the name must be a single path component. The separators split [mount specs](../mounts.md), their parameters and hook selectors, and start the query of a `cicada://` path                                                                                                                                                                                       |
| **Nodes** (`CreateNode`, `UpdateNode`, `CopyNode`)                                                                                                       | 255 bytes                                                    | Empty, `.`, `..`, `/`, a NUL byte (the separators stay legal)                           | The name becomes a file or directory under the mount                                                                                                                                                                                                                                                                                                                                                                   |
| **Environments** (`CreateEnvironment` / `UpdateEnvironment`)                                                                                             | 255 bytes                                                    | Empty, `.`, `..`, `/`, a NUL byte; and `+`, `,`, `&`, `\|`, `;`, `?`, `=`, a line break | The name is one segment of the environment's [path](../environments.md#environments). The path addresses it in mount specs (where it becomes a directory), over the [Vault API](./vault-api.md) and in interpolation requests. The separators split the environment lists in mount specs (`env=app/prod+shared`), the specs themselves, `CICADA_ENVIRONMENTS` and `cicada://…?env=` paths, none of which has an escape |
| **Devices, onboarding keys, policies** (`CreateDevice` / `UpdateDevice`, `CreateOnboardingKey` / `UpdateOnboardingKey`, `CreatePolicy` / `UpdatePolicy`) | 255 bytes                                                    | Empty, a control character (line break, tab, escape)                                    | The name only labels the record in lists, [audit logs](../audit-logs.md) and Core's log lines, so any printable character goes. `web` and `web ` are one name. A control character would forge log lines. This covers the name a Periphery onboards under (`CICADA_DEVICE_NAME`)                                                                                                                                       |
| **Secret mappings, encryption keys, key / secret / filesystem providers** (their `Create*` / `Update*`)                                                  | 255 bytes for mappings (providers and keys: the index limit) | Empty, a control character (line break, tab, escape)                                    | Labels like the row above. Errors and Core's log lines name these records by them                                                                                                                                                                                                                                                                                                                                      |
| **Secrets** (`CreateSecret` / `UpdateSecret`, and the [Vault API](./vault-api.md) writes that reach them)                                                | 1024 bytes                                                   | Empty, `=`, CR, LF, a leading `#`, `export ` or byte order mark (U+FEFF); and `:`       | The name must be representable in a `.env` file. Every [template](../templates.md#missing-secrets) reference reads `:` as the start of its missing value behaviour (`[[NAME:-default]]`), so such a secret could never be interpolated. The cap leaves room for Vault style paths (`db/password`)                                                                                                                      |

255 bytes is a file name's limit on most filesystems, since each of those names becomes one path component.

- Usernames (`CreateUser` / `UpdateUser`) are not trimmed. They are 1 to 100 ASCII letters, digits, `.`, `_`, `@` or `-`, the [sign-up rule](../setup/authentication.mdx#local-login). Anything else is a `400`.
- A filesystem name may hold `=` or a bare `*`, but a [hook](../mounts.md#change-hooks) then selects it by its mountpoint.
- Git-synced filesystems are unaffected. Their files keep the names they have in the repository.
- Environment names are unique among siblings, not globally.
- `/` stays legal in secret names, for Vault-style folded names. A [secret directory mount](../mounts.md#secret-directory-mounts) writes those with the `/` as `_`.

<details>
<summary>Error texts, synced and remote names, id lookups and Vault path collisions</summary>

- A name over its cap is a `400 Invalid <kind> name: N bytes long, at most M allowed.` Any other refusal is a `400 Invalid <kind> name: ...` (`Invalid filesystem name: ...`, `Invalid secret name: ...`).
- `UpdateEnvironmentEnvFile` refuses an invalid secret name as a `400`, naming its line when env syntax cannot carry it.
- The Git sync skips only an entry whose name cannot be a path component at all (empty, `.`, `..`, or holding `/`, `\` or a NUL byte). A name over 255 bytes still syncs, and Periphery [skips it with a warning](../mounts.md#tmpfs-mounts).
- A [Cicada source](../filesystems.md#cicada-filesystems) skips every remote name these rules would refuse or change.
- Where a request takes a resource by id or name (filesystems, environments, policies, users), an exact id match wins. A resource named like another one's id (`fs_01m0...`) never shadows it.

Over the [Vault API](./vault-api.md), `<environment>/<name>` would address a child environment `<name>` before a secret. Two more refusals keep the paths unambiguous.

- A child environment may not take a name the parent's active secrets already use, as a plain name or as a `/` folder (`db` under an environment holding `db` or `db/password`).
- A secret's name, or its first `/` segment, may not be the name of an active child environment.

Both are a `400` naming the collision. Restoring an archived secret or environment into such a collision is a `409`.

</details>

## Other requests worth knowing

The requests below have behavior you would not guess from their names. Everything else is in the [OpenAPI docs](#openapi-docs).

### Discovery and dashboards

`Search`, `GetCounts` and `GetActivity` feed the UI's search box and the dashboard. They are cheaper than listing everything.

```bash
# Names across every kind at once, narrowed to what you may see
curl https://cicada.example.com/read \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "type": "Search", "params": { "keyword": "app/prod" } }'

# Admin only: the last 30 days, cut in Berlin time, 5 entries per ranking
curl https://cicada.example.com/read/GetActivity \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "days": 30, "timezone": "Europe/Berlin", "top": 5 }'
```

| Request       | Returns                                                                                                                                     | Notes                                                                                                                                                                                                                                                                                                                                                                                                               |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Search`      | Names across every kind at once for one `keyword`, narrowed to what the client may see                                                      | Whitespace separated terms without 3 letters or digits in a row are ignored (`ab`, but also `---` or `a-b`), since no name index can serve them. A keyword without such a term finds nothing. Environments match by path and rank by it, so a full path finds that environment first. The admin-only kinds (policies, devices, onboarding keys, users by username) come back for admins and empty for everyone else |
| `GetCounts`   | Counts of active resources, for dashboards                                                                                                  | Filesystem, file, environment, secret and mapping counts cover only what the client is granted. The `access` counts (users, devices and live connections, onboarding keys, policies, api keys, signing keys) are admin only, and null otherwise                                                                                                                                                                     |
| `GetActivity` | A per-day series of successful reads, successful writes and failed requests, plus the busiest actors, methods, filesystems and environments | Admin only. `days` defaults to 7 (up to 90). `timezone` is an IANA zone (default UTC, an unknown zone a `400`). `top` is the length of each ranking (default 10, up to 100)                                                                                                                                                                                                                                         |

<details>
<summary>Search scoping and limits, and how activity is counted</summary>

- `Search`: the keyword is at most 256 characters (`400` above). Results are scoped to granted filesystems (filesystems, nodes) and granted environments (environments, secrets, mappings) before the per-kind limit. Archived parents hide their children, as in `ListSecrets` and `GetCounts`.
- `GetActivity`: a file's requests count for its filesystem. A secret's requests, and file reads interpolated with an environment, count for the environment. Figures count audit records. Deduped reads count as their `count`, and a request recorded against several resources counts once per resource.

</details>

### Devices and keys

`SendDeviceCommand` reaches a connected Periphery over its websocket. The device self-ops behind [key rotation](../setup/connect-devices.mdx#key-rotation) and [recovery keys](../setup/connect-devices.mdx#recovery-keys) act on the device the request was signed as.

```bash
# Admin: have a device rotate its key pair now
curl https://cicada.example.com/write/SendDeviceCommand \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "device": "dev_...", "command": { "type": "RotateKey", "params": {} } }'
# => { "delivered": false } when the device is not connected: nothing is queued
```

| Request                       | Who               | Does                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | Refusals and notes                                                                                                                                                     |
| ----------------------------- | ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SendDeviceCommand`           | Admin             | Delivers `ForceSync`, or `RotateKey` to have the Periphery rotate its key pair, over the device's websocket                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Best-effort. A disconnected device gets nothing queued and the response says `delivered: false`, leaving the reconcile sync as the durable path                        |
| `AddDevicePublicKey`          | The device itself | Adds `public_key` to the device the request was signed as (no id is taken). Idempotent                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | `409` for a key registered to another device, `400` for what is no Ed25519 public key                                                                                  |
| `RetireOtherDevicePublicKeys` | The device itself | Removes every key of the device except the one the request was signed with, in one transaction. Returns the removed keys, and closes any session opened with one of them                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `404` when the signing key itself is already gone                                                                                                                      |
| `GetDevicePublicKeyInfo`      | The device itself | Returns the key the request was signed with: its `created_at`, its `age_seconds` by Core's clock (what `key_rotation_interval` counts from), the device's `max_age_seconds` (`0` when keys never expire), and the key's `expires_at` and `expires_in_seconds`                                                                                                                                                                                                                                                                                                                                                                                                   |                                                                                                                                                                        |
| `UpdateDevice`                | Admin             | Sets a device's `public_keys` outright                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | The admin's way to change a device's keys                                                                                                                              |
| `ListTrustedIssuerRules`      | Admin             | The rules of every trusted issuer in force (the Core config's and the stored ones) by id and name, with their status and the onboarding key bound to each. This is what an admin binding an onboarding key picks from. Nothing of what a rule accepts, which stays with the super admin only `ListTrustedIssuers`                                                                                                                                                                                                                                                                                                                                               |                                                                                                                                                                        |
| `CreateOnboardingKey`         | Admin             | Without a `private_key`, Core generates one (`O_..._O`, 32 random characters used as the key itself) and the response carries it once. A chosen `private_key` is an Ed25519 private key as PKCS#8 (PEM or base64 DER, as `openssl genpkey -algorithm ed25519` writes it) or exactly 32 raw bytes, used as the 32 byte seed itself. With `rule_id` (and `issuer_id`, taken from the rule when left out) the key is bound to that trusted issuer rule instead. There is then no key pair and an empty `private_key` in the response. Devices onboard by sending `CreateDevice` with the platform token as `Authorization: Bearer` and `X-API-TYPE: OnboardingKey` | Any other value is a `400`. An `issuer_id` without `rule_id`, a `private_key` with them, or a rule that does not exist is a `400`. A second key on the rule is a `409` |
| `CreateRecoveryKey`           | Admin             | Takes a `device` and an optional `expires` in unix ms. The response carries the `R_..._R` private key once                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | `ListRecoveryKeys` (a device's keys, newest first), `DeleteRecoveryKey` and `BatchDeleteRecoveryKeys` are admin only too                                               |
| `RecoverDevice`               | A recovery key    | The one request a recovery key can sign. In one transaction it makes `public_key` the device's only key and sets the recovery key's `consumed_at`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `401` for an unknown, consumed or expired recovery key                                                                                                                 |

Key lifetimes: `CreateDevice` / `UpdateDevice` take `key_max_age_secs`, and onboarding keys take `device_key_max_age_secs`. `0` means keys never expire. Otherwise the value is 3600 (an hour) to 100 years, and a device onboarding with an onboarding key always gets the key's value. `delete_after_disconnect_secs` / `device_delete_after_disconnect_secs` work the same way. `0` keeps the device. Otherwise the value is 600 (ten minutes) to 100 years, after which Core deletes an enabled device gone that long ([ephemeral devices](../setup/connect-devices.mdx#ephemeral-devices)).

<details>
<summary>Onboarding key refusals, rotation over HTTP and unused recovery keys</summary>

- A `CreateOnboardingKey` `private_key` it cannot take is a `400` _Invalid onboarding private key: give an Ed25519 private key as PKCS#8 (PEM or base64 DER) or exactly 32 raw bytes, or leave it empty to have one generated_. The reason follows below it, never the value. Refused values are a shorter raw value (once zero padded into the seed, a short phrase was a key anyone could guess), a longer one that is no PKCS#8 key, one that reads as a key file's path (`/run/secrets/onboard`, `file:...`, `./key`, since Core reads no key file for it), an X25519 key, and the all-zero key.
- An onboarding key's own `public_key` (`UpdateOnboardingKey`) is an Ed25519 public key too, `400` otherwise.
- `RetireOtherDevicePublicKeys`: a request tunneled over the websocket is signed with its session's key, so a rotation sends it over plain HTTP under the new key.
- `RecoverDevice`: a disabled device (`403`) and a `public_key` which is no Ed25519 public key (`400`) leave the recovery key unused.

</details>

### Files

`CopyNode`, `MoveNode`, `UpdateNodeDataBytes` and `SyncFilesystemFiles` change files in ways `UpdateNode` does not. They are a server-side copy, a move that may cross filesystems, a partial write, and a whole folder at once.

```bash
# Move a node into folder inode 42 of another filesystem
curl https://cicada.example.com/write/MoveNode \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "id": "node_...", "filesystem": "fs_...", "parent": 42 }'
```

| Request               | Does                                                                                                                                                                                                                                                                                                                                                                                                                                            | Refusals and notes                                                                                                                                                                                                                                                  |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CopyNode`            | Copies a file or folder recursively, server side, as `name` under `parent` (default: the source's parent). Each file is re-encrypted, since envelopes bind to node ids                                                                                                                                                                                                                                                                          | Not transactional. A failure part way leaves the copies made so far. The [audit record](../audit-logs.md) targets the copy, not the source                                                                                                                          |
| `MoveNode`            | Moves a file or folder within a filesystem or into another (`filesystem`, `parent`)                                                                                                                                                                                                                                                                                                                                                             | The destination must be an active folder. A cross-filesystem move re-wraps the subtree under the destination's [encryption key](../encryption.md), so it is never left reporting unrotated files                                                                    |
| `UpdateNodeDataBytes` | Writes `data` at an `offset` by `filesystem` + `inode` instead of resending the whole contents. FUSE writes use it                                                                                                                                                                                                                                                                                                                              | File contents are text. A write that would leave them invalid UTF-8 (binary data, or a chunk ending inside a multi-byte character) is refused with `400` and nothing is stored. Like every file write, it is audited against the file itself                        |
| `SyncFilesystemFiles` | Makes the folder at `path` (created when missing, the root by default) hold exactly the declared `files`. Each is a relative `path` with its `data`, `perm` and `interpolation`. New files are created, and existing ones written only when something changed. With `delete_unlisted`, the folder's other nodes are deleted, [archive first](../checkpoints.md#archive). [`cicada_filesystem_folder`](./terraform.md#files-and-folders) uses it | `400` on a filesystem a provider populates. A node of the other kind in a declared path's way (a file where a folder is needed, or the reverse) is replaced. Audited as an `Update` of the filesystem, plus one record for each file it created, changed or deleted |

A node's `perm` (`CreateNode`, `UpdateNode`, `SyncFilesystemFiles`) is a file mode. It holds the permission bits and setuid / setgid / sticky, at most `0o7777` (`4095`).

<details>
<summary>Move and sync refusals, partial syncs and racing moves</summary>

- `MoveNode`: an unknown or archived destination filesystem, or an unknown folder, is a `404`. An archived folder or a file is a `400`. An archived node is not moved (`400`, restore it first), nor a folder into its own subtree (`400`).
- `SyncFilesystemFiles` is also a `400` for a repeated path, for a path that is also another's folder, or for a `perm` above `0o7777`, before anything is written. It writes in chunks of up to 256 nodes, a transaction each. A failure part way keeps the chunks before it.
- A larger `perm` than `0o7777` is a `400` _Invalid perm 0o10000: a file mode is at most 0o7777_, and nothing is written.
- Every check of a move runs under the locks of the move's own transaction. A move racing another write on the same part of the tree waits for it and then decides on the result. Some of those races end in a retryable `409`, such as a node another request moved to a different filesystem meanwhile. Read the tree again and retry. The same holds for an `UpdateNode` changing `parent` and a `DeleteNode` with `move_children`.

</details>

### Encryption keys

`GetEncryptionKeyUsage` answers what is encrypted under a key. `WrapKey` and `UnwrapKey` are the key-wrapping reads of a Core [serving as a KMS](../encryption.md#cicada-as-a-kms), what another Core's [Cicada key provider](../encryption.md#cicada-keys) calls.

```bash
# Wrap 32 bytes of key material under the kms-flagged key "kms-root", bound to a context
curl https://cicada.example.com/read/WrapKey \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "key": "kms-root", "plaintext": "'"$(openssl rand -base64 32)"'", "context": "tenant-a" }'
# => { "blob": "ck1:..." }

curl https://cicada.example.com/read/UnwrapKey \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "key": "kms-root", "blob": "ck1:...", "context": "tenant-a" }'
# => { "plaintext": "..." }   the same base64, under the same key and context only
```

| Request                 | Who                   | Notes                                                                                                                                                                                                                                                                                                                                                                                   |
| ----------------------- | --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GetEncryptionKeyUsage` | Admin                 | Everything encrypted under the key (`id`), including archived items still holding ciphertext. Its `in_use` flag says whether any **active** item references the key. That is what keeps an active key from being [archived](../encryption.md#deleting-is-archiving)                                                                                                                     |
| `WrapKey`               | Users granted the key | `key` is an encryption key holding the `kms` flag, by id or name, that a policy grants the user (`encryption_keys` / `all_encryption_keys`) or a group of the key's name implies; admins need no grant. `plaintext` is standard base64 decoding to 1 to 512 bytes. `context` is optional, at most 256 bytes, and bound into the blob. Returns an opaque `blob` (`ck1:…`, at most 8 KiB) |
| `UnwrapKey`             | Users granted the key | Takes `key`, `blob` and `context`, and returns the `plaintext`, under the same key and context only                                                                                                                                                                                                                                                                                     |

Every wrap and unwrap is audited against the key, refused ones included. Without a grant on the key the call is a `403`, and so is a key that does not exist to a user granted specific keys. Without the `kms` flag it is a `403` as well.

<details>
<summary>The other WrapKey and UnwrapKey refusals</summary>

An archived key or one awaiting initialization is a `409`. An archived key's name addresses nothing, since names address active keys: a `404` to an admin or a user granted every key, the grant's `403` to anyone else. Oversized or malformed input is a `400` naming the field or limit. A blob that does not unwrap is a `400` as well ("wrong key, blob or context", deliberately no more specific).

</details>

### API keys and signing keys

`UpdateApiKey` / `BatchDeleteApiKeys` let a user manage **their own** API keys, while admins manage anyone's. `UpdateSigningKey` / `BatchDeleteSigningKeys` follow the same rules for [signing keys](#managing-signing-keys). `ListApiKeys` is scoped to the calling user. Creating or deleting your own keys from the profile page goes through [`/auth/manage`](#auth-and-auth-manage), while its inline edits (rename, enable, source IPs) are `UpdateApiKey` / `UpdateSigningKey`.

```bash
# Disable a key without deleting it
curl https://cicada.example.com/write/UpdateApiKey \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "id": "apikey_...", "enabled": false }'
```

| Situation                                                                 | Result                                                                                                                                        |
| ------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| A rename                                                                  | Validated like the name at creation: not empty, at most 200 characters (`400`), and unique among the owner's keys (`409`)                     |
| A super admin's key, which can manage login providers and trusted issuers | A super admin's to update. Another admin may only disable it (`enabled: false` sent alone) or delete it, and gets a `403` for anything else   |
| A non-admin touching someone else's key                                   | `403`, whether the key exists or not                                                                                                          |
| `DeleteApiKey` on `/auth/manage` (your own key, by its `key`)             | `403` for another user's key, `404` for an unknown or already deleted one, like `DeleteSigningKey`                                            |
| A batch delete holding keys the caller does not own                       | Those keys are silently dropped, per the [batch rule](../checkpoints.md#batch-restore-and-delete) that only permission failures are skipped   |
| The response                                                              | The key's record (id, name, key, status, expiry, source IPs). The secret is shown once, at creation. Neither it nor its hash is ever returned |

### Login providers and trusted issuers

The auth API's [login provider](../setup/authentication.mdx#stored-on-the-database) and [trusted issuer](../setup/authentication.mdx#trusted-issuers) management (`/auth/manage/{Create,Update,Delete}ExternalLoginProvider` and `...TrustedIssuer`) takes the **API key or signing key of a super admin** next to a login session. It manages resources, not the caller's account, so it is what the [Terraform provider](./terraform.md) and scripts use.

```bash
curl https://cicada.example.com/auth/manage/CreateTrustedIssuer \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_super_admin_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{
    "issuer": {
      "id": "", "name": "Github Actions", "enabled": true,
      "issuer": "https://token.actions.githubusercontent.com",
      "keys": { "source": "Discovery", "params": {} },
      "audiences": ["https://cicada.example.com"],
      "max_token_age_secs": 300,
      "rules": [{
        "id": "", "name": "Deploy", "enabled": true,
        "claims": [{ "claim": "repository_id", "pattern": "123456789" }],
        "groups": ["deployers"], "token_ttl_secs": 900
      }]
    }
  }'
# The issuer's id and the rule ids are generated by the server; the ones sent are ignored.
```

| Rule                  | Detail                                                                                                                                                                                                                                                                                                                                                                                  |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Credentials           | A super admin's API key or signing key, sent as on `/read` and `/write` (`X-Api-Key` / `X-Api-Secret`, or a [signed request](#signed-requests)), or a session with a recent login. The account requests take a [session only](#auth-and-auth-manage)                                                                                                                                    |
| URLs with credentials | An issuer or provider whose URLs carry credentials (`https://user:password@host` as the issuer, a `JwksUri`, an OIDC `provider` or `redirect_host`) is refused with `400`. Those endpoints are public and the configuration is stored in plain text                                                                                                                                     |
| Listing               | The super-admin-only `ListLoginProviders` and `ListTrustedIssuers` reads return the stored providers and issuers, configuration included                                                                                                                                                                                                                                                |
| `UpdateTrustedIssuer` | Also applies the issuer's rules to their users. A removed rule's user is deleted, a disabled rule's user disabled, and with a disabled issuer all of them (see [Workload identity](../setup/authentication.mdx#trusted-issuers)). An update answered with an error may already be in effect, since the auth server stores the issuer before its last step. Read it back before retrying |
| Workload users        | A workload user's `groups`, `admin` and `enabled` are its rule's. `UpdateUser` refuses them (and `super_admin`) with `400`                                                                                                                                                                                                                                                              |

### Groups

`ListGroups` returns every group in use with what it connects: the users, devices, policies and onboarding keys naming it, and the environment and filesystem it reads, and the encryption key it uses, by [implied access](../access-control.md#implied-access). It is admin only, like the users, devices and policies it joins.

```bash
curl https://cicada.example.com/read/ListGroups \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "terms": ["app1"] }'
# => [{ "name": "app1", "users": [], "devices": ["dev_..."], "policies": [],
#       "onboarding_keys": ["onbkey_..."], "environment": "env_...", "filesystem": "fs_..." },
#     { "name": "app1/prod", ..., "environment": "env_...", "filesystem": null }]
```

- `environment` is the id of the active environment whose path is the group's name, and `filesystem` the id of the active filesystem of its name. Each is `null` when there is none.
- With [`disable_implied_group_access`](../setup/advanced.mdx#implied-group-access) set, both are always `null`, and `GetCoreInfo` returns `implied_group_access: false` (`true` otherwise).

### Who may call what

| Level               | Requests                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Otherwise                                     |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------- |
| User only           | `Search`, `GetCounts`, `ListArchive`, `ListSecrets`, `GetSecretInfo`, `GetUsername`, `WrapKey` / `UnwrapKey`, the caller's own `ListApiKeys`, `ListApiTokens` and `ListSigningKeys`, the instance-metadata reads (encryption keys, the secret, filesystem and key provider reads, and the secret mapping reads), and the checkpoint reads (`ListCheckpoints`, `GetCheckpointInfo`, `GetCheckpoint`, which also take read access to the file or secret)                                                                                                                                                                                                                                     | Device and onboarding-key clients get a `403` |
| Admin only (reads)  | The user, device, onboarding key, recovery key and policy reads (`ListUsers` / `GetUser`, `ListDevices` / `GetDevice`, `ListOnboardingKeys` / `GetOnboardingKey`, `ListRecoveryKeys`, `ListPolicies` / `GetPolicy`), `ListTrustedIssuerRules` (the issuers' rules by id and name, for binding onboarding keys), `GetEncryptionKeyUsage`, the archive listings of providers and encryption keys (`ListArchivedSecretProviders`, `ListArchivedFilesystemProviders`, `ListArchivedKeyProviders`, `ListArchivedEncryptionKeys`), [`ListGroups`](#groups), `ListLogs`, `GetActivity`                                                                                                            | `403`                                         |
| Admin only (writes) | Managing users, devices, onboarding keys, recovery keys, policies, environments, encryption keys, secret, filesystem and key providers, and secret mappings. Also `SendDeviceCommand`, `CreateFilesystem`, `RefreshFilesystem`, the source and `encryption_key` fields of `UpdateFilesystem`, a filesystem rename (its `name`, since devices mount filesystems by name), the checkpoint writes, and the permanent delete (the second delete) of a filesystem, file or secret, which batch deletes by anyone else leave out. `CreateDevice` also takes an onboarding key. Some fields take a super admin (host paths, the app and `kms` flags, the admin flags), as each request's docs say | `403`                                         |
| Super admin only    | `ListLoginProviders` and `ListTrustedIssuers`, which carry the providers' and issuers' configuration. `GetEncryptionKeyUsage` hands admins the login providers without it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | `403`                                         |

## Plain endpoints

Core answers two unauthenticated `GET`s. There is no dedicated health route, since `/version` is the cheapest liveness probe. Load balancers speaking Vault can use `/vault/v1/sys/health`.

| Route          | Returns                                                                                                     | As a read                                                |
| -------------- | ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| `GET /version` | The Core version string                                                                                     | `GetVersion`                                             |
| `GET /id`      | Core's id, which only tells one Core from another. It is derived from its database, so it survives restarts | `GetCoreInfo`, which also returns the deployment `title` |

## OpenAPI docs

Core serves its own interactive API reference at **`/docs`**. It holds every read and write request with schemas, generated from the same types the server is built from. The spec also powers the docs on [docs.rs](https://docs.rs/cicada_client/latest/cicada_client/api/index.html).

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

Five reads address a file, three of them returning its contents. `GetFilesystemFiles` returns a whole folder's contents.

| Request              | Addressed by                                                                                                    | Returns contents                                                                                                                                                                                        | Audited                                                                           |
| -------------------- | --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `GetNode`            | The node `id`                                                                                                   | Yes. Decrypted, with secrets interpolated when `interpolated` is set                                                                                                                                    | Yes                                                                               |
| `FindNode`           | `filesystem` + `inode`, or `parent` inode + `name`                                                              | Yes, as `GetNode`                                                                                                                                                                                       | Yes                                                                               |
| `FindNodeWithPath`   | `filesystem` + `path`, walked from the filesystem's root (a leading `/` and `.` are ignored, a `..` is a `400`) | Yes, as `GetNode`                                                                                                                                                                                       | Yes                                                                               |
| `FindNodeMetadata`   | The same parameters as `FindNode`                                                                               | No. A `NodeListItem` whose `size` is the stored plaintext byte length. With `interpolated`, it is the length after interpolation, which Core measures without returning the result                      | No, it reveals no contents. Periphery's FUSE mounts use it for `stat`-style reads |
| `GetNodeInfo`        | The node `id`                                                                                                   | No. Its `NodeListItem` (filesystem, inode and parent, name, kind, stored `size`), read without the contents. Gated by the filesystem grant like `FindNodeMetadata`, with archived nodes as on `GetNode` | No, it reveals no contents. The UI resolves its links to a file through it        |
| `GetFilesystemFiles` | `filesystem` + the folder `path` (empty: the root)                                                              | Yes, for every file under the folder, sorted by path. Raw, never interpolated, with each file's `perm` and `interpolation`                                                                              | Yes, one record targeting the filesystem                                          |

<details>
<summary>File reads under a key awaiting initialization or unreachable</summary>

- `GetNode`: a file whose encryption key awaits initialization is a `409` naming the key and the file, never a file without `data` (which could be taken for an empty one). It is a `503` when the key's KMS cannot be reached.
- `GetFilesystemFiles`: a file under an uninitialized key fails the whole request.

</details>

## Error responses

Failed requests return a JSON body with the error and its trace.

```json
{
  "error": "top level error message",
  "trace": ["first traceback message", "second traceback message"]
}
```

The status codes follow one convention across the whole API.

| Status | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `400`  | Something about the request is wrong. Examples are an invalid [name](#name-rules), a number outside its range, a reference to a resource that does not exist, or a write that breaks one of the database's own consistency rules (named in the error).                                                                                                                                                                                                       |
| `401`  | The credentials do not authenticate, or a signed request is refused. An unknown device key is a `401` too. It is the signal Periphery onboards on.                                                                                                                                                                                                                                                                                                           |
| `403`  | The credentials authenticate but lack the privilege, or the request comes from outside a [source IP whitelist](../access-control.md#source-ip-whitelists). A password login from outside is the exception, with a `401`.                                                                                                                                                                                                                                     |
| `404`  | The addressed resource does not exist. For the kinds whose reads hide archived records (filesystems and the files on them, environments), it may be archived.                                                                                                                                                                                                                                                                                                |
| `409`  | A conflict with the current state. Examples are a name or public key already taken, the last super admin, an encryption key that is archived or awaits initialization, or a write that lost a race with a concurrent change. Its transaction rolled back, so it can be retried.                                                                                                                                                                              |
| `422`  | The body does not fit the request. Examples are a request type that does not exist, a field of the wrong type, or a required field missing. A body that is not JSON at all is a `400`.                                                                                                                                                                                                                                                                       |
| `429`  | Too many failed authentication attempts from the client IP, meaning `auth_rate_limit_max_attempts` within `auth_rate_limit_window_seconds`.                                                                                                                                                                                                                                                                                                                  |
| `503`  | An encryption key the write needs fails to load. Its KMS or key provider cannot be reached (or refuses), or its key file is missing. The error says why. Retry once it is back.                                                                                                                                                                                                                                                                              |
| `508`  | A read along [Cicada providers](../environments.md#cicada-secrets) that comes back to a Core it passed through, or that arrives after more than 8 hops. Its id is in the request's `x-cicada-via` header (the ids of the Cores so far), and the hop count in `x-cicada-hops`. Secret mappings, rendered sources or [wrapped keys](../encryption.md#cicada-keys) between Cores that form a loop therefore fail fast. A malformed header of either is a `400`. |

<details>
<summary>The detailed cases behind each status</summary>

**`400`**

- An `expires` value outside the range Core can represent, never silently treated as "never expires".
- Another number outside its range: a filesystem provider's `poll_interval_secs` over 100 years, a secret mapping's `position` or a secret provider's `cache_ttl_secs` over 2^63 - 1.
- A provider endpoint change (or a Cicada provider's `credential_id` change) that does not [re-enter the credential](../access-control.md#changing-a-providers-endpoint).
- Any reference naming a resource that does not exist.
- A NUL character (U+0000) in any text value, a search term or a description say, which the database cannot store.
- More than 64 environments named by one read (the env file, secrets and fingerprint reads, and the `environments` of the node reads), or one reference longer than 4096 bytes. More than 10 `terms`, or a term or `Search` keyword longer than 256 characters. These are refused before anything is read or recorded.
- A write that slips past these checks but breaks one of the database's own consistency rules, naming the rule (the database constraint).

**`401`**

- Credentials that are unknown, expired, revoked, or belong to a deleted or disabled user.
- A signed request whose signature does not match (another body, path or host). A request signed for a host Core is [not configured with](../setup/advanced.mdx#signed-request-hosts), or at a time further off Core's clock than [the tolerance](../setup/advanced.mdx#signed-request-timestamps). Both say so. Also a missing or malformed header, repeating a signature Core has already seen, or naming an unknown `X-API-TYPE`.
- A correct password from outside the user's [source IP whitelist](../access-control.md#source-ip-whitelists), answered like a wrong one.

**`403`**

- A non-admin on an admin-only request, or an admin on a write only a super admin may make. Those are user flags, the [app key](../encryption.md#app-secrets) and the keys and key providers guarding the login providers' client secrets, a super admin's API keys and signing keys, and [paths on the Core host](../access-control.md#paths-on-the-core-host).
- A device on a [user-only](#who-may-call-what) request, an API key or signing key on an account request of `/auth/manage`, a device, onboarding or recovery key on `/auth/manage` at all, or a disabled device.
- A request from outside a source IP whitelist (except a password login's, a `401`).
- On the requests that address an environment for its secrets, a client granted specific environments (rather than all of them) gets it for any environment outside its grants, whether or not that environment exists. The client cannot probe paths it is not granted. These requests are `GetEnvironment`, `FindSecret`, the env file, secrets and fingerprint reads, interpolated reads, and the secret writes.
- Likewise on the requests that address a filesystem (`GetFilesystem` by id or name, and the reads and writes of its files). A client granted specific filesystems gets it for any filesystem outside its grants, whether or not that filesystem exists.

**`409`**

- A name already taken, or a public key already in use by another credential.
- A write that would leave the installation without a super admin.
- An encryption key a write is about to use that is archived (restore it first) or awaits initialization (initialize it). This covers an environment's or filesystem's key being set, the key a new secret or file encrypts under, or a rotation's keys. The same key failing to load otherwise is a `503`.
- A read serving a file whose own encryption key awaits initialization (`GetNode`, `FindNode`, `FindNodeWithPath`, `GetFilesystemFiles`), naming the key and the file. It never serves the file without its contents, which could be taken for an empty one. `FindNodeMetadata`, `GetNodeInfo` and the listings serve it as usual.
- A read serving a secret whose encryption key awaits initialization, naming the key. This covers the env file and secrets exports, the [Vault compatible API](./vault-api.md), and an interpolated file read that would use it (see [Missing secrets](../templates.md#missing-secrets)). The same goes for a [secret mapping](../environments.md#external-secret-providers) whose provider's credential rests under such a key, on the exports and the interpolated reads through it. The error then names the mapping and the key.
- A write that lost a race with a concurrent change to the same resources. Its transaction rolled back, so it can be retried. Setting a key's _Default_ or _App Key_ flag while another request archives the key is one such race.

**`429`**

- Failures are counted per client IP on logins, API keys, session JWTs, request signatures and the [Vault compatible API](./vault-api.md)'s static tokens, AppRole logins and JWT logins. A session JWT that only expired is a `401` which does not count. Request signatures count for signing keys and devices alike, except what Core refuses on the headers alone, before any work: a timestamp off its clock, a host it is not configured with, a malformed header. The Vault API passes the `429` through rather than reporting a bad request.
- Password logins keep a separate counter with the same limits.
- An IPv6 client counts per `/64`. The password, second factor and passkey steps of a login also count the attempts still running, so more than the limit sent at once wait instead of all being tried.
- A user's TOTP and recovery codes get a `429` of their own, after 10 failures within 15 minutes from any IP (see [Two-factor authentication](../setup/authentication.mdx#two-factor-authentication)).
- A session JWT presented to the Vault API as its token is not counted. It is high entropy and costs no bcrypt to check, so a wrong or expired one is simply refused with the Vault API's `403`. Short lived `T_.._T` [API tokens](#short-lived-api-tokens) count on the native API like a wrong API key does.

</details>
