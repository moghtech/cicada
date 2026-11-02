# Vault Compatible API

Cicada Core serves a Vault / OpenBao compatible API under **`/vault/v1`**. Your Cicada secrets appear as one **KV version 2** engine mounted at `secret`. Existing Vault KV tooling may use Cicada as a replacement with minimal changes besides updating `VAULT_ADDR` to point at your Cicada deployment. Tooling includes the official `vault` / `bao` CLIs and SDKs, [Kubernetes External Secrets Operator](https://external-secrets.io/), and Vault Agent templates.

```bash
# Use Cicada's vault endpoint with official CLIs
export VAULT_ADDR="https://cicada.example.com/vault"   # clients append /v1 themselves
export VAULT_TOKEN="your_api_key:your_api_secret"

bao kv get secret/prod/DB_PASSWORD
bao kv put secret/prod/DB_PASSWORD value=new-password
bao kv list secret/prod
```

## Scope

The surface is currently limited to Vault as a **KV v2 secret store engine**. Reads, writes, versions, deletes, and `LIST` behave as they do on a real KV v2 mount, so tooling that consumes Vault secrets works unchanged. Vault's other engines are out of scope. Dynamic secrets (`database`, `aws`, `pki`, `ssh`), `transit` encryption, response wrapping, and `auth/token/create` have no equivalent in Cicada. The [logins section](#authentication) cover API keys, AppRole, JWT, and Kubernetes service accounts. AWS IAM auth has no equivalent, since it signs requests instead of presenting a verifiable token.

A Vault secret often holds several fields under one path. A Cicada secret holds one value, and an [environment](../environments.md) plays the role of the multi-field path. Reading `secret/data/<environment>` serves every field as one `name → value` map, so External Secrets Operator `property` selectors and Vault Agent `.Data.data.<field>` templates work unchanged. Writes stay per secret, so each field is written at its own path. However, a multi-field `kv put` is refused.

## Path mapping

:::info
With KV v2, the `kv` subcommands of the CLIs insert `data/` or `metadata/` after the mount themselves. `bao kv get secret/prod/DB_PASSWORD` will request `secret/data/prod/DB_PASSWORD`, and `bao kv list secret/prod` will request `LIST secret/metadata/prod`. The paths in this section are the full HTTP API paths.
:::

KV V2 paths map onto [environment and secret](../environments.md) paths. With environment `app/prod` containing a secret `DB_PASSWORD`, the full HTTP API path is `secret/data/app/prod/DB_PASSWORD`.

```mermaid
flowchart LR
  P["secret/data/app/prod/DB_PASSWORD"] -->|environment| E["app/prod"]
  P -->|secret name| N["DB_PASSWORD"]
```

### Examples

| Vault path                             | Cicada meaning                                                                                                                             |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `secret/data/app/prod/DB_PASSWORD`     | The secret `DB_PASSWORD` in `app/prod`. It is returned in canonical Vault secret JSON (`{"value": ...}`).                                  |
| `secret/data/app/prod`                 | Read-only JSON map of every secret in `app/prod`.                                                                                          |
| `secret/metadata/app/prod/DB_PASSWORD` | The secret's metadata and version list (read-only).                                                                                        |
| `secret/metadata/app/prod`             | The environment's own version (read-only). This number is derived from the [environment fingerprint](../environments.md#change-detection). |
| `LIST secret/metadata/`                | Lists the root environments which have been granted to the client.                                                                         |
| `LIST secret/metadata/app`             | Lists `app`'s secrets (shown as files), plus any child environments (shown as folders).                                                    |

## Access Control

Access control on vault paths is granted by [capability](../access-control/roles-and-capabilities.md#secrets) on the environment, just like the [native API](../access-control/index.md). Reads need `secret:read`. `LIST` and the metadata reads need `secret:list`. A write needs `secret:create` for a new secret, or `secret:update` for an existing one. Delete needs `secret:delete`, undelete `secret:restore`, and destroy `secret:purge`. [Implied access](../access-control/index.md#implied-access) grants `secret:read`.

## Versions, delete, undelete, destroy

KV v2 versioning maps onto Cicada's [checkpoint and archive features](../checkpoints.md). The secret's checkpoints become versions to vault consumers, delete and undelete become archive and restore, and destroy erases a version's checkpoint data while the version stays listed.

:::info Mapped secrets
Values resolved through [secret mappings](../environments.md#external-secret-providers) on the environment are included, but don't have versioning. They are served as one version, a number derived from the mapping's remote state, and their metadata only list that version. Because the secret is not actually stored within the environment (it is mapped from _another_ secret store), mapped secrets cannot be deleted, undeleted, or destroyed. Updating a value at a mapped name stores an override value in the environment, which is then versioned with checkpoints like any other local environment secret.
:::

## Authentication

The Cicada Vault API accepts several authentication strategies. Credentials are either used directly or exchanged for a short lived token, and then sent in the standard `X-Vault-Token` header to authenticate clients.

### Static API key

An [API key](./api.md) formatted as `<key>:<secret>` can be presented directly as in the `X-Vault-Token` header. There is no exchange step and no short lived token. Use it for quick starts, scripts, and clients which only support a fixed Vault token.

```bash
# The api key is sent as X-Vault-Token on every request
export VAULT_TOKEN="your_api_key:your_api_secret"
bao kv get secret/app/prod/DB_PASSWORD
```

### AppRole login

`POST /vault/v1/auth/approle/login` with `{"role_id": "K_..._K", "secret_id": "S_..._S"}` issues short lived tokens using API keys. The call returns a short-lived `T_.._T` [API token](./api.md#short-lived-api-tokens).

The token lives 1 hour, and `POST /vault/v1/auth/token/renew-self` can renew it up to its 24 hour hard cap. It can also be inspected with `lookup-self` and revoked with `revoke-self`. Use it with long-running AppRole-capable clients like Vault Agent and External Secrets Operator, which expect this lease model. The long-lived credential travels only to the login endpoint, and all other calls use the expiring token.

```bash
# The api key exchanges once for a short lived token, which afterwards is used as X-Vault-Token
curl -X POST https://cicada.example.com/vault/v1/auth/approle/login \
  -d '{"role_id": "K_..._K", "secret_id": "S_..._S"}'
# => {"auth": {"client_token": "T_..._T", "lease_duration": 3600, "renewable": true,
#              "metadata": {"username": "deployer"}, "policies": ["default"], ...},
#     "data": null, "lease_id": "", ...}

curl -H "X-Vault-Token: T_..._T" https://cicada.example.com/vault/v1/secret/data/app/prod/DB_PASSWORD
```

### JWT login

`POST /vault/v1/auth/jwt/login` with `{"jwt": "<token>", "role": "<optional>"}` exchanges a token issued by a [trusted issuer](../setup/authentication.mdx#trusted-issuers) or a [login provider with token exchange](../setup/authentication.mdx#oidc-token-exchange). It returns a Cicada session token as `client_token`. The token lives the trusted issuer rule's `token_ttl_secs` (or the session ttl) and is neither renewable nor revocable. It is known as a **batch** token in Vault's terms: `lookup-self` reports it as `type: batch`, so clients that revoke their token after use (External Secrets Operator) will skip this step rather than fail.

Use it for workloads that already hold a platform identity token. This is the way Vault's own JWT auth method works, so `vault login -method=jwt`, `hashicorp/vault-action` with `method: jwt`, and Vault Agent's `jwt` auto-auth work unchanged.

```hcl title="trusted_issuer.tf"
resource "cicada_trusted_issuer" "github_actions" {
  name       = "GitHub Actions"
  issuer_url = "https://token.actions.githubusercontent.com"
  audiences  = ["https://cicada.example.com"] # the workflow requests its token with this audience
  # keys_source defaults to Discovery: the keys come from the issuer's public JWKS
  rules = [{
    name           = "deploy"
    claims         = [{ claim = "sub", pattern = "repo:my-org/my-app:ref:refs/heads/main" }]
    groups         = ["deployers"]
    token_ttl_secs = 900
  }]
}
```

An actions workflow then logs in and reads its secrets with `hashicorp/vault-action`:

```yaml title=".github/workflows/deploy.yml"
name: Deploy
on:
  push:
    branches: [main] # the ref the rule's sub pattern accepts

permissions:
  id-token: write # lets the job request its platform token
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/vault-action@v3
        with:
          url: https://cicada.example.com/vault
          method: jwt
          role: deploy
          jwtGithubAudience: https://cicada.example.com # one of the issuer's audiences
          secrets: |
            secret/data/app/prod DB_PASSWORD | DB_PASSWORD ;
            secret/data/app/prod/API_TOKEN value | API_TOKEN
      - run: ./deploy.sh # DB_PASSWORD and API_TOKEN are now in the env
```

### Kubernetes login

`POST /vault/v1/auth/kubernetes/login` with `{"jwt": "<service account token>", "role": "<rule>"}` is the JWT login under the path Vault's Kubernetes auth method uses. The service account token is verified against a [trusted issuer](../setup/authentication.mdx#trusted-issuers): built from the cluster's keys, or asking the cluster itself through its TokenReview API like Vault's own Kubernetes auth method does (a [TokenReview issuer](../kubernetes.md#token-review), which stores no keys and refuses a deleted pod's token at once). `role` names the issuer's rule, and the returned token behaves like the JWT login's.

Use it for pods that should authenticate with their projected service account token and store no Cicada credential in the cluster. External Secrets Operator's `kubernetes` auth, Vault Agent's and the Vault CSI provider's `kubernetes` auto-auth work unchanged (see [below](#reading-cicada-from-external-secrets-operator)).

```bash
# A pod's projected service account token, through the cluster issuer's "eso" rule
curl -X POST https://cicada.example.com/vault/v1/auth/kubernetes/login \
  -d "{\"jwt\": \"$(cat /var/run/secrets/tokens/cicada)\", \"role\": \"eso\"}"
```

### Cicada session token

A Cicada session token is accepted directly as the `X-Vault-Token`, whether it came from these logins, from `POST /auth/token`, or from the UI's login. It is checked like on the request APIs, with the user's whitelist and `enabled`. It lives out its ttl, which `lookup-self` reports.

Use it for ad hoc reads with a token you already hold, like a session from the native token exchange.

```bash
curl -H "X-Vault-Token: $CICADA_TOKEN" https://cicada.example.com/vault/v1/secret/data/app/prod/DB_PASSWORD
```

A token that fails authentication gets Vault's `403 permission denied`, and a failed login a `400`, as on Vault. Static API key tokens, AppRole logins, and JWT logins are failure-rate-limited per client IP like every other credential (see [Authentication](../setup/authentication.mdx#sessions)). Once the limit trips, the answer is `429 Too Many Requests`.

<details>
<summary>Login error texts, rate-limit exemptions, cross-site logins, and JWT login rules</summary>

- A failed AppRole login's `400` says `invalid role or secret ID`, as on Vault.
- The rate limit's `429` comes instead of another `403` or `400`, so a client hammering a wrong key can tell them apart. A `T_.._T` token or a Cicada session token presented as `X-Vault-Token` is not counted. Both are high entropy and cost no bcrypt to check, so a wrong or expired one simply gets `403`.
- A login a web browser sends from another site is refused with `403` before anything is counted. That means a `Sec-Fetch-Site` other than `same-origin` or `none`, or else an `Origin` which is not Cicada's. The logins accept a body of any content type, so a web page could otherwise have its visitors post failing logins and get everybody behind their IP rate limited. Vault clients send neither header.

For the JWT login:

- `role` is optional, since the rules and providers are matched from the token itself. When given, it names the workload rule or the login provider to log in through, by name or id. That rule alone is evaluated, as Vault evaluates the named role, rather than the first rule of the issuer the token matches. A role nothing accepting the token's issuer has answers Vault's `role "…" could not be found`, before the login has any effect.
- `lease_duration` reports the token's lifetime and `renewable` is `false`. A workload exchanges its next platform token when it needs a new one. The token is a batch token (`token_type` in the envelope, `type` in `lookup-self`), so `revoke-self` refuses it with `400` as Vault refuses a batch token. Clients that check the type first never ask.
- Disabling the user refuses the token at once. For a workload that means disabling its rule or trusted issuer. Narrowing the rule's claims does not, since a token already issued lives out its lifetime (see [Workload identity](../setup/authentication.mdx#trusted-issuers)).
- A user logging in through a login provider is refused while they have a second factor enrolled and **Skip 2FA for external logins** turned off. It is on by default, see [Two-factor authentication](../setup/authentication.mdx#two-factor-authentication). The login cannot ask for the second factor.
- Rejections come back as `400 error validating token: …`.

</details>

## Reading Cicada from External Secrets Operator

Anything that can read a Vault KV v2 store can read Cicada. An External Secrets Operator `SecretStore` needs only the address, the mount, and a token. What it reads is what a Periphery mount or the env file export serves, the values of secret mappings included. An environment pulling values from another store hands them on through here too.

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: cicada
spec:
  provider:
    vault:
      server: https://cicada.example.com/vault
      path: secret
      version: v2
      auth:
        # AppRole with a Cicada api key, or tokenSecretRef with "key:secret"
        appRole:
          path: approle
          roleId: your_api_key
          secretRef:
            name: cicada-api-key
            key: secret
```

### With the pod's service account token

With a [trusted issuer](../setup/authentication.mdx#trusted-issuers) for the cluster, the operator logs in with its service account token through Vault's Kubernetes auth method. No Cicada credential is stored in the cluster. The issuer is the cluster's token issuer; the static key set below is the fallback for clusters which serve their keys to authenticated callers only, and a [TokenReview issuer](../kubernetes.md#token-review) (reviewing with Cicada's own service account when it runs in the cluster, through the Periphery in the cluster, or with a reviewer credential) needs no keys at all. The rule names the service account.

```hcl title="main.tf"
resource "cicada_trusted_issuer" "cluster" {
  name        = "Kubernetes cluster"
  issuer_url  = "https://kubernetes.default.svc.cluster.local" # kubectl get --raw /.well-known/openid-configuration | jq -r .issuer
  audiences   = ["https://cicada.example.com"]
  keys_source = "Static"
  keys        = file("${path.module}/cluster-jwks.json")       # kubectl get --raw /openid/v1/jwks > cluster-jwks.json
  rules = [{
    name           = "External Secrets"
    claims         = [{ claim = "sub", pattern = "system:serviceaccount:external-secrets:external-secrets" }]
    groups         = ["external-secrets"]
    token_ttl_secs = 900
  }]
}
```

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: cicada
spec:
  provider:
    vault:
      server: https://cicada.example.com/vault
      path: secret
      version: v2
      auth:
        kubernetes:
          mountPath: kubernetes
          role: eso # the rule, by name or id
          serviceAccountRef:
            name: external-secrets
            audiences: ["https://cicada.example.com"]
```

<details>
<summary>Audience, revocation, and the cluster's keys</summary>

- The token has to carry one of the issuer's `audiences`. That is the operator's `serviceAccountRef.audiences`, a projected volume's `audience` for Vault Agent's `token_path`, or the CSI provider's `audience` parameter. The cluster's own default audience can be listed instead, though every workload in the cluster can obtain a token for it.
- With a key-based issuer the token is verified against the stored keys: it stays valid until it expires however its pod fares, so keep the projected token's lifetime and the rule's `token_ttl_secs` short. A [TokenReview issuer](../kubernetes.md#token-review) asks the cluster instead, which refuses a deleted pod's token at once.
- `sub` (`system:serviceaccount:<namespace>:<name>`) pins the namespace and the service account. `kubernetes.io.namespace` and `kubernetes.io.serviceaccount.name` are the same as nested claims.
- The issuer is stored with the cluster's current signing keys. A cluster that rotates them needs the issuer updated, as any `Static` key set does.

</details>

## Dialect notes

The surface is one KV v2 mount, and the quirks Vault clients rely on are honored on it.

| Feature                                                      | Behavior                                                                                                                                                                                                                                                                        |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sys/mounts` management, policies, namespaces, other engines | Not implemented. Paths outside the mount return `404`, and unsupported methods on its paths `405`                                                                                                                                                                               |
| Unauthenticated endpoints                                    | `sys/health`, `sys/seal-status`, and `sys/leader`, as on Vault itself, so load balancer checks and `vault status` work unchanged                                                                                                                                                |
| Mount discovery                                              | `GET sys/internal/ui/mounts/secret`, which the `kv` subcommands of the CLIs call first, reports the one mount as KV v2 to any authenticated token. Any other mount path answers `403`                                                                                           |
| Secret metadata                                              | Read-only. `GET secret/metadata/...` reports fixed settings (`cas_required: false`, `max_versions: 0`, `delete_version_after: 0s`, `custom_metadata: null`). Metadata writes (`POST` / `PUT` / `PATCH secret/metadata/...`, ie. `vault kv metadata put` / `patch`) answer `405` |
| Custom metadata, version limits, `cas_required`              | Cannot be set per secret. External Secrets Operator's PushSecret, which tags the secrets it writes through custom metadata, is therefore unsupported. Its reading side works                                                                                                    |
| Missing KV paths                                             | `404` with an empty `errors` array, as Vault reports them                                                                                                                                                                                                                       |
| Server errors before a token                                 | The logins and the unauthenticated endpoints answer a `5xx` with its top-level message alone in `errors`, with the causes going to Cicada's log, as Cicada's own login routes do. The token routes keep the whole message                                                       |
| `LIST`                                                       | Arrives as a custom HTTP method. Its `GET ?list=true` form also works                                                                                                                                                                                                           |
| `POST` vs `PUT`                                              | The CLIs send some documented-as-POST endpoints as `PUT`, and Cicada accepts both                                                                                                                                                                                               |

These quirks are verified against the real `bao` CLI.
