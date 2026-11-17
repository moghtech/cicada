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

The surface is currently limited to Vault as a **KV v2 secret store engine**. Reads, writes, versions, deletes, and `LIST` behave as they do on a real KV v2 mount, so tooling that consumes Vault secrets works unchanged. Vault's other engines are out of scope. Dynamic secrets (`database`, `aws`, `pki`, `ssh`), `transit` encryption, response wrapping, and `auth/token/create` have no equivalent in Cicada. The [logins section](#authentication) covers API keys, AppRole, JWT, and Kubernetes service accounts. AWS IAM auth has no equivalent, since it signs requests instead of presenting a verifiable token.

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

Access control on vault paths is granted by [capability](../access-control/roles-and-capabilities.md#secrets) on the environment, just like the [native API](../access-control/index.md). Reads need `secret:read`. `LIST` and the metadata reads need `secret:list`. A write needs `secret:create` for a new secret, or `secret:update` for an existing one. Delete needs `secret:delete`, undelete `secret:restore`, and destroy `checkpoint:delete`. A metadata delete needs `secret:delete`, and also `secret:purge` for a deleted secret. [Implied access](../access-control/index.md#implied-access) grants `secret:read`.

## Versions, delete, undelete, destroy

KV v2 versioning maps onto Cicada's [checkpoint and archive features](../checkpoints.md). The secret's checkpoints become versions to vault consumers, delete and undelete become archive and restore, and destroy erases a version's checkpoint data while the version stays listed.

- Vault deletes and destroys one version at a time, but a delete in Cicada archives the whole secret. To delete a secret permanently (purge), first delete the secret, then delete its metadata (`bao kv metadata delete`).
- The metadata of a secret gives the [checkpoint retention](../checkpoints.md#retention) of the secret as `max_versions`. You cannot set `max_versions` through this API.
- Secrets inherited from parent environments only pass their current version. To read the other versions, a client must hold `secret:read` on the parent environment holding the secret.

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

### JWT / Kubernetes login

`POST /vault/v1/auth/jwt/login` with `{"jwt": "<token>", "role": "<optional>"}` exchanges a token issued by a [trusted issuer](../setup/authentication.mdx#trusted-issuers) or a [login provider with token exchange](../setup/authentication.mdx#oidc-token-exchange). It returns a Cicada session token as `client_token`. The token lives the trusted issuer rule's `token_ttl_secs` (or the session ttl) and is neither renewable nor revocable. It is known as a **batch** token in Vault's terms: `lookup-self` reports it as `type: batch`, so clients that revoke their token after use (External Secrets Operator) will skip this step rather than fail.

`POST /vault/v1/auth/kubernetes/login` is the same login under Vault's Kubernetes auth path. On Vault the two methods verify tokens differently, while in Cicada they both map to trusted issuers.

Use them for workloads that already hold a platform identity token. Vault's own clients work unchanged, including `vault login -method=jwt`, `hashicorp/vault-action` with `method: jwt`, and Vault Agent's `jwt` auto-auth on the jwt path. External Secrets Operator's and Vault Agent's `kubernetes` auth work with the kubernetes path. See [Reading Cicada from External Secrets Operator](#reading-cicada-from-external-secrets-operator).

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

## Reading Cicada from External Secrets Operator

With the Kubernetes cluster [trusted as an issuer](../delivery/kubernetes.md#trust-the-cluster), the operator's `SecretStore` can log in with its service account token.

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
          role: External Secrets # the rule, by name or id
          serviceAccountRef:
            name: external-secrets
            audiences: ["https://cicada.example.com"] # one of the issuer's audiences
```

The environments and secrets are then available at their respective paths to use with `ExternalSecrets`. `data` selects single secrets, naming the key each one gets in the target Kubernetes `Secret`:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: app
spec:
  refreshInterval: 1m
  secretStoreRef: { name: cicada, kind: SecretStore }
  target: { name: app }
  data:
    - secretKey: DB_PASSWORD
      remoteRef: { key: app/prod/DB_PASSWORD, property: value }
```

`dataFrom` extracts a whole environment instead. Every secret it contains locally or through parents / mappings becomes a key of the target Secret.

```yaml
dataFrom:
  - extract: { key: app/prod }
```

Without a trusted issuer, the store can authenticate with a Cicada [api key](#static-api-key) kept in a cluster Secret instead:

```yaml
auth:
  # AppRole with a Cicada api key, or tokenSecretRef with "key:secret"
  appRole:
    path: approle
    roleId: your_api_key
    secretRef:
      name: cicada-api-key
      key: secret
```
