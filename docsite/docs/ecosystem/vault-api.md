# Vault Compatible API

Cicada Core speaks the HashiCorp Vault / OpenBao API under **`/vault/v1`**. Your secrets appear as one **KV version 2** engine mounted at `secret`. Each environment is read as its env file resolves it, [secret mappings](../environments.md#external-secret-providers) included. Existing Vault tooling reads and writes them with nothing but `VAULT_ADDR` pointed at your deployment. That includes the `vault` / `bao` CLIs, official SDKs, [External Secrets Operator](https://external-secrets.io/), and Vault Agent templates.

```bash
export VAULT_ADDR="https://cicada.example.com/vault"   # clients append /v1 themselves
export VAULT_TOKEN="your_api_key:your_api_secret"

bao kv get secret/prod/DB_PASSWORD
bao kv put secret/prod/DB_PASSWORD value=new-password
bao kv list secret/prod
```

## Path mapping

KV paths map onto [environments and secrets](../environments.md). The longest leading part of the path that is an active environment's **path** is the environment. The rest is the **secret name**, which may itself contain `/`. With environments `app` and `app/prod`, `secret/data/app/prod/DB_PASSWORD` is `DB_PASSWORD` in `app/prod`, and `secret/data/app/db/password` is `db/password` in `app`.

| Vault path                             | Cicada meaning                                                                                                                                                                   |
| -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `secret/data/app/prod/DB_PASSWORD`     | The secret `DB_PASSWORD` as `app/prod` sees it, returned as `{"value": ...}`. It may be its own, resolved through one of its secret mappings, or inherited from `app`            |
| `secret/data/app/prod`                 | Read-only map of every secret `app/prod` sees, exactly as its env file export serves them. That is its own, its mappings' values, and inherited ones, as one name → value object |
| `secret/metadata/app/prod/DB_PASSWORD` | The secret's metadata and version list (read-only). A mapped value has one version, a number derived from its mapping's remote state                                             |
| `secret/metadata/app/prod`             | The environment's own version (read-only), a number derived from its [fingerprint](../environments.md#change-detection). It moves whenever something it serves changes           |
| `LIST secret/metadata/`                | The root environments the client can see, as folders                                                                                                                             |
| `LIST secret/metadata/app`             | `app`'s child environments the client can see (`prod/`), plus its own secret names and the names its mappings hold, folded at `/` like Vault folders                             |

```mermaid
flowchart LR
  P["secret/data/app/prod/DB_PASSWORD"] --> S["split at the longest leading active environment path the client can read"]
  S -->|environment| E["app/prod"]
  S -->|secret name| N["DB_PASSWORD"]
  E --> R["read: the effective value, as the env file resolves it: own secret, then own mappings, then the parent's"]
  N --> R
  E --> W["write / delete: the own secret of app/prod only"]
  N --> W
```

| Operation                        | Scope                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Read `secret/data/<env>/<name>`  | The environment's **effective** value, as its env file resolves the name. That is its own stored secret, then its secret mappings in position order, then its parent's the same way, up to the root                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Read `secret/data/<env>`         | Every secret the environment sees, as its env file export serves them. That is its own, its mappings' values, and inherited ones, as one name → value map. Read-only                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Secret mappings                  | Served like stored secrets, as the env file export serves them. A value a [secret mapping](../environments.md#external-secret-providers) resolves has no history. It reads as **one version**, a number derived from the mapping's remote state rather than a counter. It changes when the remote store's state does, so a Vault provider on another Core following it refetches. A `?version=` other than `0` or that number is a `404`. Its metadata reports that one version, timed by the mapping's last change. The LIST of its environment lists the mapping's names beside the environment's own. One that collides with a child environment is left out, since its path reads the child. A mapping that cannot resolve fails the read with its failure, never a `200` short of its values. A name env file syntax cannot carry is left out, as the export leaves it. A Path mode mapping's nested names (`db/password`) read through their path like an interpolation placeholder does. The map and the LIST, like the export, carry the location's direct names only |
| Write, delete, undelete, destroy | Local to the addressed environment. Writing an inherited or mapped name creates the environment's own override, which outranks its mappings. Deleting a name it only inherits or maps is a `404`. Delete it where it lives, or remove the mapping                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Creating environments            | Never implicit, since an environment carries its [encryption key](../encryption.md). A path under no environment is refused (`404`, or `403` for a scoped client). Create environments over the [native API](./api.md) or UI first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Access control                   | [Identical](../access-control/index.md) to the native API, by [capability](../access-control/roles-and-capabilities.md#secrets) on the environment. Reads need `secret:read`. `LIST` and the metadata reads need `secret:list`. A write needs `secret:create` for a new name, or `secret:update` for an existing one. Delete needs `secret:delete`, undelete `secret:restore`, and destroy `secret:purge`. The second metadata delete needs `secret:purge` too. [Implied access](../access-control/index.md#implied-access) grants `secret:read`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |

Suppose `app/prod` resolves `DB_PASSWORD` through a mapping while `app` stores `DB_PASSWORD`. `secret/data/app/prod/DB_PASSWORD` then serves the mapping's value, as interpolation and the env file export do, and `secret/data/app/DB_PASSWORD` serves the stored one. A secret `app/prod` stores itself outranks its mappings.

:::info Single-value writes
Cicada secrets hold a single value, so writes send `{"data": {"value": ...}}`, or another single-entry map. Non-string values are stored as compact JSON. A map of more than one entry is refused with `400` rather than storing one field and dropping the rest. `vault kv put secret/app/db value=pw username=admin` fails instead of losing `username`. `PATCH` writes like `PUT`, since merging into a single value replaces it.
:::

:::tip Between Cicada Cores
The two read shapes match the **Path** and **Map** modes of Cicada's own [secret mappings](../environments.md#external-secret-providers). Another Cicada's Vault provider reads this API with no further configuration, and gets an environment's full resolved view, the values of its secret mappings included. It follows this Core's changes through the versions here. An environment derives its version from its fingerprint, and a mapped value from its mapping's remote state. Prefer the [Cicada provider](../providers.md#cicada) though, which reads this Core's native API instead. It reads an environment without secrets as an empty map where the map view here answers `404`, and needs no Vault token. Either way the requests between Cores carry their [hop count](../environments.md#cicada-secrets), so mappings forming a loop through this API fail fast with `508` as well.
:::

<details>
<summary>Grant-scoped resolution, probing, name collisions, and path length</summary>

- Resolution follows the client's grants. Of the environments along a path, the longest one the client can read is the one addressed. An environment a client is not granted never changes how the paths it can use resolve.
- Listing follows them too. A client granted only `app/prod` sees `app/` at the root and `prod/` under `app`, the way down to what it may read, and nothing else of `app`. The way down passes through environments in between as well. Granted `app` and `app/prod/x` but not `app/prod`, `LIST secret/metadata/app/prod` lists `x/`.
- A client granted particular environments cannot probe which other environments exist. A path under no environment at all gets the same `403 Permission denied` as a path under an environment it is not granted. For an ungranted environment the `403` comes before anything else about the request is checked (a missing secret name, the body, the method).
- Unscoped clients (admins, and policies scoped to every environment with `["*"]`) see every environment anyway and get a plain `404` for a missing one.
- **Name vs child collision.** A secret named `prod` or `prod/..` in `app` and a child environment `app/prod` cannot coexist, since the path would always resolve to the child. Cicada refuses whichever comes second.
- **Path length.** The path after `data/`, `metadata/`, `delete/`, `undelete/`, or `destroy/` is at most 4096 bytes. A longer one is refused with `400` before anything else.

</details>

## Versions, delete, undelete, destroy

KV v2 versioning maps onto Cicada's [checkpoints and archive](../checkpoints.md). Versions are the secret's checkpoint chain, delete and undelete are archive and restore, and destroy erases a version's checkpoint data while the version stays listed.

A value a secret mapping resolves has no checkpoints here. It is served as one version, a number derived from the mapping's remote state rather than a counter. `?version=` accepts that number, and any other is a `404`. Its metadata lists that version alone, and there is nothing of it to delete, undelete, or destroy. Writing the name stores the environment's own secret over it.

An environment itself reports one version the same way, in its map read and at `secret/metadata/<environment>`. It is derived from its [fingerprint](../environments.md#change-detection), so it moves whenever a secret, a mapping, or a remote store it serves changes. While the fingerprint is volatile, it moves every minute.

| Vault operation                                                                  | Cicada effect                                                                                                                                  | Notes                                                                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `GET secret/data/...?version=N`                                                  | Reads checkpoint `N` back                                                                                                                      | `?version=0` (or no version) reads the current one as on Vault. `secret/metadata/<environment>/<name>` lists the versions with timestamps                                                                                                                                                                                                                                                              |
| Write with `options.cas`                                                         | Compared with the version the path reads and metadata report                                                                                   | A mismatch is Vault's `400 check-and-set parameter did not match the current version`. Re-read and retry                                                                                                                                                                                                                                                                                               |
| `DELETE secret/data/...`, or `POST secret/delete/...` naming the current version | **Archives** the secret                                                                                                                        | Cicada archives the whole secret, so only the current version can be soft deleted. For an admin, reading it back (with or without `?version=N`) answers `404` with the version's metadata, `deletion_time` set and no data, until undeleted. Its older versions stay readable. A write to the path meanwhile starts a new secret at version 1                                                          |
| `POST secret/undelete/...`                                                       | **Restores** it                                                                                                                                | Meanwhile its old versions and metadata stay readable to admins while the [encryption key](../encryption.md#archiving-keys) is not archived, like Vault's soft delete. To everyone else the archived secret is the [archive's](../access-control/index.md#what-policies-do-not-cover), as on the native API. Every version and the metadata answer the `404` of a missing secret until it is undeleted |
| `POST secret/destroy/...`                                                        | Permanently erases the named versions' data. This requires `secret:purge` (`403 permission denied` otherwise). Without it, soft delete instead | As on Vault, each version stays in the metadata with `destroyed: true`. Reading it back (`?version=N`) answers `404` with its metadata and no data, and no undelete brings it back. The current version is refused, since its value lives on the secret itself. Delete the secret instead. Version numbers never rewind, and a number is never handed out twice                                        |
| `DELETE secret/metadata/...`                                                     | The two-stage delete in one endpoint                                                                                                           | The first call archives the active secret. A second call on the archived secret removes it permanently, which requires `secret:purge` (`403` otherwise)                                                                                                                                                                                                                                                |

Content reads and writes here are recorded in the [audit logs](../audit-logs.md) exactly like their native counterparts.

<details>
<summary>Check-and-set, inheritance, undelete conflicts, and audit targets</summary>

- For an environment without an active secret of its own under the name, the current version is the one the path reads. That is a mapped value's version, an inherited active secret's, or else its own soft-deleted one's. An ancestor's soft-deleted one does not count. `cas=0` ("create only") is therefore refused on a path that reads as existing. A write naming the mapped, inherited (or deleted) version creates the environment's own secret, whose versions start again at 1. Reading a mapped name's version first means consulting its store (cached per mapping), which such a `cas` write does under the name's write lock.
- Writes are serialized inside Core per secret. Two writers sending `cas=N` at once cannot both win, and the loser gets the `400` to re-read and retry. Plain writes are serialized too, so two first writes of a new name both land, as versions 1 and 2, the way Vault accepts both.
- An update's `cas` is checked again on the secret's locked row as it writes. It therefore also holds against writers that don't go through this API. A value saved from the UI, the CLI, or Terraform (or through another Core instance) in between makes the write fail with the same `400`, instead of landing over a version the client never read.
- **Deleted secrets are not inherited.** Only active secrets are read through a child path. A secret soft deleted in `app` is reachable, its old versions and metadata included, only through `app`'s own paths (`secret/data/app/NAME?version=N`, `secret/metadata/app/NAME`). It is never reachable through `app/prod`, so a client granted `app/prod` alone cannot read what was deleted above it. `app/prod`'s own soft-deleted secret stays reachable at its own path, unless an active secret up the tree or a mapping serves the name. The path then reads that one, versions and metadata included. Either way a soft-deleted secret's versions and metadata are served to admins only.
- Deleting checkpoints through the native API follows the destroy rule (the newest checkpoint is refused), so version numbers never rewind there either. A version deleted that way drops out of the metadata, where a destroyed one stays listed.
- While a soft-deleted secret's encryption key is archived, its old versions, its metadata, and the undelete answer `409` until the key is restored.
- If an active secret took the name meanwhile, the undelete's restore adds a ` (restored)` suffix, reported as a Vault warning.
- A secret read records the secret it served. It shows on the secret's page and on the page of the environment holding it, which is an ancestor for an inherited read. An environment map read records the environment and the ancestors it inherits from, so it shows on their pages too. A read that found nothing, or that a mapping served (no stored secret did), records the name in the addressed environment.

</details>

## Authentication

Requests authenticate with the standard `X-Vault-Token` header, in three ways. A Cicada session token is accepted directly as well.

| Method                     | `X-Vault-Token` value or login endpoint                                                                                                                                                                        | Lifetime                                                                                                                                                                                                                                                  | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Static [API key](./api.md) | `<key>:<secret>`, or the bare `K_.._KS_.._S` concatenation                                                                                                                                                     | No lease                                                                                                                                                                                                                                                  | The verified secret is cached for 60 seconds, so polling clients do not pay the bcrypt verification each request. The key's status and both [source IP whitelists](../access-control/index.md#source-ip-whitelists) are still re-checked every request, so revocation applies immediately                                                                                                                                                              |
| AppRole login              | `POST /vault/v1/auth/approle/login` with `role_id` = the API key and `secret_id` = its secret. Returns a short-lived `T_.._T` [API token](./api.md#short-lived-api-tokens) in the standard Vault auth envelope | 1 hour, renewable via `POST /vault/v1/auth/token/renew-self` up to its 24 hour hard cap                                                                                                                                                                   | The lease model AppRole-capable clients (Vault Agent, External Secrets Operator) expect. The durable credential travels only to the login endpoint, and everything else presents the expiring token, revocable via `revoke-self` and inspectable via `lookup-self`. Revocation and key or user disabling apply immediately, since tokens are re-checked every request                                                                                  |
| JWT login                  | `POST /vault/v1/auth/jwt/login` with `{"jwt": "<token>", "role": "<optional>"}`. Returns a Cicada session token as `client_token`                                                                              | The rule's `token_ttl_secs` (or the session ttl). Neither renewable nor revocable, a **batch** token in Vault's terms. `lookup-self` reports it as `type: batch`, so clients that revoke their token after use (External Secrets Operator) leave it alone | Exchanges a token issued by a [trusted issuer](../setup/authentication.mdx#trusted-issuers) (a CI job's or Kubernetes service account's platform token) or by a [login provider with token exchange](../setup/authentication.mdx#oidc-token-exchange) (a user's ID token). This is the way Vault's own JWT auth method works. `vault login -method=jwt`, `hashicorp/vault-action` with `method: jwt`, and Vault Agent's `jwt` auto-auth work unchanged |
| Kubernetes login           | `POST /vault/v1/auth/kubernetes/login` with `{"jwt": "<service account token>", "role": "<rule>"}`. The JWT login under the path Vault's Kubernetes auth method uses                                           | As the JWT login                                                                                                                                                                                                                                          | A pod's projected service account token, verified against a [trusted issuer](../setup/authentication.mdx#trusted-issuers) built from the cluster's keys rather than through the cluster's TokenReview API. `role` names the issuer's rule. External Secrets Operator's `kubernetes` auth, Vault Agent's and the Vault CSI provider's `kubernetes` auto-auth work unchanged (see [below](#reading-cicada-from-external-secrets-operator))               |
| Cicada session token       | The token itself, whether from this login, from `POST /auth/token`, or from the UI's login                                                                                                                     | Its ttl, which `lookup-self` reports                                                                                                                                                                                                                      | Checked like on the request APIs, with the user's whitelist and `enabled`                                                                                                                                                                                                                                                                                                                                                                              |

```bash
# AppRole: the api key logs in once, the short-lived token rides in X-Vault-Token afterwards
curl -X POST https://cicada.example.com/vault/v1/auth/approle/login \
  -d '{"role_id": "K_..._K", "secret_id": "S_..._S"}'
# => {"auth": {"client_token": "T_..._T", "lease_duration": 3600, "renewable": true,
#              "metadata": {"username": "deployer"}, "policies": ["default"], ...},
#     "data": null, "lease_id": "", ...}

curl -H "X-Vault-Token: T_..._T" https://cicada.example.com/vault/v1/secret/data/app/prod/DB_PASSWORD
```

```bash
# JWT: a GitHub Actions job's platform token, exchanged through the issuer's "deploy" rule
curl -X POST https://cicada.example.com/vault/v1/auth/jwt/login \
  -d "{\"jwt\": \"$ACTIONS_ID_TOKEN\", \"role\": \"deploy\"}"
# => {"auth": {"client_token": "eyJ...", "lease_duration": 900, "renewable": false, "token_type": "batch",
#              "metadata": {"role": "deploy", "username": "..."}, "policies": ["default"], ...}}
```

A token that fails authentication gets Vault's `403 permission denied`, and a failed login a `400`, as on Vault. Static API key tokens, AppRole logins, and JWT logins are failure-rate-limited per client IP like every other credential (see [Authentication](../setup/authentication.mdx#sessions)). Once the limit trips, the answer is `429 Too Many Requests`.

<details>
<summary>Login error texts, rate-limit exemptions, cross-site logins, and JWT login rules</summary>

- A failed AppRole login's `400` says `invalid role or secret ID`, as on Vault.
- The rate limit's `429` comes instead of another `403` or `400`, so a client hammering a wrong key can tell them apart. A `T_.._T` token or a Cicada session token presented as `X-Vault-Token` is not counted. Both are high entropy and cost no bcrypt to check, so a wrong or expired one simply gets `403`.
- A login a web browser sends from another site is refused with `403` before anything is counted. That means a `Sec-Fetch-Site` other than `same-origin` or `none`, or else an `Origin` which is not Core's. The logins accept a body of any content type, so a web page could otherwise have its visitors post failing logins and get everybody behind their IP rate limited. Vault clients send neither header.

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

With a [trusted issuer](../setup/authentication.mdx#trusted-issuers) built from the cluster's keys, the operator logs in with its service account token through Vault's Kubernetes auth method. No Cicada credential is stored in the cluster. The issuer is the cluster's token issuer, and its keys are the ones most clusters serve to authenticated callers only. The rule names the service account.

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
- The token is verified against the issuer's keys, not through the cluster's TokenReview API. It stays valid until it expires however its pod fares, so keep the projected token's lifetime and the rule's `token_ttl_secs` short.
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
| Server errors before a token                                 | The logins and the unauthenticated endpoints answer a `5xx` with its top-level message alone in `errors`, with the causes going to Core's log, as Core's own login routes do. The token routes keep the whole message                                                           |
| `LIST`                                                       | Arrives as a custom HTTP method. Its `GET ?list=true` form also works                                                                                                                                                                                                           |
| `POST` vs `PUT`                                              | The CLIs send some documented-as-POST endpoints as `PUT`, and Cicada accepts both                                                                                                                                                                                               |

These quirks are verified against the real `bao` CLI.
