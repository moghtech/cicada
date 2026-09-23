# Vault Compatible API

Cicada Core speaks the HashiCorp Vault / OpenBao API under **`/vault/v1`**. Your secrets appear as one **KV version 2** engine mounted at `secret`, so existing Vault tooling reads and writes them with nothing but `VAULT_ADDR` pointed at your deployment. That includes the `vault` / `bao` CLIs, the official SDKs, [External Secrets Operator](https://external-secrets.io/), Vault Agent templates, and even another Cicada's [Vault secret provider](../secrets.md#secret-providers).

```bash
export VAULT_ADDR="https://cicada.example.com/vault"   # clients append /v1 themselves
export VAULT_TOKEN="your_api_key:your_api_secret"

bao kv get secret/prod/DB_PASSWORD
bao kv put secret/prod/DB_PASSWORD value=new-password
bao kv list secret/prod
```

## Path mapping

KV paths map onto [environments and secrets](../secrets.md): the longest leading part of the path that is an active environment's **path** is the environment, and the rest is the **secret name** (which may itself contain `/`). With environments `app` and `app/prod`, `secret/data/app/prod/DB_PASSWORD` is `DB_PASSWORD` in `app/prod`, and `secret/data/app/db/password` is `db/password` in `app`.

| Vault path | Cicada meaning |
|---|---|
| `secret/data/app/prod/DB_PASSWORD` | The secret `DB_PASSWORD` as `app/prod` sees it (its own, or inherited from `app`), returned as `{"value": ...}` |
| `secret/data/app/prod` | Read-only map of **every** secret `app/prod` sees, inherited ones included, as one name → value object |
| `secret/metadata/app/prod/DB_PASSWORD` | The secret's metadata and version list |
| `LIST secret/metadata/` | The root environments the client can read, as folders |
| `LIST secret/metadata/app` | `app`'s child environments the client can read (`prod/`), plus its own secret names folded at `/` like Vault folders |

Reads see an environment's **effective** secrets: the nearest environment up the tree holding the name wins, like interpolation. Writes, deletes, undeletes and destroys are **local** to the addressed environment: writing `secret/data/app/prod/DB_PASSWORD` creates `app/prod`'s own override, and deleting a name the environment only inherits is a 404 (delete it where it lives). A secret named `prod` or `prod/..` in `app` and a child environment `app/prod` cannot coexist, since the path would always resolve to the child, so Cicada refuses whichever comes second.

Resolution follows the client's grants: of the environments along a path, the longest one the client can read is the one addressed, so an environment a client is not granted never changes how the paths it can use resolve. Listing follows them too: a client granted only `app/prod` sees `app/` at the root and `prod/` under `app`, the way down to what it may read, and nothing else of `app`.

The two read shapes match the **Path** and **Map** modes of Cicada's own secret providers, so a Cicada to Cicada roundtrip through this API needs no configuration.

Cicada secrets hold a single value, so writes send `{"data": {"value": ...}}` (or any single-entry map, non-string values stored as compact JSON). The environment map view is read-only, and the API never creates environments implicitly, since an environment carries its [encryption key](../encryption.md), so unknown names 404 and environments are created over the [native API](./api.md) or UI first.

[Access control](../access-control.md) is identical to the native API, where policies grant environments and writes require `secret_write`.

## Versions, delete, undelete, destroy

KV v2 versioning maps onto Cicada's [checkpoints and archive](../checkpoints.md).

- **Versions** are the secret's checkpoint chain. `?version=N` reads an old one back, and `secret/metadata/<environment>/<name>` lists them with timestamps. Check-and-set is supported, so a write with `options.cas` is rejected unless it names the current version. Such writes are serialized inside Core, so two writers sending `cas=N` at once cannot both win, and the loser gets Vault's usual `400 check-and-set parameter did not match the current version` to re-read and retry.
- **Delete** (`DELETE secret/data/...`, or `POST secret/delete/...` naming the current version) **archives** the secret. Cicada archives the whole secret, so only the current version can be soft deleted.
- **Undelete** (`POST secret/undelete/...`) **restores** it. Old versions of an archived secret stay readable, like Vault's soft delete, and if an active secret took the name meanwhile the restore adds a ` (restored)` suffix, reported as a Vault warning.
- **Destroy** (`POST secret/destroy/...`) permanently deletes the named versions' checkpoints. The current version is refused, since its value lives on the secret itself, so delete the secret instead.
- `DELETE secret/metadata/...` is the two-stage delete in one endpoint. The first call archives the active secret, and a second call on the archived secret removes it permanently.

Content reads and writes here are recorded in the [audit logs](../audit-logs.md) exactly like their native counterparts.

## Authentication

Requests authenticate with the standard `X-Vault-Token` header, in three ways.

- With a **static API key**, the token is a Cicada [API key](./api.md) as `<key>:<secret>`, or the bare `K_.._KS_.._S` concatenation. A verified secret is cached for 60 seconds, so polling clients don't pay the bcrypt verification each request. The key's status and both [source IP whitelists](../access-control.md#source-ip-whitelists) are still re-checked every request, so revocation applies immediately.
- With an **AppRole login**, `POST /vault/v1/auth/approle/login` with `role_id` = the API key and `secret_id` = its secret returns a short-lived `T_.._T` [API token](./api.md#short-lived-api-tokens) in the standard Vault auth envelope, the lease model AppRole-capable clients (Vault Agent, External Secrets Operator) expect. The durable credential travels only to the login endpoint, and everything else presents the expiring token, renewable via `POST /vault/v1/auth/token/renew-self` up to its 24 hour hard cap, revocable via `revoke-self`, and inspectable via `lookup-self`. Revocation and key or user disabling apply immediately, since tokens are re-checked every request.
- With a **JWT login**, the way Vault's own JWT auth method works: `POST /vault/v1/auth/jwt/login` with `{"jwt": "<token>", "role": "<optional>"}` exchanges a token issued by a [trusted issuer](../setup/advanced.mdx#workload-identity) (a CI job's or Kubernetes service account's platform token) or by a [login provider with token exchange](../setup/advanced.mdx#token-exchange) (a user's ID token) for a Cicada session token, returned as `client_token` in the auth envelope. `vault login -method=jwt`, `hashicorp/vault-action` with `method: jwt` and Vault Agent's `jwt` auto-auth work unchanged. `role` is optional (the rules and providers are matched from the token itself); given, it names the workload rule or the login provider to log in through, by name or id, and that rule alone is evaluated, as Vault evaluates the named role, rather than the first rule of the issuer the token matches. A role nothing accepting the token's issuer has answers Vault's `role "…" could not be found`, before the login has any effect. The token lives for the rule's `token_ttl_secs` (or the session ttl) and is neither renewable nor revocable: `lease_duration` reports its lifetime, `renewable` is `false`, and a workload exchanges its next platform token when it needs a new one. Disabling the user refuses it at once. Rejections come back as `400 error validating token: …`.

  A Cicada session token is also accepted directly as `X-Vault-Token`, whether it came from this login, from `POST /auth/token` or from the UI's login. It is checked like on the request APIs (the user's whitelist and `enabled`), and `lookup-self` reports its real ttl.

Any authentication failure returns Vault's `403 permission denied`. All paths are failure-rate-limited per client IP like every other credential (see [Advanced Setup](../setup/advanced.mdx#sessions)), and once the limit trips the answer is `429 Too Many Requests` rather than another `403`, so a client hammering a wrong token can tell them apart. `sys/health`, `sys/seal-status`, and `sys/leader` are unauthenticated as on Vault itself, so load balancer checks and `vault status` work unchanged.

## Reading Cicada from External Secrets Operator

Anything that can read a Vault KV v2 store can read Cicada. An External Secrets Operator `SecretStore` needs only the address, the mount, and a token.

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

## Dialect notes

The surface is one KV v2 mount, so `sys/mounts` management, policies, namespaces, and other engines are not implemented and unsupported paths return 404. Vault reports missing KV paths as `404` with an empty `errors` array, `LIST` arrives as a custom HTTP method (its `GET ?list=true` form also works), and the CLIs send some documented-as-POST endpoints as PUT. Cicada accepts these quirks, verified against the real `bao` CLI.
