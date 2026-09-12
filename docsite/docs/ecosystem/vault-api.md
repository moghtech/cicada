# Vault Compatible API

Cicada Core speaks the HashiCorp Vault / OpenBao API, served under **`/vault/v1`**. Your secrets appear as a single **KV version 2** secrets engine mounted at `secret`, so existing Vault tooling reads and writes Cicada secrets with nothing but `VAULT_ADDR` pointed at your deployment. That tooling includes the `vault` / `bao` CLIs, the official SDKs, [External Secrets Operator](https://external-secrets.io/), Vault Agent templates, and even another Cicada's [Vault secret provider](../secrets.md#secret-providers).

```bash
export VAULT_ADDR="https://cicada.example.com/vault"   # clients append /v1 themselves
export VAULT_TOKEN="your_api_key:your_api_secret"

bao kv get secret/prod/DB_PASSWORD
bao kv put secret/prod/DB_PASSWORD value=new-password
bao kv list secret/prod
```

## Path mapping

KV paths map onto [environments and secrets](../secrets.md), where the first path segment is the **environment** and the rest is the **secret name** (which may itself contain `/`).

| Vault path | Cicada meaning |
|---|---|
| `secret/data/prod/DB_PASSWORD` | The secret `DB_PASSWORD` in environment `prod`, returned as `{"value": ...}` |
| `secret/data/prod` | Read-only map of **every** secret in `prod`, as one name → value object |
| `secret/metadata/prod/DB_PASSWORD` | The secret's metadata and version list |
| `LIST secret/metadata/` | The environments the client can read, as folders |
| `LIST secret/metadata/prod` | The secret names in `prod`, folded at `/` like Vault folders |

The two data read shapes intentionally match the **Path** and **Map** modes of Cicada's own secret providers. A secret read at `data/<environment>/<name>` returns its value under the `value` field, and `data/<environment>` returns the whole environment as one map, so a Cicada to Cicada roundtrip through this API needs no configuration.

Cicada secrets hold a single value, so writes send `{"data": {"value": ...}}` (or any single-entry map, and non-string values are stored as compact JSON). The environment map view is read-only, and the API never creates environments implicitly, since an environment carries its [encryption key](../encryption.md), so unknown environment names 404 and environments are created over the [native API](./api.md) or UI first.

[Access control](../access-control.md) is identical to the native API, where policies grant environments and writes require `secret_write`.

## Versions, delete, undelete, destroy

KV v2 versioning maps onto Cicada's [checkpoints and archive](../checkpoints.md).

- **Versions** are the secret's checkpoint chain. `?version=N` reads an old version back, and `secret/metadata/<environment>/<name>` lists them with timestamps. Check-and-set is supported, so a write with `options.cas` is rejected unless it names the current version. `cas` writes to the same secret are serialized inside Core, so two writers sending `cas=N` at once cannot both win, and the loser gets Vault's usual `400 check-and-set parameter did not match the current version` and can re-read and retry.
- **Delete** (`DELETE secret/data/...`, or `POST secret/delete/...` naming the current version) **archives** the secret. Cicada archives the whole secret, so only the current version can be soft deleted.
- **Undelete** (`POST secret/undelete/...`) **restores** it. Old versions of an archived secret stay readable, like Vault's soft delete, and if an active secret took the name in the meantime, the restore renames with a ` (restored)` suffix, reported as a Vault warning.
- **Destroy** (`POST secret/destroy/...`) permanently deletes the named versions' checkpoints. The current version is refused, since its value lives on the secret itself, so delete the secret instead.
- `DELETE secret/metadata/...` is the two-stage delete in one endpoint. The first call archives the active secret, and a second call on the archived secret removes it permanently.

Content reads and every write through this API are recorded in the [audit logs](../audit-logs.md) exactly like their native counterparts.

## Authentication

Requests authenticate with the standard `X-Vault-Token` header, in two ways.

- With a **static API key**, the token is a Cicada [API key](./api.md) as `<key>:<secret>`, or the bare `K_.._KS_.._S` concatenation. A verified secret is cached for 60 seconds, so polling clients don't pay the bcrypt verification per request. The key's status, its [source IP whitelist](../access-control.md#source-ip-whitelists) and the user's are still re-checked on every request, so revocation and whitelist changes apply immediately.
- With an **AppRole login**, `POST /vault/v1/auth/approle/login` with `role_id` = the API key and `secret_id` = its secret returns a short-lived `T_.._T` [API token](./api.md#short-lived-api-tokens) in the standard Vault auth envelope, which is the lease model AppRole-capable clients (Vault Agent, External Secrets Operator) expect. The durable credential only travels to the login endpoint, and everything else presents the expiring token, renewable via `POST /vault/v1/auth/token/renew-self` (up to its 24 hour hard cap), revocable immediately via `revoke-self`, and inspectable via `lookup-self`. Token revocation and key or user disabling apply immediately, since tokens are re-checked on every request.

Any authentication failure returns Vault's `403 permission denied`. Both paths are failure-rate-limited per client IP like every other credential in Cicada (see [Advanced Setup](../setup/advanced.mdx#sessions)). Once the limit trips, the request is answered with `429 Too Many Requests` rather than another `403`, so a client that hammers a wrong token can tell the two apart. `sys/health`, `sys/seal-status`, and `sys/leader` are unauthenticated, like on Vault itself, so load balancer health checks and `vault status` work unchanged.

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

The surface is one KV v2 mount, so `sys/mounts` management, policies, namespaces, and other secrets engines are not implemented, and unsupported paths return 404. Vault reports missing KV paths as `404` with an empty `errors` array, `LIST` arrives as a custom HTTP method (its `GET ?list=true` equivalent also works), and the CLIs send some documented-as-POST endpoints as PUT. Cicada accepts all of these quirks, verified against the real `bao` CLI.
