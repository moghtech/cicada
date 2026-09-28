# Vault Compatible API

Cicada Core speaks the HashiCorp Vault / OpenBao API under **`/vault/v1`**. Your secrets appear as one **KV version 2** engine mounted at `secret`, so existing Vault tooling reads and writes them with nothing but `VAULT_ADDR` pointed at your deployment. That includes the `vault` / `bao` CLIs, the official SDKs, [External Secrets Operator](https://external-secrets.io/), Vault Agent templates, and even another Cicada's [Vault secret provider](../secrets.md#secret-providers), though between two Cicada Cores the native [Cicada secret provider](../secrets.md#cicada-secrets) serves more.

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
| `secret/data/app/prod` | Read-only map of every secret **stored in Cicada** that `app/prod` sees, inherited ones included, as one name → value object |
| `secret/metadata/app/prod/DB_PASSWORD` | The secret's metadata and version list (read-only) |
| `LIST secret/metadata/` | The root environments the client can read, as folders |
| `LIST secret/metadata/app` | `app`'s child environments the client can read (`prod/`), plus its own secret names folded at `/` like Vault folders |

Reads see an environment's **effective** secrets: the nearest environment up the tree storing the name wins. The KV surface serves secrets stored in Cicada only. Values an environment resolves through [secret mappings](../secrets.md#secret-providers) have no versions or metadata here, so they are not read, listed or included in the environment map, and they do not shadow stored ones: if `app/prod` resolves `DB_PASSWORD` through a mapping while `app` stores `DB_PASSWORD`, interpolation and env-file exports serve the mapping's value, but `secret/data/app/prod/DB_PASSWORD` serves `app`'s.

Writes, deletes, undeletes and destroys are **local** to the addressed environment: writing `secret/data/app/prod/DB_PASSWORD` creates `app/prod`'s own override, and deleting a name the environment only inherits is a 404 (delete it where it lives). A secret named `prod` or `prod/..` in `app` and a child environment `app/prod` cannot coexist, since the path would always resolve to the child, so Cicada refuses whichever comes second.

Resolution follows the client's grants: of the environments along a path, the longest one the client can read is the one addressed, so an environment a client is not granted never changes how the paths it can use resolve. Listing follows them too: a client granted only `app/prod` sees `app/` at the root and `prod/` under `app`, the way down to what it may read, and nothing else of `app`. The way down passes through environments in between as well: granted `app` and `app/prod/x` but not `app/prod`, `LIST secret/metadata/app/prod` lists `x/`.

A client whose policies grant it particular environments cannot probe which other environments exist. A path under no environment at all gets the same `403 Permission denied` as a path under an environment it is not granted, and for an ungranted environment the `403` comes before anything else about the request is checked (a missing secret name, the body, the method). Unscoped clients (admins, and policies with all environments) see every environment anyway and get a plain `404` for a missing one.

The two read shapes match the **Path** and **Map** modes of Cicada's own secret providers, so another Cicada's Vault secret provider reads this API with no further configuration. Between Cicada Cores, prefer the [Cicada secret provider](../secrets.md#cicada-secrets), which reads this Core's native API instead. It serves an environment's full resolved view, the values of its secret mappings included, reads an environment without secrets as an empty map where the map view here answers `404`, and follows changes through this Core's own fingerprint, where a Vault provider's Map mode finds no environment level metadata here to detect them with.

Cicada secrets hold a single value, so writes send `{"data": {"value": ...}}` (or another single-entry map, non-string values stored as compact JSON). A map of more than one entry is refused with `400` rather than storing one field and dropping the rest, so `vault kv put secret/app/db value=pw username=admin` fails instead of losing `username`. `PATCH` writes like `PUT`, since merging into a single value replaces it. The environment map view is read-only, and the API never creates environments implicitly, since an environment carries its [encryption key](../encryption.md), so a path under no environment is refused (`404`, or the `403` above for a scoped client) and environments are created over the [native API](./api.md) or UI first.

[Access control](../access-control.md) is identical to the native API, where policies grant environments and writes require `secret_write`.

## Versions, delete, undelete, destroy

KV v2 versioning maps onto Cicada's [checkpoints and archive](../checkpoints.md).

- **Versions** are the secret's checkpoint chain. `?version=N` reads an old one back, `?version=0` (or no version) reads the current one as on Vault, and `secret/metadata/<environment>/<name>` lists them with timestamps.
- **Check-and-set** is supported, so a write with `options.cas` is rejected unless it names the current version, the one reads and metadata report for the path. For an environment without an active secret of its own under the name, that is the secret it sees up the tree, an inherited active one or else its own soft-deleted one (an ancestor's soft-deleted one does not count). So `cas=0` ("create only") is refused on a path that reads as existing, and a write naming the inherited (or deleted) version creates the environment's own secret, whose versions start again at 1. Writes are serialized inside Core per secret, so two writers sending `cas=N` at once cannot both win, and the loser gets Vault's usual `400 check-and-set parameter did not match the current version` to re-read and retry. Plain writes are serialized too, so two first writes of a new name both land, as versions 1 and 2, the way Vault takes both.
- **Delete** (`DELETE secret/data/...`, or `POST secret/delete/...` naming the current version) **archives** the secret. Cicada archives the whole secret, so only the current version can be soft deleted. Reading that version back (`?version=N`) answers `404` with the version's metadata, `deletion_time` set, and no data, as Vault does, until the secret is undeleted. A write to the path meanwhile starts a new secret at version 1.
- **Undelete** (`POST secret/undelete/...`) **restores** it. Old versions of an archived secret stay readable while its [encryption key](../encryption.md#deleting-is-archiving) is not archived, like Vault's soft delete (an archived key answers `409`, for the reads and the undelete, until it is restored), and if an active secret took the name meanwhile the restore adds a ` (restored)` suffix, reported as a Vault warning.
- **Deleted secrets are not inherited.** Only active secrets are read through a child path. A secret soft deleted in `app` is reachable, its old versions and metadata included, only through `app`'s own paths (`secret/data/app/NAME?version=N`, `secret/metadata/app/NAME`), never through `app/prod`, so a client granted `app/prod` alone cannot read what was deleted above it. `app/prod`'s own soft-deleted secret stays reachable at its own path, unless `app` holds an active secret of the same name, which the path then reads, versions and metadata included.
- **Destroy** (`POST secret/destroy/...`) permanently deletes the named versions' checkpoints. The current version is refused, since its value lives on the secret itself, so delete the secret instead. Deleting checkpoints through the native API follows the same rule (the newest checkpoint is refused), so version numbers never rewind and a number is never handed out twice.
- `DELETE secret/metadata/...` is the two-stage delete in one endpoint. The first call archives the active secret, and a second call on the archived secret removes it permanently.

Content reads and writes here are recorded in the [audit logs](../audit-logs.md) exactly like their native counterparts. A secret read records the secret it served, so it shows on the secret's page and on the page of the environment holding it, which is an ancestor for an inherited read. An environment map read records the environment and the ancestors it inherits from, so it shows on their pages too, and a read that found nothing records the name in the addressed environment.

## Authentication

Requests authenticate with the standard `X-Vault-Token` header, in three ways.

- With a **static API key**, the token is a Cicada [API key](./api.md) as `<key>:<secret>`, or the bare `K_.._KS_.._S` concatenation. A verified secret is cached for 60 seconds, so polling clients don't pay the bcrypt verification each request. The key's status and both [source IP whitelists](../access-control.md#source-ip-whitelists) are still re-checked every request, so revocation applies immediately.
- With an **AppRole login**, `POST /vault/v1/auth/approle/login` with `role_id` = the API key and `secret_id` = its secret returns a short-lived `T_.._T` [API token](./api.md#short-lived-api-tokens) in the standard Vault auth envelope, the lease model AppRole-capable clients (Vault Agent, External Secrets Operator) expect. The durable credential travels only to the login endpoint, and everything else presents the expiring token, renewable via `POST /vault/v1/auth/token/renew-self` up to its 24 hour hard cap, revocable via `revoke-self`, and inspectable via `lookup-self`. Revocation and key or user disabling apply immediately, since tokens are re-checked every request.
- With a **JWT login**, the way Vault's own JWT auth method works: `POST /vault/v1/auth/jwt/login` with `{"jwt": "<token>", "role": "<optional>"}` exchanges a token issued by a [trusted issuer](../setup/advanced.mdx#workload-identity) (a CI job's or Kubernetes service account's platform token) or by a [login provider with token exchange](../setup/advanced.mdx#token-exchange) (a user's ID token) for a Cicada session token, returned as `client_token` in the auth envelope. `vault login -method=jwt`, `hashicorp/vault-action` with `method: jwt` and Vault Agent's `jwt` auto-auth work unchanged. `role` is optional (the rules and providers are matched from the token itself); given, it names the workload rule or the login provider to log in through, by name or id, and that rule alone is evaluated, as Vault evaluates the named role, rather than the first rule of the issuer the token matches. A role nothing accepting the token's issuer has answers Vault's `role "…" could not be found`, before the login has any effect. The token lives for the rule's `token_ttl_secs` (or the session ttl) and is neither renewable nor revocable: `lease_duration` reports its lifetime, `renewable` is `false`, and a workload exchanges its next platform token when it needs a new one. Disabling the user refuses it at once, which for a workload means disabling its rule or trusted issuer (one in the Core config takes a restart of Core). Narrowing the rule's claims does not: a token already issued lives out its lifetime (see [Workload identity](../setup/advanced.mdx#workload-identity)). A user logging in through a login provider is refused while they have a second factor enrolled and **Skip 2FA for external logins** turned off (it is on by default, see [Two-factor authentication](../setup/advanced.mdx#two-factor-authentication)), since the login cannot ask for it. Rejections come back as `400 error validating token: …`.

  A Cicada session token is also accepted directly as `X-Vault-Token`, whether it came from this login, from `POST /auth/token` or from the UI's login. It is checked like on the request APIs (the user's whitelist and `enabled`), and `lookup-self` reports its real ttl.

Any authentication failure returns Vault's `403 permission denied`. Static API key tokens, AppRole logins and JWT logins are failure-rate-limited per client IP like every other credential (see [Advanced Setup](../setup/advanced.mdx#sessions)), and once the limit trips the answer is `429 Too Many Requests` rather than another `403` or `400`, so a client hammering a wrong key can tell them apart. A `T_.._T` token or a Cicada session token presented as `X-Vault-Token` is not counted: both are high entropy and cost no bcrypt to check, so a wrong or expired one simply gets `403`. `sys/health`, `sys/seal-status`, and `sys/leader` are unauthenticated as on Vault itself, so load balancer checks and `vault status` work unchanged.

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

The surface is one KV v2 mount, so `sys/mounts` management, policies, namespaces, and other engines are not implemented. Paths outside it return `404`, and unsupported methods on its paths `405`.

Secret metadata is read-only. `GET secret/metadata/...` reports fixed settings (`cas_required: false`, `max_versions: 0`, `delete_version_after: 0s`, `custom_metadata: null`), and metadata writes (`POST`/`PUT`/`PATCH secret/metadata/...`, i.e. `vault kv metadata put` / `patch`) answer `405`. So per-secret custom metadata, version limits and `cas_required` cannot be set, and External Secrets Operator's PushSecret, which tags the secrets it writes through custom metadata, is unsupported; its reading side works.

Vault reports missing KV paths as `404` with an empty `errors` array, `LIST` arrives as a custom HTTP method (its `GET ?list=true` form also works), and the CLIs send some documented-as-POST endpoints as PUT. Cicada accepts these quirks, verified against the real `bao` CLI.
