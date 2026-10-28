# Audit Logs

Cicada keeps an audit trail of who did what. Each record holds the authenticated client, the IP it connected from, the request method, the resource addressed, and when. Records live in the database and survive the resources they describe.

## What is recorded

Every write and every read that can reveal content leaves a record. Metadata reads do not. Records never store request payloads, so secret values and file contents stay out of the audit logs.

| Event class                                                                                                                                                                                                                                      | Recorded?                                                           | Operation / method examples                                                                                                                             |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Every write**: creates, updates, moves, restores, rotations, and deletes, succeeded or failed. The error message is kept on failures                                                                                                           | yes                                                                 | `Create` / `Update` / `Archive` / `Delete`; `CreateSecret`, `UpdateFilesystem`, `CopyNode`                                                              |
| **Content-revealing reads**: decrypted secret values, file contents, checkpoint contents, and the key material a [`kms`-flagged key](./encryption.md#cicada-as-a-kms) wraps and unwraps. Each call is recorded against the key, refused ones too | yes                                                                 | `Read`; `GetSecret`, `GetNode`, `GetFilesystemFiles`, `VaultKvRead`, `WrapKey`                                                                          |
| **Metadata reads** (listings, info and config lookups, counts, search) and folder reads, which return no file contents                                                                                                                           | no. They fire on every page view and would drown the trail in noise |                                                                                                                                                         |
| **`/auth` writes**: everything that changes how someone can log in or what they may do                                                                                                                                                           | yes                                                                 | the auth request (`CreateApiKey`, `UpdatePassword`) or the flow (`ExternalLoginCallback`, `LinkExternalLogin`, `TokenExchange`, `VaultJwtLogin`)        |
| **Workload user syncs**: users a trusted issuer's rules disable, enable again, or delete                                                                                                                                                         | yes, one record per user                                            | `Update` / `Delete`; `UpdateTrustedIssuer`, `DeleteTrustedIssuer`, `SyncWorkloadUsers`                                                                  |
| **Logins**: one per session or token granted                                                                                                                                                                                                     | yes                                                                 | `Login`; `LoginLocalUser`, `CompleteTotpLogin` / `CompletePasskeyLogin`, `ExternalLoginCallback`, `TokenExchange`, `VaultJwtLogin`, `VaultAppRoleLogin` |
| **Refused logins** (a wrong password, a token no provider accepts) and requests the auth server refuses before they reach Cicada (bad input, a stale session)                                                                                    | no. Core's logs and rate limiting cover them                        |                                                                                                                                                         |

The [Vault compatible API](./ecosystem/vault-api.md) is audited exactly like its native counterparts.

### The auth surface

Everything under `/auth` that changes how someone can log in or what they may do is recorded. A request made with an API key or signing key records the key's user as the actor.

- Sign-ups (the created user is its own actor), password and username changes, 2FA enrollment and removal.
- A passkey login that changed the stored passkey, as an `Update` of the user. This happens when the authenticator advanced its signature counter. Otherwise the login records only itself.
- Linked and unlinked logins (`LinkExternalLogin`, `UnlinkExternalLogin`). API keys and [signing keys](./ecosystem/api.md#signing-keys) created and deleted. A signing key's records target it as a `SigningKey`.
- [Login providers](./setup/authentication.mdx#stored-on-the-database) and [trusted issuers](./setup/authentication.mdx#trusted-issuers) created, updated, and deleted, and the user a workload identity rule's first exchange creates.
- The logins and links on which a provider's [group mapping](./setup/authentication.mdx#oidc-group-mapping) changed a user's groups.

### Workload users

Saving a [trusted issuer](./setup/authentication.mdx#trusted-issuers) brings the users of its rules in line, and each user it changes gets a record of its own. Each change is recorded once, by the write that made it. Neither the sync that follows a save nor a second Core instance starting at the same time adds a duplicate.

| Change                                                                                                            | Actor                  | Method                                                                                 | Record                                                              |
| ----------------------------------------------------------------------------------------------------------------- | ---------------------- | -------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| A saved issuer disables, enables again, or deletes a rule's user                                                  | the admin who saved it | `UpdateTrustedIssuer`, or `DeleteTrustedIssuer`, which deletes the users of every rule | an `Update` or `Delete` targeting the user by its `workload-…` name |
| Core starts and applies every issuer's rules to their users, deleting the users whose rule exists nowhere anymore | `Core` (kind `System`) | `SyncWorkloadUsers`                                                                    | the same, one per user                                              |
| A change of a user's groups alone                                                                                 |                        |                                                                                        | not recorded                                                        |

### Logins

Logins are recorded as `Login` operations, one per session or token granted. The recorded methods are:

- A password login: `LoginLocalUser`, or the request completing its second factor, `CompleteTotpLogin` / `CompletePasskeyLogin`.
- A login through a provider: `ExternalLoginCallback`, or the request completing its second factor.
- The token exchanges of users and workloads: `TokenExchange`, or `VaultJwtLogin` over the Vault API.
- The Vault API's AppRole login minting an [API token](./ecosystem/api.md#short-lived-api-tokens) from an API key: `VaultAppRoleLogin`.

Each login record carries these details:

- The user who logged in is the actor, so a user's page lists their logins.
- The target is the [login provider](./setup/authentication.mdx#external-login) or [trusted issuer](./setup/authentication.mdx#trusted-issuers) the login came through, so their pages list the logins through them. For an AppRole login the target is the API key. A password login has no target.
- Each login records when the credential it issued expires (`login_expires_at`). The Login page and the provider and issuer page sections show it as an **Expires** column, with past expiries dimmed.
- Disabling the user (or a workload's rule or issuer) cuts a credential off earlier than its stamp.

<details>
<summary>Logins through config providers, and Vault token renewals</summary>

- A login provider from the Core config has no id, so its logins are recorded by name. The `target_names` filter finds them.
- An AppRole token's `renew-self` and `revoke-self` are recorded like the native `RenewApiToken` and `RevokeApiToken`, as an `Update` and a `Delete` of the token (`VaultRenewApiToken`, `VaultRevokeApiToken`).

</details>

### Record fields

Each record carries the following fields.

| Field                | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Operation**        | `Read`, the kind of write (`Create`, `Update`, `Archive`, or `Delete`), or `Login`. The two-stage delete is reflected honestly. A delete that archived an active resource records as `Archive`, and only permanent removal as `Delete`.                                                                                                                                                                                                                                                                                        |
| **Method**           | The request, eg. `CreateSecret`, `VaultKvRead`, or `CreateApiKey`.                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| **Actor**            | The user, device, onboarding key, or recovery key (named after the device it recovers) that made the request. Its name is snapshotted at request time, so records outlive the actor and survive renames. Workload identity users appear by their `workload-…` name. Core's own work outside any request has the actor `Core` (kind `System`), which no client can authenticate as.                                                                                                                                             |
| **IP**               | The client IP the request came from, the same address the [source IP whitelists](./access-control/index.md#source-ip-whitelists) check. Behind a reverse proxy that is the forwarded client address, provided the proxy is trusted (see [Client IP and trusted proxies](./setup/advanced.mdx#client-ip-and-trusted-proxies)). Otherwise every record shows the proxy's address. Requests a device tunnels over its websocket carry the IP the connection was opened from. `Core` records `0.0.0.0`, which the UI shows as `-`. |
| **Target**           | The resource addressed, by id and a name snapshot. The snapshot is taken before a delete removes the row, so a deleted user or provider still reads by name. Requests addressing several resources (batch deletes and restores) produce one record each.                                                                                                                                                                                                                                                                       |
| **Environments**     | On secret records, the environment the secret belongs to. On interpolated file reads, the environments interpolated into the contents in the order applied (later ones win on collisions), the ancestors they inherit included. Each carries a name snapshot and the id it resolved to.                                                                                                                                                                                                                                        |
| **Count**            | The number of identical requests the record covers, see [Read dedupe](#read-dedupe). Writes and failed requests always count `1`.                                                                                                                                                                                                                                                                                                                                                                                              |
| **login_expires_at** | On `Login` records, when the credential issued expires. That is the session JWT's TTL, or a workload exchange's rule TTL capped at it, stamped at grant time. Null on every other operation.                                                                                                                                                                                                                                                                                                                                   |

<details>
<summary>Name snapshots, targets, environments, Core's own records, and login expiry estimates</summary>

- `Core` (kind `System`) is the actor of a few records. These are the startup sync of workload users (`SyncWorkloadUsers`), the creation of a new install's [first encryption key](./encryption.md#the-first-key) (a `Create` targeting the key, `CreateFirstEncryptionKey`), the creation of its [init admin](./setup/index.mdx#first-login) from the config (a `Create` targeting the user, and one targeting its signing key when the config gives it one, both `CreateInitAdmin`), and the deletion of an [ephemeral device](./setup/connect-devices.mdx#ephemeral-devices) gone past its window (a `Delete` targeting the device, `DeleteEphemeralDevice`).
- For a login through a login provider, `login_expires_at` is estimated at the provider's callback. The UI redeems the login for its JWT up to 2 minutes later, which then expires that much later.
- A name snapshot is stored whole up to 1024 bytes, which fits every name the API accepts. A longer one, such as a very deep environment path or an over-long name in a failed request, is cut to 1024 bytes. It keeps its beginning, then `…` and 16 hex characters of the full name's SHA-256, so two long names that share their beginning stay apart. The exact `target_names` filter and term search see the cut name.
- File reads and writes always target the individual file, however the request referenced it (id, inode, parent + name, or path). They carry the owning filesystem, so filtering by a filesystem surfaces its files too.
- The folder pair is the exception. `GetFilesystemFiles`, which returns every file under a folder, is one record targeting the filesystem. `SyncFilesystemFiles` records an `Update` of the filesystem besides one record for each file it created, changed, or deleted.
- The two requests addressing a file indirectly target the file as well. A partial write (`UpdateNodeDataBytes`, what FUSE writes use) targets the file it wrote. A `CopyNode` targets the copy it created, so the new file's history starts with the copy that made it.
- A read of a child environment serves what it [inherits](./environments.md#environments), so the ancestors it read through are recorded too. An interpolated file read lists them root first, ahead of the environment inheriting them (`app`, `app/prod`).
- An environment export (`GetEnvironmentEnvFile` / `GetEnvironmentSecrets`, except with `local_only`) or a Vault environment map read keeps the environment as the target, by id even when requested by path. It lists the ancestors as its environments.
- A Vault secret read records the secret it served, with the environment holding it. For an inherited secret that is the ancestor.
- A read interpolated with different environments reveals different secrets, so it records apart from the plain read and from other sets.
- Filtering by an environment surfaces its secrets' requests, the file reads interpolated with it, and the reads of its descendants that inherited from it.

</details>

## Read dedupe

A device serving a FUSE mount can read the same file hundreds of times an hour. To keep the trail useful, **repeated successful reads of the same resource by the same client from the same IP within a one hour window collapse into one record** with an incremented count. `created_at` is the first read in the window and `updated_at` the latest. A read from a second IP gets a record of its own, so a new source address never hides in another record's count. Writes and failed requests always record one row each.

```toml title="core.config.toml"
audit_read_dedupe_disabled = true # CICADA_AUDIT_READ_DEDUPE_DISABLED: record every read as its own row
```

## Retention

Records are kept **90 days** by default, then pruned by a background task. `0` keeps the trail forever.

```toml title="core.config.toml"
audit_log_retention_days = 90 # CICADA_AUDIT_LOG_RETENTION_DAYS
```

<details>
<summary>Pruning schedule, batch size, and deduped records</summary>

- The task runs once at startup and then hourly. It deletes in batches of 10,000 rows, oldest first over the `created_at` index, so a large backlog never holds a long lock on the table every request writes to. Each pass logs its total.
- Deduped records age out by `created_at`, the first read in their window, like every other row. A repeat read after that opens a fresh one.

</details>

## Viewing the trail

The logs require [`log:read`](./access-control/roles-and-capabilities.md#audit-log), on the UI's **Logs** page or over the `ListLogs` API, newest first. The dashboard also charts them per day and ranks the busiest clients, methods, filesystems, and environments via `GetActivity`.

An admin sees every record. Another client sees the records of the resources its other capabilities list, its own records, and the logins and failed requests of the principals it reaches. The dashboard counts the same records. A record shows when the client holds the capability for its target.

| Record about                                                  | Shown by                                                                                                                                    |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| An environment                                                | `environment:list` on it                                                                                                                    |
| A secret, a read of its environment's secrets, its checkpoints | `secret:list` on the environment. A read interpolating or exporting an environment shows to the listers of every environment it revealed |
| A secret mapping                                              | `mapping:list` on its environment                                                                                                           |
| A filesystem                                                  | `filesystem:list` on it                                                                                                                     |
| A file, its checkpoints                                       | `file:list` on the whole filesystem. A [path entry](./access-control/index.md#filesystem-path-entries) shows no records                               |
| An encryption key, a provider                                 | `encryption_key:list`, `provider:list` on it                                                                                                |
| A user, their API keys, tokens, signing keys, and logins      | `user:read` reaching the user. Admin users' records stay with admins                                                                        |
| A device, its recovery keys                                   | `device:list` reaching the device                                                                                                           |
| An onboarding key                                             | `onboarding_key:list` reaching it                                                                                                           |
| A policy                                                      | `policy:read` reaching it                                                                                                                   |
| A role                                                        | `role:read`                                                                                                                                 |
| A failed request naming no target                             | Reaching its actor, by `user:read`, `device:list`, or `onboarding_key:list`                                                                 |
| Core's own work, such as the startup sync of workload users   | `user:read` on every group                                                                                                                  |
| A login provider, a trusted issuer                            | Admins only                                                                                                                                 |

- The records of a purged mapping, checkpoint, or credential show to admins alone. Their target is gone, so nothing says which environment, filesystem, or user they belonged to.
- The `targets`, `involving`, and other filters apply on top. A filter never widens what the client sees.

| `ListLogs` param                        | Matches                                                                                                                                                                                                                     |
| --------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `operations`                            | `Read`, `Create`, `Update`, `Archive`, `Delete`, `Login`                                                                                                                                                                    |
| `actors`                                | user, device, and onboarding key ids                                                                                                                                                                                        |
| `targets`                               | resource ids. A filesystem matches its files. An environment matches its secrets, the reads interpolated with it, and its descendants' reads inheriting from it.                                                            |
| `involving`                             | a resource as actor or as target. This is how a device page lists the device's own requests next to the ones that changed it                                                                                                |
| `target_kinds`                          | target kinds (`Node`, `Secret`, `Policy`, `Role`, `LoginProvider`, ...)                                                                                                                                                     |
| `target_names`                          | target names, exactly, for the login providers from the Core config, which have no id. Combine with `target_kinds`, since names are only unique within a kind.                                                              |
| `ips`                                   | CIDR ranges and bare IPs. `["10.0.0.0/8", "2001:db8::/32"]` lists the requests from either range. IPv4-mapped entries (`::ffff:10.0.0.0/104`) match as their IPv4 form, like the recorded IPs. An invalid entry is a `400`. |
| `methods`                               | methods, exactly (`GetNode`, `CreateSecret`). This is what the dashboard's method ranking links with                                                                                                                        |
| `failed`                                | `true` lists the failed requests alone, the ones the dashboard counts as errors. `false` lists the successful ones. Unset lists both                                                                                        |
| `terms`                                 | case-insensitive substrings of the method, actor name, target name, IP and, on failed requests, the error message (its first 1024 characters)                                                                               |
| `limit`, `page`, `sort_by`, `sort_desc` | the usual [pagination and sorting](./ecosystem/api.md#pagination-search-and-sorting), at most 1000 entries per page. `limit: 0` and larger limits page by 1000. `sort_by` accepts `CreatedAt` (the default) or `Method`.    |

```bash
curl https://cicada.example.com/read \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "type": "ListLogs", "params": { "operations": ["Delete"], "failed": true, "ips": ["10.0.0.0/8"], "terms": ["prod"] } }'
```

In the UI:

- **Logs** page: every record, with the filters above and a status filter (**All statuses** / **Failed** / **Succeeded**). It has no date window, so it lists every failure kept, newest first.
- **Login** page (sidebar): the logins alone. Each login provider's and trusted issuer's page lists the requests that touched it, the logins through it first of all.
- **Bell** (topbar, `log:read`): the latest writes to the environments, filesystems, and encryption keys the client sees, newest first. These are the creates, updates, archives, and deletes of them, of their secrets, mappings, files, and checkpoints, and of their providers, with failed ones carrying their error. Each entry shows what was done and when, to what, and by whom, linked to its page. Writes on the access side (users, logins, devices, policies, roles, keys, and tokens) stay on the Logs page. A dot marks writes by someone else (another user, a device, Core itself) since the dropdown was last opened, remembered per user and browser. Your own writes never light it. **Show all** opens the Logs page filtered the same way.
- **Dashboard** links: the **Errors** figure and each `failed` count in its rankings open the Logs page filtered to failures. The filter is narrowed to the user, device, onboarding key, filesystem, environment, or method, so an error the dashboard counts is a click from its message.
- **Status** column: a failed request's error message, the one the caller got, next to the `Error` badge. An error echoing what the request sent is cut to its first 4 KiB. The column cuts the text, with the full text on hover. Under the **Failed** filter a search term finds one kind of error (`in use`, `not found`), matching the message rather than the HTTP status.
