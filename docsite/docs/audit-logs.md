# Audit Logs

Cicada keeps an audit trail of who did what, recording the authenticated client, the IP it connected from, the request method, the resource addressed, and when. Records live in the database and survive the resources they describe.

## What is recorded

**Every write** is recorded, creates, updates, moves, restores, rotations and deletes, succeeded or failed, with the error message kept on failures.

**Reads are recorded only when they can return sensitive content**, meaning decrypted secret values, file contents, and checkpoint contents. Metadata reads (listings, info and config lookups, counts, search) fire on every page view and would drown the trail in noise, so they are not recorded, nor are folder reads, which return no file contents. The [Vault compatible API](./ecosystem/vault-api.md) is audited exactly like its native counterparts.

**The auth surface's writes are recorded too**: everything under `/auth` that changes how someone can log in or what they may do. Sign-ups (the created user is its own actor), password and username changes, 2FA enrollment and removal, linked and unlinked logins, API keys created and deleted, [login providers](./setup/advanced.mdx#stored-login-providers) and [trusted issuers](./setup/advanced.mdx#workload-identity) created, updated and deleted, the user a workload identity rule's first exchange creates, and the logins on which a provider's [group mapping](./setup/advanced.mdx#oidc-group-mapping) changed a user's groups or admin flag. The method is the auth request (`CreateApiKey`, `UpdatePassword`) or the flow (`ExternalLoginCallback`, `TokenExchange`, `VaultJwtLogin`); a provider or issuer request made with an API key records the key's user as the actor. A request the auth server refuses before it reaches Cicada, such as bad input or a stale session, leaves no record.

**Logins are recorded** as `Login` operations, one per session or token granted: a password login (`LoginLocalUser`, or the request completing its second factor, `CompleteTotpLogin` / `CompletePasskeyLogin`), a login through a provider (`ExternalLoginCallback`, or the request completing its second factor), and the token exchanges of users and workloads (`TokenExchange`, or `VaultJwtLogin` over the Vault API). The user who logged in is the actor, so a user's page lists their logins; the target is the [login provider](./setup/advanced.mdx#stored-login-providers) or [trusted issuer](./setup/advanced.mdx#workload-identity) the login came through, so their pages list the logins through them (a password login has no target). A provider or issuer from the Core config has no id, so its logins are recorded by name, which the `target_names` filter finds. Refused logins (a wrong password, a token no provider accepts) are not recorded; Core's logs and rate limiting cover them.

Records never store request payloads, so secret values and file contents stay out of the audit logs.

Each record carries the following fields.

- **Operation** is `Read`, the kind of write, `Create`, `Update`, `Archive`, or `Delete`, or `Login`. The two-stage delete is reflected honestly, so a delete that archived an active resource records as `Archive`, and only permanent removal as `Delete`.
- **Method** is the request, eg. `CreateSecret`, `VaultKvRead` or `CreateApiKey`.
- **Actor** is the user, device, onboarding key, or recovery key (named after the device it recovers) that made the request, with its name snapshotted at request time, so records outlive the actor and survive renames. Workload identity users appear by their `workload-…` name.
- **IP** is the client IP the request came from, the same address the [source IP whitelists](./access-control.md#source-ip-whitelists) check. Behind a reverse proxy that is the forwarded client address, provided the proxy is trusted (see [Client IP and trusted proxies](./setup/advanced.mdx#client-ip-and-trusted-proxies)), otherwise every record shows the proxy's address. Requests a device tunnels over its websocket carry the IP the connection was opened from.
- **Target** is the resource addressed, by id and a name snapshot (taken before a delete removes the row, so a deleted user or provider still reads by name). Requests addressing several resources (batch deletes and restores) produce one record each. File reads and writes always target the individual file, however the request referenced it (id, inode, parent + name, or path), and carry the owning filesystem, so filtering by a filesystem surfaces its files too. That holds for the two requests addressing a file indirectly. A partial write (`UpdateNodeDataBytes`, what FUSE writes use) targets the file it wrote, and a `CopyNode` targets the copy it created, so the new file's history starts with the copy that made it.
- **Environments** are, on secret records, the environment the secret belongs to, and on interpolated file reads, the environments interpolated into the contents in the order applied (later ones win on collisions). A read of a child environment serves what it [inherits](./secrets.md#environments), so the ancestors it read through are recorded too: an interpolated file read lists them root first ahead of the environment inheriting them (`app`, `app/prod`), and an environment export (`GetEnvironmentEnvFile` / `GetEnvironmentSecrets`, except with `local_only`) or a Vault environment map read keeps the environment as the target, by id even when requested by path, and lists its ancestors here. A Vault secret read records the secret it served, with the environment holding it, which is the ancestor for an inherited one. Each carries a name snapshot and the id it resolved to. A read interpolated with different environments reveals different secrets, so it records apart from the plain read and from other sets. Filtering by an environment surfaces its secrets' requests, the file reads interpolated with it, and the reads of its descendants that inherited from it.

## Read dedupe

A device serving a FUSE mount can read the same file hundreds of times an hour. To keep the trail useful, **repeated successful reads of the same resource by the same client from the same IP within a one hour window collapse into one record** with an incremented count, `created_at` being the first read in the window and `updated_at` the latest. A read from a second IP gets a record of its own, so a new source address never hides in another record's count. Writes and failed requests always record one row each.

To record every read as its own row instead, set `audit_read_dedupe_disabled = true` (env `CICADA_AUDIT_READ_DEDUPE_DISABLED`) in the Core config.

## Retention

Records are kept **90 days** by default, then pruned by a background task. Tune with `audit_log_retention_days` (env `CICADA_AUDIT_LOG_RETENTION_DAYS`), where `0` keeps the trail forever.

The task runs once at startup and then hourly, deleting in batches of 10,000 rows (oldest first, over the `created_at` index) so a large backlog never holds a long lock on the table every request writes to. Each pass logs its total. Deduped records age out by `created_at`, the first read in their window, like every other row, and a repeat read after that opens a fresh one.

## Viewing the trail

The logs are **admin-only**, in the **Logs** tab of the Access page (the dashboard also charts them per day and ranks the busiest clients, methods, filesystems and environments via `GetActivity`), or over the `ListLogs` API. The **Login** tab lists the logins alone, and each login provider's and trusted issuer's page the requests that touched it, the logins through it first of all. Both filter by operation, actor, target (a filesystem matching its files, an environment its secrets, the reads interpolated with it and its descendants' reads inheriting from it), a resource involved as either (`involving`, which is how a device page lists the device's own requests next to the ones that changed it), target kind, target name (`target_names`, exact, for the providers and issuers from the Core config, which have no id), and client IP, with term search over method, actor name, target name, and IP, plus the usual [pagination and sorting](./ecosystem/api.md#pagination-search-and-sorting) (`sort_by` takes `CreatedAt`, the default, or `Method`).

The IP filter (`ips`) takes CIDR ranges and bare IPs, and matches records whose IP lies within any of them, so `["10.0.0.0/8", "2001:db8::/32"]` lists the requests from either range. IPv4-mapped entries (`::ffff:10.0.0.0/104`) match as their IPv4 form, like the recorded IPs, and an invalid entry is a `400`.

```bash
curl https://cicada.example.com/read \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "type": "ListLogs", "params": { "operations": ["Delete"], "ips": ["10.0.0.0/8"], "terms": ["prod"] } }'
```
