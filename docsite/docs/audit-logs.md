# Audit Logs

Cicada keeps an audit trail of who did what, recording the authenticated client, the request method, the resource it addressed, and when. Records live in the database alongside everything else and survive the resources they describe.

## What is recorded

**Every write** is recorded, covering creates, updates, moves, restores, rotations, and deletes, whether they succeeded or failed (failed requests keep the error message on the record).

**Reads are recorded only when they can return sensitive content**, meaning decrypted secret values, file contents, and checkpoint contents. Metadata reads, such as listings, info and config lookups, counts, and search, fire on every page view and would drown the trail in noise, so they are not recorded. Neither are folder reads, which return no file contents. The same rules apply to the [Vault compatible API](./ecosystem/vault-api.md), whose content reads and writes are audited exactly like their native counterparts.

Records never store request payloads, so secret values and file contents stay out of the audit logs.

Each record carries the following fields.

- **Operation** is `Read`, or the kind of write, which is `Create`, `Update`, `Archive`, or `Delete`. The two-stage delete is reflected honestly, so a delete request that archived an active resource records as `Archive`, and only permanent removal records as `Delete`.
- **Method** is the request, eg. `CreateSecret` or `VaultKvRead`.
- **Actor** is the user, device, or onboarding key that made the request, with its name snapshotted at request time, so records outlive the actor and survive renames.
- **Target** is the resource addressed, by id and a name snapshot. Requests addressing several resources (batch deletes and restores) produce one record per resource. File reads and writes always target the individual file, however the request referenced it (id, inode, parent + name, or path), and carry the owning filesystem, so filtering by a filesystem surfaces the operations on its files too. That holds for the two requests that address a file indirectly. A partial write (`UpdateNodeDataBytes`, what FUSE writes use) targets the file it wrote, not its filesystem, and a `CopyNode` targets the copy it created, so the new file's history starts with the copy that made it.
- **Environments** are, on secret records, the environment the secret belongs to, and on interpolated file reads, the environments whose secrets were interpolated into the contents, in the order the request applied them (later environments win on name collisions). Each carries a name snapshot and the id it resolved to. A read interpolated with different environments reveals different secrets, so it records apart from the plain read and from other environment sets. Filtering by an environment surfaces its secrets' requests and the file reads interpolated with it alongside its own records.

## Read dedupe

A device serving a FUSE mount can read the same file hundreds of times an hour. To keep the trail useful, **repeated successful reads of the same resource by the same client within a one hour window collapse into one record** with an incremented count, where `created_at` is the first read in the window and `updated_at` the latest. Writes and failed requests always record one row per request.

To record every read as its own row instead, set `audit_read_dedupe_disabled = true` (env `CICADA_AUDIT_READ_DEDUPE_DISABLED`) in the Core config.

## Retention

Records are kept for **90 days** by default, then pruned by a background task in Core. Tune with `audit_log_retention_days` (env `CICADA_AUDIT_LOG_RETENTION_DAYS`) in the Core config, where `0` keeps the trail forever.

The task runs once at startup and then hourly, deleting in batches of 10,000 rows (oldest first, over the `created_at` index) so a large backlog never holds a long lock on the table every request writes to. Each pass logs the total it pruned. Deduped read records age out by `created_at`, the first read in their window, exactly like every other row, and a repeat read after the record is gone opens a fresh one.

## Viewing the trail

The logs are **admin-only**, in the **Logs** tab of the Access page in the UI (the dashboard also charts them per day and ranks the busiest clients, methods, filesystems and environments, via the `GetActivity` API), or over the `ListLogs` API. Both filter by operation, actor, target (a filesystem matching its files, an environment its secrets and the file reads interpolated with it), and target kind, with term search over the method, actor name, and target name, and the usual [pagination and sorting](./ecosystem/api.md#pagination-search-and-sorting) (`sort_by` takes `CreatedAt`, the default, most recent first, or `Method`).

```bash
curl https://cicada.example.com/read \
  --header "Content-Type: application/json" \
  --header "X-Api-Key: your_api_key" \
  --header "X-Api-Secret: your_api_secret" \
  --data '{ "type": "ListLogs", "params": { "operations": ["Delete"], "terms": ["prod"] } }'
```
