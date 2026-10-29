# Audit Logs

Cicada keeps an audit trail of its API in the database. Every request is recorded except the reads that return metadata alone. Writes, reads that return secret values or file contents, logins, and refused requests all leave a log record.

```json title="Example log record"
{
  "id": "log_...",
  "operation": "Read",
  "method": "GetSecret",
  "actor": { "kind": "Device", "id": "dev_...", "name": "web-1" },
  "ip": "10.0.5.20",
  "target": {
    "kind": "Secret",
    "id": "secret_...",
    "name": "DATABASE_URL",
    "filesystem": null,
    "environments": [{ "id": "env_...", "name": "app/prod" }]
  },
  "error": null,
  "login_expires_at": null,
  "count": 12,
  "created_at": "2026-10-29T08:00:14Z",
  "updated_at": "2026-10-29T08:52:03Z"
}
```

| Field                      | Meaning                                                                                                                                                            |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `operation`                | `Read`, `Create`, `Update`, `Archive`, `Delete`, or `Login`.                                                                                                       |
| `method`                   | The request, such as `CreateSecret` or `VaultKvRead`.                                                                                                              |
| `actor`                    | The client that made the request.                                                                                                                                  |
| `ip`                       | The IP address the request was made from. To ensure this isn't spoofable, see [Client IP and trusted proxies](./setup/advanced.mdx#client-ip-and-trusted-proxies). |
| `target`                   | The resource addressed, with its environments where it has any, see [Targets](#targets).                                                                           |
| `error`                    | The error message the caller got, on a failed request. Null on success.                                                                                            |
| `login_expires_at`         | On a `Login`, when the credential it issued expires.                                                                                                               |
| `count`                    | The identical requests the record covers, see [Read dedupe](#read-dedupe).                                                                                         |
| `created_at`, `updated_at` | The first and the latest request the record covers.                                                                                                                |

:::tip
**A log names the resources, but does not include any changed values.** Use [checkpoints](./checkpoints.md#checkpoints) to audit value change history.
:::

## Log retention

By default, logs older than 90 days are deleted on an hourly interval to prevent unbounded growth. Configure the retention period with [`audit_log_retention_days`](./setup/advanced.mdx#audit-logs) with a minimum of 1 day. Pruning can be disabled (so logs are never deleted) by setting `audit_log_retention_days = 0`.

## Read dedupe

Users logged into the UI can read the same values several times while navigating around or editing. A device serving a FUSE mount can read the same file hundreds of times an hour. To keep the trail useful, **repeated successful reads of the same resource by the same client from the same IP within a one hour window are collapsed into a single record** with an incremented `count`. `created_at` is the first read in the window and `updated_at` the latest. Writes and failed requests always record one row each. This dedupe can be disabled in the config if necessary:

```toml title="core.config.toml"
# CICADA_AUDIT_READ_DEDUPE_DISABLED: record every read as its own row
audit_read_dedupe_disabled = true
```

## Viewing the audit trail

Access to audit logs requires the global [`log:read` capability](./access-control/roles-and-capabilities.md#audit-log). When granted to a user, they may see read the logs only for resources which they have been granted through [implied access](./access-control/index.md#implied-access) and [policies](./access-control/index.md#policies). `log:read` also grants access to the dashboard ranking chart, which shows the busiest clients, methods, filesystems, and environments (`GetActivity`).

:::info
**A client can only see logs pertaining to resources they can list.** An admin sees every record.
:::

## What is not recorded

- **Metadata reads.** Listings, the lookups of users, devices, policies, roles, keys, and providers, the dashboard counts, search, and the audit log itself. The size lookups a FUSE mount can make are considered metadata reads too.
- **Folder reads.** A read that addresses a folder returns no contents and leaves no record. A file read always leaves a log.
- **Reading the audit trail itself.** Users can read the audit logs without recording _another_ audit log.
