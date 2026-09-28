# Migration rules

The `.sql` files in this directory are embedded into the `ccore`
binary by `sqlx::migrate!` (see `db/mod.rs`) and applied in order at
startup. Applied versions are tracked in the `_sqlx_migrations`
table, each file checksummed.

## Requirements

- **PostgreSQL 15+** (`NULLS NOT DISTINCT` in `0001_init.sql`).
  `db::init` checks `server_version_num` before migrating and
  refuses older servers with a clear error.
- **READ COMMITTED.** The key chain trigger, the super admin
  guard and the `FOR SHARE` checks rely on each statement reading
  a fresh snapshot after its locks. Core pins
  `default_transaction_isolation` on its connections with a
  startup option (`db::pin_read_committed`), so a database / role
  default of REPEATABLE READ does not reach it, and `db::init`
  verifies the level on a pooled connection before migrating,
  refusing to start at any other. The option only reaches the
  server directly: PgBouncer refuses the connection unless its
  `ignore_startup_parameters` lists `options`, and then drops the
  option, so behind it the server's own default must be READ
  COMMITTED (the startup check says so).
- **Byte-exact files.** sqlx checksums the raw bytes; the repo's
  `.gitattributes` keeps these files out of line ending
  conversion (a CRLF checkout would fail `VersionMismatch`
  against every existing database).

## Rules

1. **Never edit a migration that has shipped.** sqlx checksums
   applied migrations and refuses to start on a mismatch
   (`VersionMismatch`). To change the schema, add a new file.
   Pre-release exception: until the first tagged release,
   `0001_init.sql` is edited in place instead of accumulating
   migrations against a schema nobody runs. Every edit changes its
   checksum, so dev databases created before it must be dropped
   (`ccore` recreates the configured database on connect; the
   test suite always uses fresh throwaway databases).
2. **New files are named `<NNNN>_<description>.sql`**, with the next
   sequential zero-padded number, eg. `0002_node_symlinks.sql`.
   Numbers define execution order and must be unique.
3. **Migrations are forward-only.** There are no `.down.sql` files
   and production only ever runs forward. Write every migration so
   it succeeds on a database at the previous version.
4. **Each migration runs in its own transaction.** Postgres DDL is
   transactional, so a failed migration rolls back cleanly. Keep one
   logical change per file so a rollback is meaningful.
5. **Data backfills belong in the migration** alongside the DDL when
   a new NOT NULL column or constraint needs existing rows updated.
6. **Prefer additive changes** (new nullable columns, new tables).
   Destructive changes (dropping / renaming a column) break an older
   `ccore` still pointed at the database — the query layer selects
   columns by name via `SELECT *` row mapping. With a single core
   per database this only matters mid-deploy.

## Schema conventions

- **ids**: `UUID PRIMARY KEY`, UUIDv7 generated in Rust
  (`db::sql::new_id()`) — never database-generated. On the wire they
  appear in TypeID form (`fs_...` etc., see `entities/typeid.rs`),
  encoding the same 128 bits.
- **Timestamps**: `TIMESTAMPTZ NOT NULL`. `created_at`/`updated_at`
  are set in Rust on INSERT (`InsertBuilder` does it), and
  `updated_at` is bumped by the `bump_updated_at` trigger on every
  UPDATE — queries cannot forget it (it is user-visible: periphery
  surfaces node `updated_at` as file mtime). New tables with
  timestamps must add the trigger in their migration. Tables that
  carry telemetry columns (`users.workload_subject`,
  `devices.last_seen_at`, the filesystem / filesystem provider
  sync stamps) use a per-table variant that skips the bump when
  only those columns change.
- **Data envelopes stay out of list queries**: tables with encrypted
  envelopes (nodes, secrets, checkpoints) have `*_LIST_COLS` column
  lists in `db/row.rs` — list/search selects must use them instead
  of `SELECT *`, or Postgres ships (potentially large) file payloads
  that the mappers discard. Adding a column to one of these tables
  means updating its `*_LIST_COLS` and mapper together.
- **Derived columns are required by the mappers**: filesystems
  (`provider_endpoint`, `provider_kind`, `unrotated_nodes`),
  environments
  (`unrotated_secrets`), secrets and secret mappings
  (`environment_name`), and devices (`public_keys`, the key rows
  aggregated as json by `query::device::PUBLIC_KEYS_COL`) are always
  selected with their query
  module's `record_cols` / `environment_name_col` — in `SELECT`
  and `RETURNING` alike — so a write's read-back has the same
  shape as a Get; a row without them fails to map.
- **Enums**: `TEXT` + `CHECK (col IN (...))`, values matching the
  Rust enum's serde/strum strings. Adding a variant = drop and
  re-add the constraint (auto-named `<table>_<column>_check`) in a
  new migration, plus the Rust enum change.
- **String tags** (groups): `TEXT[] NOT NULL DEFAULT '{}'`.
- **Many-to-many** (policy members): join tables with
  `ON DELETE CASCADE` on both foreign keys, composite primary key.
- **Encrypted envelopes**: four columns `data_key`,
  `data_key_nonce`, `data_data`, `data_data_nonce` plus an
  all-or-none CHECK where the envelope is optional. The column
  naming the key the envelope rests under is set exactly when the
  envelope is (a two-way CHECK: `nodes_data_keyed`, the provider
  `*_credential_envelope` checks, ...), so a key reference always
  means data under it. Partial indexes over envelope rows use the
  key column in their predicate, never a data column (which every
  content write changes, making those writes non-HOT).
- **CHECK constraints** are named explicitly (`<table>_<rule>`),
  and the write handlers validate the same rules up front with a
  400; `db::sql::conflict_on_unique_violation` maps a violation
  that slips past them (SQLSTATE 23514) to a 400 naming the
  constraint (a few named ones map differently, eg. 409).
- **Credential public keys** (`device_public_keys`,
  `onboarding_keys`, `recovery_keys`, `signing_keys`) are
  registered in `credential_public_keys` by row triggers, whose
  primary key keeps one public key to one credential of any kind
  (a signed request's `X-API-TYPE` is not signed). A new table of
  signing credentials adds its trigger and `kind`; tooling that
  `TRUNCATE`s a credential table (row triggers don't fire) must
  truncate the registry with it.
- **References**: `ON DELETE CASCADE` for owned children,
  `ON DELETE RESTRICT` for encryption keys.
- Table and column names are snake_case; avoid reserved words
  (`users` not `user`, `user_id` for FK columns).

## Postgres options deliberately not (yet) taken

- The recursive node delete / cross-filesystem move walk the tree in
  Rust (transactional, N queries per tree level). Both could become
  single `WITH RECURSIVE` statements; the same goes for collapsing
  `list_groups`' four queries and the policy member hydration into
  one query each. Worth doing if tree depth / round trips ever show
  up in profiles.
- ~~Fuzzy search scores names in Rust over full table scans.~~
  Taken: `pg_trgm` trigram GIN indexes on every searched
  name column serve both the `List*` `terms` filters (written as
  one `ILIKE` clause per term — `ILIKE ALL(array)` is not
  indexable) and the Search endpoint's substring + similarity
  matching in SQL. Deployments therefore need the extension
  available (bundled in the standard postgres images; trusted, so
  no superuser needed, but installing it needs CREATE on the
  database, which its owner has).

## Changing row shapes

A schema change usually pairs with Rust changes in the same commit:

- `db/row.rs` — the row → entity mapping for the affected table.
- `client/rs/src/entities/` — the entity type, if the API shape
  changes (client crate version bump + typeshare regen for TS).
- `db/tests/` — extend the integration suite to cover the change.

## Testing

```sh
DATABASE_URL=postgres://user:pass@localhost:5432/postgres \
  cargo test -p cicada_core
```

`#[sqlx::test]` creates an isolated throwaway database per test and
applies all migrations to it, so new migrations are exercised by the
suite automatically.
