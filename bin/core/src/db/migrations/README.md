# Migration rules

The `.sql` files in this directory are embedded into the `ccore`
binary by `sqlx::migrate!` (see `db/mod.rs`) and applied in order at
startup. Applied versions are tracked in the `_sqlx_migrations`
table, each file checksummed.

## Rules

1. **Never edit a migration that has shipped.** sqlx checksums
   applied migrations and refuses to start on a mismatch
   (`VersionMismatch`). To change the schema, add a new file.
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

- **ids**: `TEXT PRIMARY KEY`, ULID generated in Rust
  (`ulid::Ulid::new().to_string()`) — never database-generated.
- **Timestamps**: `TIMESTAMPTZ NOT NULL`, set explicitly in Rust.
  Every UPDATE must bump `updated_at` (periphery surfaces it as
  file mtime). The `UpdateBuilder` in `db/sql.rs` does this
  automatically; hand-written UPDATE statements must remember it.
- **Enums**: `TEXT` + `CHECK (col IN (...))`, values matching the
  Rust enum's serde/strum strings. Adding a variant = drop and
  re-add the constraint (auto-named `<table>_<column>_check`) in a
  new migration, plus the Rust enum change.
- **String tags** (groups): `TEXT[] NOT NULL DEFAULT '{}'`.
- **Many-to-many** (policy members): join tables with
  `ON DELETE CASCADE` on both foreign keys, composite primary key.
- **Encrypted envelopes**: four columns `data_key`,
  `data_key_nonce`, `data_data`, `data_data_nonce` plus an
  all-or-none CHECK where the envelope is optional.
- **References**: `ON DELETE CASCADE` for owned children,
  `ON DELETE RESTRICT` for encryption keys.
- Table and column names are snake_case; avoid reserved words
  (`users` not `user`, `user_id` for FK columns).

## Changing row shapes

A schema change usually pairs with Rust changes in the same commit:

- `db/row.rs` — the row → entity mapping for the affected table.
- `client/rs/src/entities/` — the entity type, if the API shape
  changes (client crate version bump + typeshare regen for TS).
- `db/tests.rs` — extend the integration suite to cover the change.

## Testing

```sh
DATABASE_URL=postgres://user:pass@localhost:5432/postgres \
  cargo test -p cicada_core
```

`#[sqlx::test]` creates an isolated throwaway database per test and
applies all migrations to it, so new migrations are exercised by the
suite automatically.
