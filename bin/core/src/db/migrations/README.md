# Migration rules

The `.sql` files in this directory are embedded into the `ccore`
binary by `sqlx::migrate!` (see `db/mod.rs`) and applied in order at
startup. Applied versions are tracked in the `_sqlx_migrations`
table, with a checksum per file.

## Requirements

- **PostgreSQL 15+.** `0001_init.sql` uses `NULLS NOT DISTINCT`.
  `db::init` checks `server_version_num` before migrating and
  refuses older servers with a clear error.
- **READ COMMITTED.** The key chain trigger, the last admin guard
  and the `FOR SHARE` checks rely on each statement reading a
  fresh snapshot once it holds its locks. Core pins
  `default_transaction_isolation` on its connections with a
  startup option (`db::pin_read_committed`), so a database or role
  default of REPEATABLE READ does not reach it. `db::init` also
  verifies the level on a pooled connection before migrating, and
  refuses to start at any other level. The option only reaches the
  server on a direct connection: PgBouncer refuses a connection
  carrying it unless `ignore_startup_parameters` lists `options`,
  and even then drops the option instead of forwarding it. Behind
  PgBouncer, the server's own default must therefore be READ
  COMMITTED. The startup check says so when it is not.
- **Byte-exact files.** sqlx checksums the raw bytes. The repo's
  `.gitattributes` keeps these files out of line ending
  conversion: a CRLF checkout would fail `VersionMismatch` against
  every existing database.

## Rules

1. **Never edit a migration that has shipped.** sqlx checksums
   applied migrations and refuses to start on a mismatch
   (`VersionMismatch`). To change the schema, add a new file.
   Pre-release exception: until the first tagged release,
   `0001_init.sql` is edited in place, instead of accumulating
   migrations against a schema nobody runs yet. Every edit changes
   the file's checksum, so a dev database created before the edit
   must be dropped by hand; `ccore` creates the configured
   database fresh on the next start. The test suite is unaffected —
   it always uses throwaway databases.
2. **Name new files `<NNNN>_<description>.sql`**, with the next
   sequential zero-padded number, eg. `0002_node_symlinks.sql`.
   Numbers define execution order and must be unique.
3. **Migrations are forward-only.** There are no `.down.sql` files,
   and production only ever runs forward. Write every migration so
   it succeeds on a database at the previous version. An older
   `ccore` may still start on the migrated database: each migration
   either keeps or raises the [compatibility
   level](#compatibility-level).
4. **Each migration runs in its own transaction.** Postgres DDL is
   transactional, so a failed migration rolls back cleanly. Keep one
   logical change per file so a rollback is meaningful.
5. **Data backfills belong in the migration**, next to the DDL,
   whenever a new NOT NULL column or constraint needs existing rows
   updated.
6. **Prefer additive changes** (new nullable columns, new tables).
   An older `ccore` started after them works: queries `SELECT *`,
   the row mappers look columns up by name, and inserts name their
   columns. Dropping or renaming a column breaks it. That matters
   for a downgrade: an additive migration keeps the [compatibility
   level](#compatibility-level), so the previous version still
   starts. A `ccore` that keeps running through a migration is
   another matter. Its connections hold prepared `SELECT *`
   statements, which Postgres fails once a column is added
   ("cached plan must not change result type"). Stop the old
   version before starting the new one.
7. **A setting needs no migration.** A new setting that needs no
   index, constraint or reference goes in the table's [config
   column](#config-columns), as a field of its Rust type.
8. **Every migration declares its compatibility.** It either raises
   the [compatibility level](#compatibility-level), or holds the
   comment line `-- schema_compat: kept`. A test refuses a
   migration that says neither.

## Compatibility level

Migrations only run forward, so after an upgrade the database is
ahead of the version it came from. The compatibility level says
whether that version may still run on it.

- The database holds the level in the one row of `schema_compat`.
  `0001_init.sql` creates it at level 1.
- Each `ccore` has its own level, `db::SCHEMA_COMPAT`: the level its
  migrations leave the database at.
- At startup (`db::migrate`), `ccore` reads the level and the
  applied migrations, and refuses a database above its level before
  it runs anything. The error names the migrations it does not know
  and when they were applied.
- On a database a newer version migrated without raising the level
  it starts. `MIGRATOR` tolerates applied migrations it does not
  embed (`ignore_missing`), and `ccore` logs a warning naming them.
- sqlx alone refuses every database holding a migration the binary
  does not embed. With that tolerance, two more refusals replace
  it (`MigrationPlan::check`). A database holding migrations but no
  level is not one Cicada migrated. A database holding unknown
  migrations while lacking some of this version's comes from
  another line of versions, and sqlx would apply the missing ones
  out of order.
- When the pending migrations raise the level, `ccore` logs a
  warning before it runs them. A run failing part-way may already
  have raised it.
- After its migrations ran, `ccore` requires the level to be exactly
  its own, so the constant and the migrations cannot drift apart.
- The check runs at startup only. A `ccore` already running when a
  newer one migrates the database keeps running, so stop the old
  version first.
- Levels form a single line. A maintenance release of an older
  version cannot raise the level: the next version already uses
  that number.

**A migration keeps the level** when an older `ccore` works
correctly without knowing about it, and the newer one copes with
what the older one writes meanwhile:

- a new table, index or trigger;
- a new nullable or defaulted column, or a new [config
  field](#config-columns), that the older version may ignore;
- a new CHECK that the older version's writes already satisfy.

The second half matters after a downgrade and a second upgrade. The
migration does not run again, so a backfill is not repeated. Rows
the older version wrote hold the new column at its default, and
rows it updated may hold a value the newer code no longer keeps in
step. The newer code must read both correctly, or the migration
raises the level.

**A migration raises the level** when an older `ccore` would misread
or mishandle the data:

- a column or config field that restricts something, such as a
  whitelist or an expiry. Ignoring it fails open.
- a change to how stored data is interpreted: an encryption format,
  the meaning of a permission, a unit.
- a new enum variant. The older version cannot map a row holding
  it.
- a dropped, renamed or retyped column that the older version
  reads or writes.
- a new NOT NULL column without a default, or a CHECK that the
  older version's writes can violate.

To raise it, the migration sets the next level on a line of its
own, and the same commit raises the constant:

```sql
UPDATE schema_compat SET level = 2;
```

```rust
pub const SCHEMA_COMPAT: i32 = 2;
```

A migration keeping the level says so instead:

```sql
-- schema_compat: kept
```

Keeping the level is the unsafe side to be wrong on, so no migration
keeps it by saying nothing (`migrations_declare_their_schema_compat`
checks every file).

A config field that must not be ignored comes with no schema
change. It gets a migration holding only that `UPDATE`, and
declares it: every config field says `Compat::Kept` or
`Compat::Raised(level)` in its type's `FIELDS`, so adding one asks
the question even though no migration is written.

When in doubt, raise the level. A refused start is recoverable, and
a version silently ignoring a restriction is not. Say in the release
notes that the version cannot be downgraded from.

The tests in `db/mod.rs` cover the mechanism with stand-in
migrations (`older_versions_run_within_the_schema_compat_level` and
the tests beside it), and `migrations_reach_the_schema_compat_level`
fails when the constant and the migrations disagree.

## Config columns

A `config` column is a `JSONB` object holding the settings of a row
that need no index, constraint or reference of their own. Core types
it in `db/config/`, one Rust type per table (`ProviderConfig`). A new
setting is a field of that type and requires no migration.

`providers` keeps its connection settings there. `devices`,
`onboarding_keys`, `filesystems` and `environments` carry an empty
one, ready for their first setting. The large tables (`nodes`,
`secrets`, `checkpoints`, `logs`) have none: a json object per row
costs space on every row.

**Column or config field?** A value stays a column when the database
has to see it:

- an index or a query filters, sorts or joins on it;
- a foreign key, a UNIQUE or a CHECK involves it (the provider
  credential files stay columns for the CHECKs tying them to the
  credential envelope);
- it is telemetry written often (`last_seen_at`, `last_sync`), kept
  apart so its writes do not rewrite the settings.

Everything else is a config field.

**The rules.** The database only holds a `config` to be an object
(`<table>_config_object`). The rest is Core's to keep:

1. **Every field has a default** (`#[serde(default)]`). A row
   written before the field existed holds no value for it.
2. **A default is never changed.** It is applied when the row is
   read, so changing it changes every stored row without the field.
   A column `DEFAULT` is different: it is stored at insert time. A
   create that should store another value writes it explicitly.
3. **A field is never renamed or retyped.** Nothing rewrites the
   stored objects, so every version must read every shape ever
   written. Add a new field instead, and keep reading the old one.
4. **A write merges.** An update goes through `ConfigPatch` and
   `UpdateBuilder::merge_config`, which emit
   `config = (config || $set) - $cleared`. It replaces the fields
   it sets, removes the fields it clears, and leaves every other
   one exactly as stored. That includes the fields only a newer
   `ccore` wrote, which a whole-object write from an older version
   would drop. The merge is shallow: a field holding a nested
   object is replaced whole, so keep the fields at the top level.
5. **No null is stored.** An absent field reads as its default, and
   clearing a field removes it. A null written by hand reads as
   absent.
6. **Unknown fields are ignored** on read. Never
   `deny_unknown_fields`: an older `ccore` reads the rows a newer
   one wrote.
7. **No secrets.** Credentials rest in an encrypted envelope.
8. **Every field declares its compatibility.** Its entry in
   `Config::FIELDS` says `Compat::Kept` when an older `ccore` may
   ignore the field, or `Compat::Raised(level)` when it must not
   and the field came with a migration raising the [compatibility
   level](#compatibility-level).

**Adding a field:**

1. Add it to the table's config type with its `serde` default, and
   to `Config::FIELDS` with its `Compat`. `assert_config_rules`
   checks all three.
2. Add it to the type's `reads_every_released_shape` test. The
   objects there are frozen: they only ever gain fields.
3. Read it in the row mapper (`db/row.rs`). Write it through the
   typed value in the create (`Config::to_json`) and through a
   `ConfigPatch` in the update.
4. Validate it in the type's `Config::check_field`, since no CHECK
   will. Both write paths call it, so no write skips it.

A table's first field adds its config type: a struct implementing
`db::config::Config` in `db/config/<table>.rs`.

A row whose `config` Core cannot read (a wrong type written by
hand) fails every listing it is in, like a malformed
`login_providers.config`. Nothing checks the types in the database,
so write the column through Core.

The older json columns (`login_providers.config` and
`token_exchange`, `trusted_issuers.config`, `users.passkey`,
`supporter_branding.branding`) are not config columns. Their types
live elsewhere (most in the auth library), and an update writes the
whole value. A field added to one is lost when an older version
rewrites the row, so it raises the compatibility level unless losing
it is harmless.

## Schema conventions

- **Ids**: `UUID PRIMARY KEY`, UUIDv7 generated in Rust
  (`db::sql::new_id()`) — never database-generated. On the wire they
  appear in TypeID form (`fs_...` etc., see `entities/typeid.rs`),
  encoding the same 128 bits.
- **Timestamps**: `TIMESTAMPTZ NOT NULL`. `created_at` and
  `updated_at` are set in Rust on INSERT (`InsertBuilder` does it).
  The `bump_updated_at` trigger bumps `updated_at` on every UPDATE,
  so queries cannot forget it. The column is user-visible:
  periphery surfaces node `updated_at` as file mtime. New tables
  with timestamps must add the trigger in their migration. Tables
  that carry telemetry columns (`users.workload_subject`,
  `devices.last_seen_at`, the filesystem / filesystem provider
  sync stamps) use a per-table variant that skips the bump when
  only those columns change. The envelope tables (nodes, secrets,
  checkpoints) use `envelope_bump_updated_at`, which skips it for a
  rewrap only: an UPDATE moving the wrapped data key onto another
  master key over the same ciphertext (the key rotations), changing
  no other column. A rotation changes no contents, so devices do
  not refetch the rotated files and secrets and the environments'
  fingerprints hold still; every content write bumps.
- **Data envelopes stay out of list queries.** Tables with encrypted
  envelopes (nodes, secrets, checkpoints) have `*_LIST_COLS` column
  lists in `db/row.rs`. List and search selects must use them
  instead of `SELECT *`; otherwise Postgres ships potentially large
  file payloads that the mappers discard. Adding a column to one of
  these tables means updating its `*_LIST_COLS` and mapper together.
- **Derived columns are required by the mappers.** Filesystems
  (`provider_endpoint`, `provider_kind`, `unrotated_nodes`),
  environments (`unrotated_secrets`), secrets and secret mappings
  (`environment_name`), devices (`public_keys`: the key rows
  aggregated as json by `query::device::PUBLIC_KEYS_COL`) and
  policies (the filesystem / environment grants aggregated as
  json `[id, name]` columns by `query::policy::record_cols`) are
  always selected through their query module's `record_cols` /
  `environment_name_col`, in `SELECT` and read-backs alike. A row
  without them fails to map. With them, a write's response has the
  same shape as a Get.
- **Enums**: `TEXT` + `CHECK (col IN (...))`, values matching the
  Rust enum's serde/strum strings. Adding a variant means dropping
  and re-adding the constraint (auto-named
  `<table>_<column>_check`) in a new migration, plus the Rust enum
  change. An older `ccore` cannot map a row holding the new
  variant, so the migration raises the [compatibility
  level](#compatibility-level).
- **Settings**: fields of the table's [config
  column](#config-columns), unless the database has to see them.
- **String tags** (groups): `TEXT[] NOT NULL DEFAULT '{}'`.
- **Many-to-many** (policy members): join tables with
  `ON DELETE CASCADE` on both foreign keys and a composite primary
  key.
- **Encrypted envelopes**: four columns (`data_key`,
  `data_key_nonce`, `data_data`, `data_data_nonce`), plus an
  all-or-none CHECK where the envelope is optional. The column
  naming the key the envelope rests under is set exactly when the
  envelope is (a two-way CHECK: `nodes_data_keyed`, the provider
  `*_credential_envelope` checks, ...), so a key reference always
  means data under it. Partial indexes over envelope rows put the
  key column in their predicate, never a data column: content
  writes change the data columns, and a predicate on one would make
  every such write non-HOT.
- **CHECK constraints that encode rules carry explicit names**
  (`<table>_<rule>`); the plain enum CHECKs above keep the auto
  name. The write handlers validate the same rules up front with a
  400. `db::sql::conflict_on_unique_violation` maps a violation
  that slips past them (SQLSTATE 23514) to a 400 naming the
  constraint; a few named ones map differently, eg. to a 409.
- **Credential public keys.** The tables of request-signing keys
  (`device_public_keys`, `onboarding_keys`, `recovery_keys`,
  `signing_keys`) register every key in `credential_public_keys`
  through row triggers. Its primary key holds each public key to
  one credential across all kinds. That matters because a signed
  request's `X-API-TYPE` header picks the credential table but is
  not covered by the signature: a key on two credentials would let
  a captured request replay as the other one. A new table of
  signing credentials adds its trigger and `kind`. Tooling that
  `TRUNCATE`s a credential table must truncate the registry with
  it — row triggers do not fire on TRUNCATE.
- **References**: `ON DELETE CASCADE` for owned children,
  `ON DELETE RESTRICT` for encryption keys. A column referencing
  an encryption key also gets the `refuse_archived_encryption_key`
  trigger (insert, and update of that column): its foreign key
  alone lets a write racing the key's archive land on the archived
  key. `schema_checks` fails for a reference without it.
- Table and column names are snake_case; avoid reserved words
  (`users` not `user`, `user_id` for FK columns).

## Postgres options weighed

- **Tree walks stay in Rust (decided).** The
  recursive node archive / purge and the cross-filesystem move
  issue one batched statement per tree level on purpose: each
  level is row-locked (`FOR NO KEY UPDATE`, `FOR UPDATE` for the
  move), which waits out a concurrent create or move holding
  `FOR SHARE` on its destination folder, and the next level is
  then read on a fresh READ COMMITTED snapshot — so a child
  committed mid-walk is seen and taken along (see
  `collect_subtree_layers` in `db/query/node/tree.rs`). A single
  `WITH RECURSIVE` write computes the subtree from one snapshot
  and cannot re-scan after waiting out those locks: it would
  leave a child created mid-archive active under an archived
  folder, the bug the locking fixed. Creates take only the folder
  lock, not the per-filesystem tree lock, so nothing else closes
  that window. The number of statements grows with tree depth, not
  node count (the cross-filesystem move allocates a level's inodes
  in one statement and rewrites the level in another), while the
  rows each statement locks and rewrites grow with the subtree. A
  node restore is the exception: it settles name collisions node by
  node, a few statements per restored node.
  Read-only listings do use recursive CTEs
  (`list_archived_nodes`' descendant counts), where one snapshot
  is exactly right.
- **Taken:** `pg_trgm` trigram GIN indexes on every searched name
  column (fuzzy search previously scored names in Rust over full
  table scans). They serve the `List*` `terms` filters, written as
  one `ILIKE` clause per term (`ILIKE ALL(array)` is not
  indexable), and the Search endpoint's substring + similarity
  matching in SQL. Deployments need the extension available. It is
  bundled in the standard postgres images and trusted, so no
  superuser is needed; installing it takes CREATE on the database,
  which the database's owner has.
- **Taken:** the multi-query reads are collapsed. `list_groups`
  gathers all four member kinds in one `UNION ALL` + `unnest`
  statement (one snapshot: no torn view of a group renamed
  mid-read). Policy records carry their filesystem / environment
  grants as json-aggregated derived columns
  (`query::policy::record_cols`, see the convention above), so
  every policy select — including the per-request permission
  resolution, the hottest query path — is one round trip instead
  of three.

## Changing row shapes

A schema change usually pairs with Rust changes in the same commit:

- `db/row.rs` — the row → entity mapping for the affected table.
- `db/config/` — the table's config type, when the change is a
  setting (no schema change then).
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
