# Migration rules

`sqlx::migrate!` puts the `.sql` files of this directory into the
`ccore` binary (refer to `db/mod.rs`). At startup, `ccore` applies
them in sequence. The `_sqlx_migrations` table records the applied
versions, with a checksum for each file.

## Requirements

- **PostgreSQL 15 or newer.** `0001_init.sql` uses
  `NULLS NOT DISTINCT`. Before the migrations, `db::init` does a
  check of `server_version_num`. It rejects a server of a lower
  version with a clear error message.
- **READ COMMITTED.** This isolation level is necessary for the key
  chain trigger, the last admin guard, and the `FOR SHARE` checks.
  With it, each statement reads a new snapshot after it gets its
  locks.

  Cicada sets `default_transaction_isolation` on its connections
  with a startup option (`db::pin_read_committed`). As a result, a
  database default or a role default of REPEATABLE READ has no
  effect on Cicada. Before the migrations, `db::init` also makes
  sure that a connection from the pool has this level. Cicada does
  not start at a different level.

  The option gets to the server only if Cicada connects to it
  directly. PgBouncer rejects a connection that has the option,
  unless `ignore_startup_parameters` contains `options`. Then
  PgBouncer removes the option and does not send it to the server.
  Behind PgBouncer, the default of the server must be READ
  COMMITTED. If it is not, the error message of the startup check
  tells you that.
- **The bytes of the files must not change.** sqlx calculates the
  checksum from the bytes of the file. The `.gitattributes` file of
  the repository prevents the conversion of the line endings of
  these files. A checkout with CRLF line endings causes a
  `VersionMismatch` error on each migrated database.

## Rules

1. **Do not change a migration after its release.** sqlx compares
   the checksums of the applied migrations, and `ccore` does not
   start if one is different (`VersionMismatch`). To change the
   schema, add a new file.

   Before the first tagged release, this rule is not applicable to
   `0001_init.sql`. Change that file directly and do not add
   migrations, because no installation uses the schema at this time.
   Each change gives the file a new checksum. After a change,
   manually delete each development database that is from before the
   change. `ccore` makes the database again at the next start. The
   change has no effect on the test suite, because it always uses
   temporary databases.
2. **Give each new file the name `<NNNN>_<description>.sql`.**
   `<NNNN>` is the next number in the sequence, with zeros at the
   start, for example `0002_node_symlinks.sql`. The numbers give the
   sequence of the migrations. Each number must be unique.
3. **Migrations go forward only.** There are no `.down.sql` files,
   and a production database goes forward only. Make sure that each
   migration operates correctly on a database that has all the
   migrations before it. A previous version of `ccore` can start on
   the migrated database if the migrations kept the [compatibility
   level](#compatibility-level). Each migration keeps or increases
   this level.
4. **Each migration is one transaction.** Postgres DDL is
   transactional, and an error in a migration cancels all its
   changes. Put only one change in each file. Then a rollback
   removes that change fully.
5. **Put the data backfills in the migration.** If a new NOT NULL
   column or a new constraint makes an update of the rows necessary,
   put the update adjacent to the DDL.
6. **If possible, make changes that only add** (new nullable
   columns, new tables). After such a change, a previous version of
   `ccore` operates correctly when it starts. Its queries use
   `SELECT *`, its row mappers find the columns by name, and its
   INSERT statements give the names of their columns. The previous
   version does not operate after the removal of a column or a
   change of its name.

   This is important for a downgrade. A migration that only adds
   keeps the [compatibility level](#compatibility-level), and the
   previous version can start.

   A `ccore` that continues to operate during a migration is a
   different condition. Its connections contain prepared `SELECT *`
   statements. After a migration adds a column, Postgres rejects
   these statements ("cached plan must not change result type").
   Stop the previous version before you start the new one.
7. **A setting is a column by default.** A new setting gets a
   nullable column or a column with a default value, in a migration
   that keeps the [compatibility level](#compatibility-level). In
   two conditions, the setting is a field of the [config
   column](#config-columns) of the table and not a column: it is
   applicable to only some rows, or a maintenance release adds it.
8. **Each migration tells its compatibility.** It increases the
   [compatibility level](#compatibility-level), or it contains the
   comment line `-- schema_compat: kept`. A test rejects a migration
   that does not do one of these.

## Compatibility level

Migrations go forward only. After an upgrade, the database is newer
than the Cicada version from before the upgrade. The compatibility
level tells if that version can continue to use the database.

- The database stores the level in the one row of `schema_compat`.
  `0001_init.sql` makes the row at level 1.
- Each `ccore` version has a level, `db::SCHEMA_COMPAT`. It is the
  level of the database after the migrations of that version.
- At startup (`db::migrate`), `ccore` reads the level and the
  applied migrations. It rejects a database with a higher level
  before it applies a migration. The error message gives the
  migrations that `ccore` does not know, and the time of each.
- `ccore` starts on a database that a newer version migrated, if
  that version did not increase the level. `MIGRATOR` accepts
  applied migrations that the binary does not contain
  (`ignore_missing`). `ccore` writes a warning to the log that gives
  these migrations.
- Without `ignore_missing`, sqlx rejects each database that has a
  migration that the binary does not contain. As a replacement,
  Cicada rejects two types of databases (`MigrationPlan::check`).
  The first type has migrations but no level, and Cicada did not
  migrate it. The second type has unknown migrations, and some
  migrations of this version are missing. It is from a different
  line of versions, and sqlx applies the missing migrations out of
  sequence.
- If the migrations that `ccore` will apply increase the level,
  `ccore` writes a warning to the log before it applies them. The
  warning comes first because the level can increase before an error
  stops the migrations.
- After its migrations, `ccore` makes sure that the level is equal
  to its `SCHEMA_COMPAT`. This check finds a difference between the
  constant and the migrations.
- The check occurs only at startup. If a newer `ccore` migrates the
  database, a `ccore` that is in operation continues to operate.
  Stop the previous version first.
- The levels make one line. A maintenance release of a previous
  version cannot increase the level, because the next version uses
  that number.

**A migration keeps the level** if these two conditions are true. A
previous `ccore` operates correctly although it does not know the
migration. The newer `ccore` operates correctly with the data that
the previous one writes during that time. Such migrations are:

- a new table, a new index, or a new trigger
- a new nullable column, a new column with a default value, or a new
  [config field](#config-columns), if the previous version can
  ignore it
- a new CHECK that the writes of the previous version obey.

The second condition is important after a downgrade and a second
upgrade. Cicada does not apply the migration again, and the backfill
does not occur again. In the rows that the previous version wrote,
the new column has its default value. In the rows that the previous
version updated, the new column can have a value that does not agree
with the other data. The newer code must read these rows correctly.
If it cannot, the migration must increase the level.

**A migration increases the level** if a previous `ccore` reads or
uses the data incorrectly after it:

- a column or a config field that sets a limit, for example a
  whitelist or an expiry. A version that ignores the limit gives too
  much access.
- stored data that the newer version reads differently: an
  encryption format, the effect of a permission, or a unit
- a new enum variant. The previous version cannot read a row that
  contains it.
- the removal of a column that the previous version reads or writes,
  or a change of its name or its type
- a new NOT NULL column without a default value, or a CHECK that the
  writes of the previous version possibly do not obey.

To increase the level, the migration sets the next level on a line
that contains only this statement. The same commit increases the
constant:

```sql
UPDATE schema_compat SET level = 2;
```

```rust
pub const SCHEMA_COMPAT: i32 = 2;
```

A migration that keeps the level contains this line:

```sql
-- schema_compat: kept
```

It is more dangerous to keep the level incorrectly than to increase
it incorrectly. Because of this, a migration cannot keep the level
without the comment line (`migrations_declare_their_schema_compat`
does a check of each file).

A config field that a previous version must not ignore does not
change the schema. It gets a migration that contains only that
`UPDATE`. Each config field also has `Compat::Kept` or
`Compat::Raised(level)` in the `FIELDS` of its type. This makes sure
that each new field gets a decision about the level, although most
fields have no migration.

A new built-in role keeps the level, because a previous `ccore` does
not change the row of a built-in role that it does not know. If a
release removes a built-in role or changes its name, add the name to
`RETIRED_BUILTIN_ROLES` and keep it there.

If you are not sure, increase the level. You can correct a start
that `ccore` rejects. You cannot correct a version that ignores a
limit and gives no error. Write in the release notes that a
downgrade from the version is not possible.

The tests in `db/mod.rs` do a check of the mechanism with sample
migrations (`older_versions_run_within_the_schema_compat_level` and
the tests adjacent to it).
`migrations_reach_the_schema_compat_level` gives an error if the
constant and the migrations do not agree.

## Config columns

A `config` column contains a `JSONB` object with settings of a row.
Cicada gives the object a type in `db/config/`, one Rust type for
each table (`ProviderConfig`). A new field of that type is a new
setting, and a migration is not necessary.

`providers` has its connection settings there, and each of them is
applicable to only some provider kinds. `devices`,
`onboarding_keys`, `filesystems`, and `environments` have an empty
config column. Only a migration can add a column. The empty columns
are there from the start for a release that cannot contain a
migration. The large tables (`nodes`, `secrets`, `checkpoints`,
`logs`) have no config column, because a JSON object uses space in
each row.

**Column or config field?** A column is the default. The database
gives it a type, a CHECK can control its values, and a subsequent
migration can change its name or its default value. A config field
has none of these properties, and the rules that follow are
permanent for it. A config field is also not better for a downgrade.
A nullable column or a column with a default value keeps the
[compatibility level](#compatibility-level), the same as a config
field.

A value is always a column if the database must see it:

- an index or a query uses it for a filter, a sort, or a join
- a foreign key, a UNIQUE, or a CHECK uses it. For example, the
  credential files of the providers stay columns, because CHECKs
  connect them to the credential envelope.
- it is telemetry that Cicada writes frequently (`last_seen_at`,
  `last_sync`). It stays apart from the settings, and its writes do
  not write the settings again.

A setting is a config field in two conditions:

- **It is applicable to only some rows**, for example the settings
  of one provider kind. As columns, these settings are NULL in most
  rows, and each of them must have a CHECK that connects it to its
  kinds. As config fields, one function has this rule
  (`ProviderConfig::applies`).
- **A maintenance release adds it.** The migration numbers make one
  line, the same as the levels. A maintenance release of a previous
  version cannot add a migration, because the next version uses that
  number. It can add a config field. The versions from before that
  release ignore the field and do not change its stored value.

**The rules.** The database only makes sure that a `config` is an
object (`<table>_config_object`). Cicada must obey the other rules:

1. **Each field has a default value** (`#[serde(default)]`). A row
   from before the field has no value for it.
2. **Do not change a default value.** Cicada applies the default
   value when it reads the row. A change of the default value
   changes each stored row that does not have the field. A column
   `DEFAULT` is different, because the database stores it at the
   INSERT. If a new row must have a different value, the request
   writes the value into the object.
3. **Do not change the name or the type of a field.** Cicada does
   not write the stored objects again. Each version must read all
   the structures that a version wrote before it. As an alternative,
   add a new field and continue to read the previous one.
4. **A write merges.** An update uses `ConfigPatch` and
   `UpdateBuilder::merge_config`, which write
   `config = (config || $set) - $cleared`. The update replaces the
   fields that it sets and removes the fields that it clears. It
   does not change the other fields. These include the fields that
   only a newer `ccore` wrote. A write of the full object from a
   previous version removes them.

   The merge has only one level: it replaces a field that contains a
   nested object fully. Keep the fields at the top level.
5. **Cicada stores no null value.** If a field is missing, Cicada
   reads its default value. A clear of a field removes it. Cicada
   reads a null from a manual write as a missing field.
6. **A read ignores unknown fields.** Do not use
   `deny_unknown_fields`, because a previous `ccore` reads the rows
   that a newer one wrote.
7. **No secrets.** Credentials go into an encrypted envelope.
8. **Each field tells its compatibility.** Its entry in
   `Config::FIELDS` is `Compat::Kept` if a previous `ccore` can
   ignore the field. It is `Compat::Raised(level)` if a previous
   `ccore` must not ignore the field. Then the field has a migration
   that increases the [compatibility level](#compatibility-level).

**To add a field:**

1. Add it to the config type of the table with its `serde` default,
   and to `Config::FIELDS` with its `Compat`. `assert_config_rules`
   does a check of all three.
2. Add it to the `reads_every_released_shape` test of the type. The
   objects in that test are permanent. You can only add fields to
   them.
3. Read it in the row mapper (`db/row.rs`). For a new row, write it
   through the typed value (`Config::to_json`). For an update, write
   it through a `ConfigPatch`.
4. Validate it in the `Config::check_field` of the type, because no
   CHECK does this. The two write paths call it, and no write can go
   around it.

The first field of a table adds its config type: a struct in
`db/config/<table>.rs` that has the `db::config::Config` trait.

If Cicada cannot read the `config` of a row, each list that contains
the row gives an error. An example is a value of an incorrect type
from a manual write. This is the same as for an incorrect
`login_providers.config`. The database does not do a check of the
types. Write the column only through Cicada.

The other JSON columns are not config columns
(`login_providers.config` and `token_exchange`,
`trusted_issuers.config`, `users.passkey`,
`supporter_branding.branding`). Their types are in other locations,
and most are in the auth library. An update writes the full value. A
new field in such a column does not stay when a previous version
writes the row again. Such a field must increase the compatibility
level, unless its removal causes no damage.

## Schema conventions

- **Ids**: `UUID PRIMARY KEY`. Cicada makes the UUIDv7 values in
  Rust (`db::sql::new_id()`), and the database does not. The API
  shows them in the TypeID format (`fs_...`, refer to
  `entities/typeid.rs`), which contains the same 128 bits.
- **Timestamps**: `TIMESTAMPTZ NOT NULL`. Cicada sets `created_at`
  and `updated_at` in Rust at the INSERT (`InsertBuilder` does it).
  The `bump_updated_at` trigger sets `updated_at` at each UPDATE,
  and it is not necessary for a query to set it. Users see the
  column: Periphery shows the `updated_at` of a node as the mtime of
  the file. A new table with timestamps must add the trigger in its
  migration.

  The tables with telemetry columns use a variant of the trigger for
  that table. The variant does not change `updated_at` when only
  those columns change. The telemetry columns are
  `users.workload_subject`, `devices.last_seen_at`, and the sync
  stamps of the filesystems and the providers. The variant for the
  users also ignores `users.totp_last_step`, which each TOTP login
  writes.

  The envelope tables (nodes, secrets, checkpoints) use
  `envelope_bump_updated_at`. It does not change `updated_at` for a
  rewrap. A rewrap is the UPDATE of a key rotation: it moves the
  wrapped data key to a different master key and changes no other
  column. A rotation does not change the contents. As a result, the
  devices do not get the rotated files and secrets again, and the
  fingerprints of the environments do not change. Each content write
  changes `updated_at`.
- **List queries do not read data envelopes.** The tables with
  encrypted envelopes (nodes, secrets, checkpoints) have
  `*_LIST_COLS` column lists in `db/row.rs`. The SELECT statements
  of lists and searches must use them and not `SELECT *`. With
  `SELECT *`, Postgres sends file payloads that can be large, and
  the mappers discard them. If you add a column to one of these
  tables, update its `*_LIST_COLS` and its mapper together.
- **The mappers must have the derived columns.** The derived columns
  are:

  - filesystems (`provider_endpoint`, `provider_kind`,
    `unrotated_nodes`)
  - environments (`unrotated_secrets`)
  - secrets and secret mappings (`environment_name`)
  - devices (`public_keys`: the key rows as one JSON value from
    `query::device::PUBLIC_KEYS_COL`)
  - policies (the filesystems and the environments that the policy
    gives, as JSON `[id, name]` columns from
    `query::policy::record_cols`).

  Always select these records through the `record_cols` or the
  `environment_name_col` of their query module, in a `SELECT` and in
  the read after a write. The mapper gives an error for a row
  without the derived columns. With them, the response of a write
  has the same structure as the response of a Get.
- **Enums**: `TEXT` with `CHECK (col IN (...))`. The values are the
  serde/strum strings of the Rust enum. To add a variant, a new
  migration removes the constraint and adds it again, and the Rust
  enum changes. Postgres gives the constraint the name
  `<table>_<column>_check`. A previous `ccore` cannot read a row
  that contains the new variant. Because of this, the migration
  increases the [compatibility level](#compatibility-level).
- **Settings**: a nullable column or a column with a `DEFAULT`. A
  setting that is applicable to only some rows is a field of the
  [config column](#config-columns) of the table.
- **String tags** (groups): `TEXT[] NOT NULL DEFAULT '{}'`.
- **Many-to-many** (policy members): join tables with
  `ON DELETE CASCADE` on the two foreign keys, and a composite
  primary key.
- **Encrypted envelopes**: four columns (`data_key`,
  `data_key_nonce`, `data_data`, `data_data_nonce`). If the envelope
  is optional, a CHECK makes sure that all four are set or that none
  is set. The columns contain the text form of mogh_encryption. A
  table for large data stores the ciphertext as bytes
  (`data_data BYTEA`, the same as `nodes`), and Cicada changes the
  form only at the database boundary (db::payload).

  One more column identifies the key that wraps the envelope. A
  CHECK in the two directions makes sure that this column is set
  only together with the envelope (`nodes_data_keyed`, the
  `*_credential_envelope` checks of the providers). As a result, a
  key reference always shows that the key encrypts data.

  A partial index on envelope rows uses the key column in its
  predicate, and not a data column. Content writes change the data
  columns, and a predicate on a data column makes each such write a
  non-HOT update.
- **A CHECK constraint for a rule has a name** (`<table>_<rule>`).
  The enum CHECKs keep the name that Postgres gives them. The write
  handlers validate the same rules first and give a 400. If the
  database rejects a write that the handlers accepted (SQLSTATE
  23514), `db::sql::conflict_on_unique_violation` makes a 400 that
  gives the name of the constraint. For some constraints the result
  is different, for example a 409.
- **Credential public keys.** Some tables contain the keys that sign
  requests (`device_public_keys`, `onboarding_keys`,
  `recovery_keys`, `signing_keys`). Row triggers put each key of
  these tables into `credential_public_keys`. The primary key of
  that table makes sure that a public key is on only one credential
  of all the kinds.

  This is important because of the `X-API-TYPE` header of a signed
  request. The header selects the credential table, but the
  signature does not include it. With one key on two credentials, an
  attacker can send a recorded request again as the other
  credential.

  A new table of signing credentials adds its trigger and its
  `kind`. A tool that does a `TRUNCATE` of a credential table must
  also truncate the registry, because row triggers do not operate on
  TRUNCATE.
- **References**: `ON DELETE CASCADE` for child rows, and
  `ON DELETE RESTRICT` for encryption keys. A column that refers to
  an encryption key also gets the `refuse_archived_encryption_key`
  trigger (on INSERT, and on UPDATE of that column). With only the
  foreign key, a write at the same time as the archive of the key
  can refer to the archived key. `schema_checks` gives an error for
  a reference without the trigger.
- Table names and column names are snake_case. Do not use reserved
  words (`users` and not `user`, `user_id` for FK columns).

## Postgres options weighed

- **Tree walks stay in Rust (decision).** The archive and the purge
  of a node subtree, and the move to a different filesystem, send
  one batch statement for each tree level. The locks make this
  necessary.

  Each statement locks the rows of its level (`FOR NO KEY UPDATE`,
  or `FOR UPDATE` for the move). The lock waits for a request that
  makes or moves a node at the same time. Such a request has
  `FOR SHARE` on the folder that gets the node. Then Cicada reads
  the next level on a new READ COMMITTED snapshot. This snapshot
  sees a child that a transaction committed during the walk, and the
  walk includes it (refer to `collect_subtree_layers` in
  `db/query/node/tree.rs`).

  One `WITH RECURSIVE` write calculates the subtree from one
  snapshot, and it cannot scan again after it waits for those locks.
  A child that a request makes during the archive then stays active
  below an archived folder. The locks corrected this bug. A request
  that makes a node gets only the folder lock and not the tree lock
  of the filesystem. No other lock prevents this condition.

  The number of statements increases with the tree depth and not
  with the node count. The move to a different filesystem gets the
  inodes of a level in one statement and writes the level again in a
  second statement. The number of rows that each statement locks and
  writes increases with the subtree.

  A node restore is different. It resolves equal names one node at a
  time, with some statements for each restored node.

  A read-only list can use a recursive CTE (the descendant counts of
  `list_archived_nodes`). For such a list, one snapshot is correct.
- **Used:** trigram GIN indexes (`pg_trgm`) on each name column that
  has a search. Before these indexes, the search compared the names
  in Rust after a full table scan. The indexes are for the `terms`
  filters of the `List*` requests. They are also for the substring
  search and the similarity search of the Search endpoint, which
  occur in SQL. A `terms` filter is one `ILIKE` clause for each
  term, because Postgres cannot use an index for `ILIKE ALL(array)`.

  The extension must be available in each deployment. The standard
  Postgres images include it, and it is a trusted extension. A
  superuser is not necessary. The CREATE privilege on the database
  is necessary to install it, and the owner of the database has this
  privilege.
- **Used:** the reads that used many queries are one query at this
  time. `list_groups` reads all four member kinds in one statement
  with `UNION ALL` and `unnest`. Because the statement has one
  snapshot, a group that gets a new name during the read cannot show
  with the two names. Policy records have their filesystems and
  their environments as derived JSON columns
  (`query::policy::record_cols`, refer to the rule for derived
  columns in the schema conventions). As a result, each policy
  SELECT is one query to the database and not three. This includes
  the query that resolves the permissions of each request, which
  Cicada uses most frequently.

## Changing row shapes

A schema change usually has Rust changes in the same commit:

- `db/row.rs`: the mapping from the row to the entity for the
  changed table.
- `db/config/`: the config type of the table, if the change is a
  config field. Then there is no schema change.
- `client/rs/src/entities/`: the entity type, if the structure of
  the API changes. Then increase the version of the client crate and
  make the TypeScript types again with typeshare.
- `db/tests/`: add tests for the change to the integration suite.

## Testing

```sh
DATABASE_URL=postgres://user:pass@localhost:5432/postgres \
  cargo test -p cicada_core
```

`#[sqlx::test]` makes an isolated temporary database for each test
and applies all the migrations to it. As a result, the suite
automatically does a test of each new migration.
