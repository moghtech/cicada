-- Cicada core initial schema.
--
-- Resource ids are UUIDv7 (time ordered), exposed over the API in
-- TypeID form (`fs_01m0grvwgbn2n1ewgh7scsdrec`), see
-- cicada_client::entities::typeid.

CREATE TABLE encryption_keys (
  id                      UUID PRIMARY KEY,
  name                    TEXT NOT NULL UNIQUE,
  kind                    TEXT NOT NULL CHECK (kind IN ('Memory', 'Disk')),
  key                     TEXT,
  verification            TEXT NOT NULL,
  verification_encrypted  TEXT NOT NULL,
  verification_nonce      TEXT NOT NULL,
  created_at              TIMESTAMPTZ NOT NULL,
  updated_at              TIMESTAMPTZ NOT NULL
);

CREATE TABLE users (
  id                 UUID PRIMARY KEY,
  username           TEXT NOT NULL UNIQUE,
  avatar             TEXT NOT NULL DEFAULT '',
  enabled            BOOLEAN NOT NULL DEFAULT FALSE,
  -- Password hash. Empty string means password login is not set up.
  password           TEXT NOT NULL DEFAULT '',
  passkey            JSONB,
  -- Empty string means TOTP is not set up.
  totp_secret        TEXT NOT NULL DEFAULT '',
  external_skip_2fa  BOOLEAN NOT NULL DEFAULT TRUE,
  groups             TEXT[] NOT NULL DEFAULT '{}',
  admin              BOOLEAN NOT NULL DEFAULT FALSE,
  super_admin        BOOLEAN NOT NULL DEFAULT FALSE,
  created_at         TIMESTAMPTZ NOT NULL,
  updated_at         TIMESTAMPTZ NOT NULL
);

CREATE TABLE external_logins (
  id           UUID PRIMARY KEY,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind         TEXT NOT NULL CHECK (kind IN ('Oidc', 'Github', 'Google')),
  external_id  TEXT NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL,
  UNIQUE (user_id, kind),
  UNIQUE (kind, external_id)
);

CREATE TABLE api_keys (
  id          UUID PRIMARY KEY,
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        TEXT NOT NULL DEFAULT '',
  key         TEXT NOT NULL UNIQUE,
  secret      TEXT NOT NULL,
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  expires     TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL,
  UNIQUE (user_id, name)
);

CREATE TABLE devices (
  id          UUID PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  public_key  TEXT NOT NULL UNIQUE,
  enabled     BOOLEAN NOT NULL DEFAULT FALSE,
  groups      TEXT[] NOT NULL DEFAULT '{}',
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE onboarding_keys (
  id          UUID PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  public_key  TEXT NOT NULL UNIQUE,
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  groups      TEXT[] NOT NULL DEFAULT '{}',
  expires     TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE filesystems (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  checkpointing   TEXT NOT NULL DEFAULT 'Enabled'
    CHECK (checkpointing IN ('Enabled', 'Disabled')),
  interpolation   TEXT NOT NULL DEFAULT 'Brackets'
    CHECK (interpolation IN ('Brackets', 'CurlyBrackets', 'EnvVar', 'Disabled')),
  -- Archive-before-delete: a first delete stamps this (hiding the row
  -- from normal queries), a second delete removes the row for real.
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL
);

-- Names only need to be unique among the living, so an archived
-- filesystem never blocks creating (or restoring) one with its name.
CREATE UNIQUE INDEX filesystems_name_active
  ON filesystems(name) WHERE archived IS NULL;

CREATE TABLE nodes (
  id              UUID PRIMARY KEY,
  filesystem      UUID NOT NULL REFERENCES filesystems(id) ON DELETE CASCADE,
  inode           BIGINT NOT NULL,
  -- Parent INODE number (not a node id). The root inode (1) has no row;
  -- inode allocation for real nodes starts at 2.
  parent          BIGINT NOT NULL DEFAULT 1,
  name            TEXT NOT NULL,
  perm            INTEGER,
  kind            TEXT NOT NULL DEFAULT 'Folder'
    CHECK (kind IN ('Folder', 'File')),
  checkpointing   TEXT NOT NULL DEFAULT 'Inherit'
    CHECK (checkpointing IN ('Inherit', 'Enabled', 'Disabled')),
  interpolation   TEXT NOT NULL DEFAULT 'Inherit'
    CHECK (interpolation IN ('Inherit', 'Brackets', 'CurlyBrackets', 'EnvVar', 'Disabled')),
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  -- Encrypted data envelope: wrapped DEK + ciphertext. All or none.
  data_key         TEXT,
  data_key_nonce   TEXT,
  data_data        TEXT,
  data_data_nonce  TEXT,
  -- Archive-before-delete, see filesystems.archived. Archiving a
  -- folder stamps its whole subtree.
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  UNIQUE (filesystem, inode),
  CHECK ((data_key IS NULL) = (data_data IS NULL)
     AND (data_key IS NULL) = (data_key_nonce IS NULL)
     AND (data_key IS NULL) = (data_data_nonce IS NULL))
);

CREATE INDEX nodes_fs_parent ON nodes(filesystem, parent);

-- Sibling names only collide among active nodes; archived subtrees
-- keep their names without blocking new nodes (inodes stay unique
-- across both, so restore never re-allocates them).
CREATE UNIQUE INDEX nodes_fs_parent_name_active
  ON nodes(filesystem, parent, name) WHERE archived IS NULL;

CREATE TABLE secrets (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  -- The environment this secret belongs to. The same name can
  -- exist in multiple environments; a read layers the requested
  -- environments (later ones win) into the secret map.
  environment     TEXT NOT NULL,
  description     TEXT NOT NULL DEFAULT '',
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT,
  data_key_nonce   TEXT,
  data_data        TEXT,
  data_data_nonce  TEXT,
  -- Archive-before-delete, see filesystems.archived.
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CHECK ((data_key IS NULL) = (data_data IS NULL)
     AND (data_key IS NULL) = (data_key_nonce IS NULL)
     AND (data_key IS NULL) = (data_data_nonce IS NULL))
);

CREATE INDEX secrets_environment ON secrets(environment);

-- (name, environment) only unique among active secrets, so archived
-- secrets never block creating (or restoring) one with their name.
CREATE UNIQUE INDEX secrets_name_environment_active
  ON secrets(name, environment) WHERE archived IS NULL;

CREATE TABLE checkpoints (
  id              UUID PRIMARY KEY,
  -- Polymorphic target: exactly one of node_id / secret_id is set.
  node_id         UUID REFERENCES nodes(id) ON DELETE CASCADE,
  secret_id       UUID REFERENCES secrets(id) ON DELETE CASCADE,
  name            TEXT NOT NULL DEFAULT '',
  description     TEXT NOT NULL DEFAULT '',
  encryption_key  UUID NOT NULL REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT NOT NULL,
  data_key_nonce   TEXT NOT NULL,
  data_data        TEXT NOT NULL,
  data_data_nonce  TEXT NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CHECK ((node_id IS NULL) <> (secret_id IS NULL))
);

CREATE INDEX checkpoints_node ON checkpoints(node_id);
CREATE INDEX checkpoints_secret ON checkpoints(secret_id);

CREATE TABLE policies (
  id                UUID PRIMARY KEY,
  name              TEXT NOT NULL UNIQUE,
  enabled           BOOLEAN NOT NULL DEFAULT TRUE,
  groups            TEXT[] NOT NULL DEFAULT '{}',
  -- Secret environments the groups may interpolate into files.
  environments      TEXT[] NOT NULL DEFAULT '{}',
  filesystem_write  BOOLEAN NOT NULL DEFAULT FALSE,
  -- Let the groups create / update / delete secrets in the environments.
  secret_write      BOOLEAN NOT NULL DEFAULT FALSE,
  created_at        TIMESTAMPTZ NOT NULL,
  updated_at        TIMESTAMPTZ NOT NULL
);

CREATE TABLE policy_filesystems (
  policy_id      UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  filesystem_id  UUID NOT NULL REFERENCES filesystems(id) ON DELETE CASCADE,
  PRIMARY KEY (policy_id, filesystem_id)
);

-- updated_at is enforced database-side on every UPDATE, so
-- application queries cannot forget to bump it (it is user-visible:
-- periphery surfaces node updated_at as file mtime).

CREATE FUNCTION bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

CREATE TRIGGER encryption_keys_updated_at
  BEFORE UPDATE ON encryption_keys
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER users_updated_at
  BEFORE UPDATE ON users
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER external_logins_updated_at
  BEFORE UPDATE ON external_logins
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER api_keys_updated_at
  BEFORE UPDATE ON api_keys
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER devices_updated_at
  BEFORE UPDATE ON devices
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER onboarding_keys_updated_at
  BEFORE UPDATE ON onboarding_keys
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER filesystems_updated_at
  BEFORE UPDATE ON filesystems
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER nodes_updated_at
  BEFORE UPDATE ON nodes
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER secrets_updated_at
  BEFORE UPDATE ON secrets
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER checkpoints_updated_at
  BEFORE UPDATE ON checkpoints
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER policies_updated_at
  BEFORE UPDATE ON policies
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
