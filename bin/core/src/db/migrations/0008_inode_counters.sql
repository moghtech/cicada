-- create_node allocated inodes with MAX(inode) + 1 inside the
-- INSERT, retrying on the (filesystem, inode) unique race. Under
-- concurrent creates into one filesystem the retries can exhaust
-- (observed at ~8 concurrent writers), and the cross-filesystem
-- move's MAX(inode) allocation raced the same way. A counter row
-- per filesystem allocates atomically instead — one UPSERT, no
-- retries — and never reuses the inode of a purged node.
CREATE TABLE inode_counters (
  filesystem  UUID PRIMARY KEY
    REFERENCES filesystems(id) ON DELETE CASCADE,
  -- The most recently allocated inode. Allocation starts at 2 —
  -- the root inode 1 has no row.
  last_inode  BIGINT NOT NULL
);

-- Seed from the current allocation state (archived nodes included:
-- their inodes come back on restore and must not be reissued).
INSERT INTO inode_counters (filesystem, last_inode)
SELECT filesystem, MAX(inode) FROM nodes GROUP BY filesystem;
