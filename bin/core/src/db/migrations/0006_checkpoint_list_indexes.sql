-- list_checkpoints orders by created_at DESC within a target (and
-- now paginates with LIMIT/OFFSET), which the single-column target
-- indexes cannot serve. Replace them with composite indexes so the
-- checkpoint history of a node / secret reads in index order.
DROP INDEX checkpoints_node;
DROP INDEX checkpoints_secret;
CREATE INDEX checkpoints_node
  ON checkpoints(node_id, created_at DESC);
CREATE INDEX checkpoints_secret
  ON checkpoints(secret_id, created_at DESC);
