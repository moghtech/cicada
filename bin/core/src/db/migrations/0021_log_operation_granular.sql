-- Granular audit operations: Write splits into Create / Update /
-- Archive / Delete (reads stay Read). Deletes of archivable
-- resources record Archive when the request archived the resource
-- (the first stage of the two-stage delete) and Delete when it
-- removed one permanently, decided at record time in
-- api/audit.rs.
--
-- Existing Write rows are reclassified by method name — required,
-- not cosmetic: the Rust enum no longer parses 'Write', so
-- leftover rows would fail ListLogs. Whether a past delete
-- archived or removed permanently is not recoverable, so all past
-- deletes read as Delete.

ALTER TABLE logs DROP CONSTRAINT logs_operation_check;

UPDATE logs SET operation = CASE
  WHEN method LIKE 'Create%' THEN 'Create'
  WHEN method LIKE 'Delete%' OR method LIKE 'BatchDelete%'
    THEN 'Delete'
  ELSE 'Update'
END
WHERE operation = 'Write';

ALTER TABLE logs ADD CONSTRAINT logs_operation_check CHECK (
  operation IN ('Read', 'Create', 'Update', 'Archive', 'Delete')
);
