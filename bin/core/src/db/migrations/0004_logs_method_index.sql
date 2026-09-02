-- ListLogs gained a server-side Method sort (LogSortBy::Method:
-- method, then created_at DESC / id DESC within a method). Logs is
-- the one table that grows without bound, and the 0001 indexes
-- only carry created_at / actor / target orderings — without this
-- index every Method-sorted page is a full scan + top-N sort.
-- Matches the ascending sort exactly; the descending direction
-- pays a cheap per-method incremental sort.
CREATE INDEX logs_method ON logs (method, created_at DESC);
