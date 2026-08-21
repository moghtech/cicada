-- Policies no longer apply to individual users / devices,
-- only to groups. Drop the per-member join tables.
DROP TABLE policy_users;
DROP TABLE policy_devices;
