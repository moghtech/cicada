-- Sync status stamps (filesystems.synced_commit / last_sync /
-- last_error, filesystem_providers.last_sync) are telemetry, not
-- config: the provider poll writes them every cycle, and the
-- unconditional bump_updated_at trigger stamped updated_at each
-- time — making "last modified" lie for sourced filesystems and
-- their providers (cf. 0002 for devices.last_seen_at).
--
-- Unlike 0002's config-column whitelist, these compare the row
-- MINUS the status columns, so a future config column bumps
-- updated_at by default and only new status columns need adding
-- to the exclusion.
DROP TRIGGER filesystems_updated_at ON filesystems;

CREATE FUNCTION filesystems_bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS
$$
BEGIN
  IF to_jsonb(NEW) - 'updated_at' - 'synced_commit'
       - 'last_sync' - 'last_error'
     IS DISTINCT FROM
     to_jsonb(OLD) - 'updated_at' - 'synced_commit'
       - 'last_sync' - 'last_error'
  THEN
    NEW.updated_at = now();
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER filesystems_updated_at
  BEFORE UPDATE ON filesystems
  FOR EACH ROW EXECUTE FUNCTION filesystems_bump_updated_at();

DROP TRIGGER filesystem_providers_updated_at ON filesystem_providers;

CREATE FUNCTION filesystem_providers_bump_updated_at()
RETURNS trigger
LANGUAGE plpgsql AS
$$
BEGIN
  IF to_jsonb(NEW) - 'updated_at' - 'last_sync'
     IS DISTINCT FROM
     to_jsonb(OLD) - 'updated_at' - 'last_sync'
  THEN
    NEW.updated_at = now();
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER filesystem_providers_updated_at
  BEFORE UPDATE ON filesystem_providers
  FOR EACH ROW EXECUTE FUNCTION filesystem_providers_bump_updated_at();
