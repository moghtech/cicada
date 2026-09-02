-- Device liveness for the websocket api: when the device last had
-- a live connection (last inbound frame, flushed periodically
-- while connected and at connect / disconnect).
ALTER TABLE devices ADD COLUMN last_seen_at TIMESTAMPTZ;

-- last_seen_at is liveness telemetry, not a config change: writes
-- touching only it must not bump updated_at (which the UI and
-- audit trail read as "when the device was last modified").
DROP TRIGGER devices_updated_at ON devices;

CREATE FUNCTION devices_bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS
$$
BEGIN
  IF ROW(NEW.name, NEW.public_key, NEW.enabled, NEW.groups)
     IS DISTINCT FROM
     ROW(OLD.name, OLD.public_key, OLD.enabled, OLD.groups)
  THEN
    NEW.updated_at = now();
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER devices_updated_at
  BEFORE UPDATE ON devices
  FOR EACH ROW EXECUTE FUNCTION devices_bump_updated_at();
