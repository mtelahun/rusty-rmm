-- kind: 1 = offline, 2 = behind, 3 = not back after reboot. Existing Alerts are offline.
ALTER TABLE alerts ADD COLUMN kind smallint NOT NULL DEFAULT 1 CHECK (kind BETWEEN 1 AND 3);

DROP INDEX alerts_one_open_per_endpoint;
CREATE UNIQUE INDEX alerts_one_open_per_endpoint_kind ON alerts (endpoint_id, kind) WHERE resolved_at IS NULL;
