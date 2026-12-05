-- Service down Alerts (kind 7): a watched systemd unit that is not running. Notification kinds 14
-- (service down) and 15 (service back up) carry the service name in notifications.detail.
ALTER TABLE environments ADD COLUMN watched_services text[] NOT NULL DEFAULT '{}';

ALTER TABLE alerts DROP CONSTRAINT alerts_kind_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_kind_check CHECK (kind BETWEEN 1 AND 7);

-- One open Alert per Endpoint and kind, except service down: one per Endpoint and service
-- (the service name is alerts.detail).
DROP INDEX alerts_one_open_per_endpoint_kind;
CREATE UNIQUE INDEX alerts_one_open_per_endpoint_kind ON alerts (endpoint_id, kind)
    WHERE resolved_at IS NULL AND kind <> 7;
CREATE UNIQUE INDEX alerts_one_open_per_endpoint_service ON alerts (endpoint_id, detail)
    WHERE resolved_at IS NULL AND kind = 7;

-- The latest reported state of each watched service. status: 1 running, 2 stopped, 3 not found.
-- down_reports counts consecutive Samples reporting it stopped.
CREATE TABLE endpoint_services (
    endpoint_id  uuid NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    name         text NOT NULL,
    status       smallint NOT NULL,
    down_reports integer NOT NULL DEFAULT 0,
    reported_at  timestamptz NOT NULL,
    PRIMARY KEY (endpoint_id, name)
);
