-- Resource Alerts: high CPU (kind 4), high memory (kind 5) and disk almost full (kind 6), from Samples.
-- Per-Environment thresholds in percent; 0 turns that kind off.
ALTER TABLE environments
    ADD COLUMN cpu_threshold_percent    integer NOT NULL DEFAULT 90
        CHECK (cpu_threshold_percent = 0 OR cpu_threshold_percent BETWEEN 50 AND 99),
    ADD COLUMN memory_threshold_percent integer NOT NULL DEFAULT 90
        CHECK (memory_threshold_percent = 0 OR memory_threshold_percent BETWEEN 50 AND 99),
    ADD COLUMN disk_threshold_percent   integer NOT NULL DEFAULT 90
        CHECK (disk_threshold_percent = 0 OR disk_threshold_percent BETWEEN 50 AND 99);

ALTER TABLE alerts DROP CONSTRAINT alerts_kind_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_kind_check CHECK (kind BETWEEN 1 AND 6);
-- What crossed the threshold, for the resource kinds (e.g. "/var is 95% full").
ALTER TABLE alerts ADD COLUMN detail text;

-- Notification kinds 8 to 13: high CPU, CPU back to normal, high memory, memory back to normal,
-- disk almost full, disk back to normal. detail is as on the Alert.
ALTER TABLE notifications ADD COLUMN detail text;
