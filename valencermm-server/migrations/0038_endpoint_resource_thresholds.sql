-- A per-Endpoint override of the Environment's resource thresholds; NULL inherits, 0 is off.
ALTER TABLE endpoints
    ADD COLUMN cpu_threshold_percent integer
        CHECK (cpu_threshold_percent IS NULL OR cpu_threshold_percent = 0
               OR cpu_threshold_percent BETWEEN 50 AND 99),
    ADD COLUMN memory_threshold_percent integer
        CHECK (memory_threshold_percent IS NULL OR memory_threshold_percent = 0
               OR memory_threshold_percent BETWEEN 50 AND 99),
    ADD COLUMN disk_threshold_percent integer
        CHECK (disk_threshold_percent IS NULL OR disk_threshold_percent = 0
               OR disk_threshold_percent BETWEEN 50 AND 99);
