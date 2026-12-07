-- The window key of a scheduled run: the local date of its window start in the Endpoint's timezone
-- and the policy's start time, fixed when the row is created. NULL on rows from before this
-- migration, which are never rolled up.
ALTER TABLE update_policy_runs
    ADD COLUMN rollup_local_date date,
    ADD COLUMN rollup_start_time time;

-- One row per Environment and window key, written once every run with that key has ended and none
-- is pending. The counts are final: a closed rollup is never recomputed.
CREATE TABLE update_window_rollups (
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    local_date     date NOT NULL,
    start_time     time NOT NULL,
    succeeded      integer NOT NULL,
    failed         integer NOT NULL,
    interrupted    integer NOT NULL,
    missed         integer NOT NULL,
    missed_busy    integer NOT NULL,
    in_progress    integer NOT NULL, -- started, but the install had not finished when closed
    closed_at      timestamptz NOT NULL,
    PRIMARY KEY (environment_id, local_date, start_time)
);
