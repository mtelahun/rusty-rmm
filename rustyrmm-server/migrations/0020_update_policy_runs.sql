-- One row per Endpoint per Update window the scheduler acted on. The primary key makes creation
-- idempotent and caps a window at one Update Install. The policy is snapshotted when the row is
-- created, so later edits don't change that window.
CREATE TABLE update_policy_runs (
    endpoint_id       uuid NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    window_start      timestamptz NOT NULL,
    window_end        timestamptz NOT NULL,
    state             smallint NOT NULL, -- 1 pending, 2 started, 3 missed, 4 missed (busy)
    selection         smallint NOT NULL, -- common.v1.UpdateSelection
    reboot            smallint NOT NULL, -- common.v1.RebootPolicy
    update_install_id uuid, -- no foreign key, like update_installs' own references
    next_attempt_at   timestamptz, -- set after a busy retry is scheduled
    PRIMARY KEY (endpoint_id, window_start)
);
