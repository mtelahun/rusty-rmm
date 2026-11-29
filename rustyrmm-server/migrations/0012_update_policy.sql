-- One Update policy per Environment; no row reads as the defaults.
CREATE TABLE update_policies (
    environment_id uuid PRIMARY KEY REFERENCES environments (id) ON DELETE CASCADE,
    enabled        boolean NOT NULL DEFAULT false,
    days           smallint[] NOT NULL DEFAULT '{}', -- ISO weekdays, 1 = Monday
    start_time     time NOT NULL DEFAULT '00:00',
    length_hours   smallint NOT NULL DEFAULT 1 CHECK (length_hours BETWEEN 1 AND 8),
    selection      smallint NOT NULL DEFAULT 1, -- common.v1.UpdateSelection
    reboot         smallint NOT NULL DEFAULT 2, -- operator.v1.UpdateRebootPolicy
    timezone       text NOT NULL DEFAULT 'UTC'
);
-- Every change, in the same transaction. No foreign key, so it outlives the Environment.
CREATE TABLE update_policy_audit (
    id                bigserial PRIMARY KEY,
    environment_id    uuid NOT NULL,
    operator_username text NOT NULL,
    changed_at        timestamptz NOT NULL DEFAULT now(),
    old_policy        jsonb NOT NULL,
    new_policy        jsonb NOT NULL
);
