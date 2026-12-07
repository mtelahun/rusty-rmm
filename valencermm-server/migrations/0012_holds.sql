-- A Hold keeps matching Updates from being installed. endpoint_id null = the whole Environment.
-- Removing a Hold sets ended_at; rows are kept.
CREATE TABLE holds (
    id             uuid PRIMARY KEY,
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    endpoint_id    uuid REFERENCES endpoints (id) ON DELETE CASCADE,
    os             smallint NOT NULL, -- operator.v1.HoldOs
    match_pattern  text NOT NULL,     -- a glob (apt, dnf) or KB<digits> (windows)
    note           text NOT NULL,
    expires_at     timestamptz,
    created_by     text NOT NULL,     -- Operator username
    created_at     timestamptz NOT NULL DEFAULT now(),
    ended_at       timestamptz
);
CREATE INDEX holds_environment ON holds (environment_id);
