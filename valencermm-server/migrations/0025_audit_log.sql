-- Operator actions. No foreign keys: entries outlive the Environments and
-- Endpoints they name.
CREATE TABLE audit_log (
    id uuid PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT now(),
    actor text NOT NULL,
    action text NOT NULL,
    environment_id uuid,
    target_id uuid,
    target_name text NOT NULL DEFAULT '',
    detail jsonb NOT NULL DEFAULT '{}'
);

CREATE INDEX audit_log_environment ON audit_log (environment_id, id);
