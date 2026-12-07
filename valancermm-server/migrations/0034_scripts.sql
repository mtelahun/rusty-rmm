-- Scripts: global, named, Admin-curated; Commands record the name without a foreign key.
CREATE TABLE scripts (
    name            text PRIMARY KEY,
    interpreter     smallint NOT NULL,
    body            text NOT NULL,
    timeout_seconds integer NOT NULL,
    created_by      text NOT NULL,     -- Operator username
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE commands ADD COLUMN script_name text;
