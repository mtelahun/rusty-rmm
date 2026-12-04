-- The software installed on each Endpoint, replaced by every known list the Agent sends.
-- No key: a name can be installed more than once (other versions or architectures).
CREATE TABLE installed_software (
    endpoint_id  uuid NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    name         text NOT NULL,
    version      text NOT NULL,
    publisher    text,
    architecture text
);
CREATE INDEX installed_software_endpoint_name ON installed_software (endpoint_id, name);

-- When the Agent last reported a known list; null = never.
ALTER TABLE endpoints ADD COLUMN software_reported_at timestamptz;
