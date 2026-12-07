-- Commands started together on an Environment share a batch id; single-Endpoint Commands have none.
ALTER TABLE commands ADD COLUMN batch_id uuid;
CREATE INDEX commands_batch_id ON commands (batch_id) WHERE batch_id IS NOT NULL;
