-- Deleting an Environment removes its Pairing Tokens.
ALTER TABLE pairing_tokens DROP CONSTRAINT pairing_tokens_environment_id_fkey,
    ADD CONSTRAINT pairing_tokens_environment_id_fkey
        FOREIGN KEY (environment_id) REFERENCES environments (id) ON DELETE CASCADE;

-- Notifications outlive their Environment, so its name is copied (the id column stays, unlinked).
ALTER TABLE notifications ADD COLUMN environment_name text;
UPDATE notifications SET environment_name = e.name FROM environments e WHERE e.id = environment_id;
ALTER TABLE notifications ALTER COLUMN environment_name SET NOT NULL;
ALTER TABLE notifications DROP CONSTRAINT notifications_environment_id_fkey;
