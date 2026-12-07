-- When the Endpoint last had no pending security Update (as of a known list); null = never seen so.
ALTER TABLE endpoints ADD COLUMN behind_since timestamptz;
-- Set when the latest Update check failed (unknown list); cleared by the next known list.
ALTER TABLE endpoints ADD COLUMN update_check_failed_at timestamptz;

ALTER TABLE update_policies
    ADD COLUMN behind_days    integer NOT NULL DEFAULT 14 CHECK (behind_days >= 1),
    ADD COLUMN behind_windows integer NOT NULL DEFAULT 2 CHECK (behind_windows >= 1),
    ADD COLUMN stale_days     integer NOT NULL DEFAULT 7 CHECK (stale_days >= 1);
