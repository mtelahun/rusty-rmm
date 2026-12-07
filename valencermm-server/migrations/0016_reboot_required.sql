ALTER TABLE endpoints ADD COLUMN reboot_required smallint;
ALTER TABLE endpoints ADD COLUMN reboot_required_since timestamptz;
