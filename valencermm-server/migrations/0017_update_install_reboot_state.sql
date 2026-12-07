-- operator.v1.UpdateInstallRebootState; 0 is empty (no decision).
ALTER TABLE update_installs ADD COLUMN reboot_state smallint NOT NULL DEFAULT 0;
ALTER TABLE update_installs ADD COLUMN reboot_state_at timestamptz;
ALTER TABLE update_installs ADD COLUMN reboot_error text;
