-- The Update Install a not back after reboot Alert (kind 3) belongs to; null for other kinds.
-- Notification kinds are now 1 to 6: went offline, back online, went behind, no longer behind,
-- not back after reboot, back after reboot.
ALTER TABLE alerts ADD COLUMN update_install_id uuid;
