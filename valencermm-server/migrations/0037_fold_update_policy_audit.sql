-- Folds update_policy_audit into audit_log, then drops it.
-- Ids are UUIDv7-style, built from changed_at so ORDER BY id matches time order against new
-- entries: 48-bit unix milliseconds, version 7, variant 8, and the row's rank by old id in the
-- low 48 bits (keeps same-millisecond rows in their old order).
INSERT INTO audit_log (id, at, actor, action, environment_id, target_id, target_name, detail)
SELECT (lpad(to_hex(floor(extract(epoch FROM a.changed_at) * 1000)::bigint), 12, '0')
            || '7000' || '8000' || lpad(to_hex(a.n), 12, '0'))::uuid,
       a.changed_at,
       a.operator_username,
       'set_update_policy',
       a.environment_id,
       a.environment_id,
       coalesce(e.name, ''),
       jsonb_build_object('old', a.old_policy, 'new', a.new_policy)
FROM (SELECT *, row_number() OVER (ORDER BY id) AS n FROM update_policy_audit) a
LEFT JOIN environments e ON e.id = a.environment_id;

DROP TABLE update_policy_audit;
