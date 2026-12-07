ALTER TABLE endpoints ADD COLUMN watched_services_add text[] NOT NULL DEFAULT '{}';
ALTER TABLE endpoints ADD COLUMN watched_services_exclude text[] NOT NULL DEFAULT '{}';

-- The services an Endpoint watches: the Environment's list plus the Endpoint's additions, minus
-- its exclusions (an exclusion wins), sorted.
CREATE FUNCTION endpoint_watched_services(eid uuid) RETURNS text[]
LANGUAGE sql STABLE AS $$
    SELECT coalesce(array_agg(n ORDER BY n), '{}')
    FROM (SELECT DISTINCT n
          FROM endpoints e
          JOIN environments env ON env.id = e.environment_id,
          unnest(env.watched_services || e.watched_services_add) AS n
          WHERE e.id = eid AND n <> ALL (e.watched_services_exclude)) w
$$;
