-- Serves the cross-Endpoint name search (`lower(name) LIKE '%x%'`).
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX installed_software_name_trgm ON installed_software USING gin (lower(name) gin_trgm_ops);
