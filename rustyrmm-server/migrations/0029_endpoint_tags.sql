CREATE TABLE endpoint_tags (
    endpoint_id uuid NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    tag text NOT NULL,
    PRIMARY KEY (endpoint_id, tag)
);
CREATE INDEX endpoint_tags_tag ON endpoint_tags (tag);
