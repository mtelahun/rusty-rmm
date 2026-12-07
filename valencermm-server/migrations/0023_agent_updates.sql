-- What the Agent said in its latest Hello (empty: an Agent older than protocol 3).
ALTER TABLE endpoints
    ADD COLUMN agent_version text NOT NULL DEFAULT '',
    ADD COLUMN agent_target  text NOT NULL DEFAULT '';

-- Agent updates: like Update Installs, no foreign key to endpoints, so the record outlives a
-- deleted Endpoint and its hostname is copied.
CREATE TABLE agent_updates (
    id                uuid PRIMARY KEY,
    endpoint_id       uuid NOT NULL,
    endpoint_hostname text NOT NULL,
    operator_username text NOT NULL,
    from_version      text NOT NULL,
    version           text NOT NULL,
    target            text NOT NULL,
    status            smallint NOT NULL, -- operator.v1.AgentUpdateStatus
    error             text NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL DEFAULT now(),
    finished_at       timestamptz
);
CREATE INDEX agent_updates_endpoint_created ON agent_updates (endpoint_id, created_at DESC);
-- One pending Agent update per Endpoint.
CREATE UNIQUE INDEX agent_updates_one_pending ON agent_updates (endpoint_id) WHERE status = 1;
