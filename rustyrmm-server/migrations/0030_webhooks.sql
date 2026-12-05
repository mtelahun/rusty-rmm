-- Webhooks: an Environment's Slack, Teams or generic JSON endpoints, and their queued posts.
CREATE TABLE environment_webhooks (
    id uuid PRIMARY KEY,
    environment_id uuid NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    url text NOT NULL,
    format text NOT NULL CHECK (format IN ('slack', 'teams', 'json')),
    -- Plain text: the Server signs "json" posts with it.
    secret text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX environment_webhooks_environment ON environment_webhooks (environment_id);

-- The exact JSON to post. No URL or secret: the sender joins the webhook row.
CREATE TABLE webhook_outbox (
    id uuid PRIMARY KEY,
    webhook_id uuid NOT NULL REFERENCES environment_webhooks(id) ON DELETE CASCADE,
    body text NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX webhook_outbox_next_attempt ON webhook_outbox (next_attempt_at);
