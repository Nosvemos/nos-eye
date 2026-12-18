-- What a run ended with beyond its status: the limits it reached, how many requests it
-- used, and for a failed run, why it failed. Written by nos-eye itself, never with an API key.

ALTER TABLE runs ADD COLUMN summary_json TEXT NOT NULL DEFAULT '{}';
