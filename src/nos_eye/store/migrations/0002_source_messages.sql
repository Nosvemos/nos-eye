-- Why a source call ended the way it did, for example "Set HIBP_API_KEY to use hibp."
-- Reports read these back to show why a source could not be checked.
-- Messages are written by nos-eye itself and never contain an API key.

CREATE TABLE source_messages (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    entity TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN (
        'found', 'not_found', 'blocked', 'unknown', 'error', 'skipped'
    )),
    message TEXT NOT NULL CHECK (length(trim(message)) > 0),
    at TEXT NOT NULL
) STRICT;

CREATE INDEX source_messages_run_id ON source_messages (run_id);
