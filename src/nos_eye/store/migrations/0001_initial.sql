-- Initial schema. See section 5 of docs/PLAN.md.
--
-- Every row belongs to a case, directly or through its run, and every
-- foreign key cascades, so deleting a case deletes everything attached to it.
-- Composite foreign keys on (id, case_id) stop a row from pointing at an
-- entity, finding, or run of another case.
-- Times are ISO 8601 UTC text, for example 2026-12-17T12:00:00+00:00.

CREATE TABLE cases (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    purpose TEXT NOT NULL CHECK (length(trim(purpose)) > 0),
    authorization_note TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
) STRICT;

CREATE INDEX cases_expires_at ON cases (expires_at);

CREATE TABLE case_scope (
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN (
        'domain', 'host', 'ip', 'asn', 'certificate',
        'organization', 'email', 'username', 'account', 'url'
    )),
    value TEXT NOT NULL,
    authorized INTEGER NOT NULL CHECK (authorized IN (0, 1)),
    PRIMARY KEY (case_id, kind, value)
) STRICT;

CREATE TABLE entities (
    id INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    type TEXT NOT NULL CHECK (type IN (
        'domain', 'host', 'ip', 'asn', 'certificate',
        'organization', 'email', 'username', 'account', 'url'
    )),
    value TEXT NOT NULL,
    normalized TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE (case_id, type, normalized),
    UNIQUE (id, case_id)
) STRICT;

CREATE TABLE runs (
    id INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    options_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    UNIQUE (id, case_id)
) STRICT;

CREATE INDEX runs_case_id ON runs (case_id);

CREATE TABLE findings (
    id INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    entity_id INTEGER NOT NULL,
    run_id INTEGER,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}',
    evidence_url TEXT,
    fetched_at TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK (confidence IN ('confirmed', 'likely', 'weak')),
    confidence_reason TEXT NOT NULL CHECK (length(trim(confidence_reason)) > 0),
    expires_at TEXT,
    UNIQUE (id, case_id),
    FOREIGN KEY (entity_id, case_id) REFERENCES entities (id, case_id) ON DELETE CASCADE,
    FOREIGN KEY (run_id, case_id) REFERENCES runs (id, case_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX findings_case_id ON findings (case_id);
CREATE INDEX findings_entity ON findings (entity_id, case_id);
CREATE INDEX findings_run ON findings (run_id, case_id);

CREATE TABLE relations (
    id INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    src_id INTEGER NOT NULL,
    dst_id INTEGER NOT NULL,
    type TEXT NOT NULL CHECK (length(trim(type)) > 0),
    -- A relation without evidence cannot be stored.
    finding_id INTEGER NOT NULL,
    CHECK (src_id <> dst_id),
    FOREIGN KEY (src_id, case_id) REFERENCES entities (id, case_id) ON DELETE CASCADE,
    FOREIGN KEY (dst_id, case_id) REFERENCES entities (id, case_id) ON DELETE CASCADE,
    FOREIGN KEY (finding_id, case_id) REFERENCES findings (id, case_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX relations_case_id ON relations (case_id);
CREATE INDEX relations_src ON relations (src_id, case_id);
CREATE INDEX relations_dst ON relations (dst_id, case_id);
CREATE INDEX relations_finding ON relations (finding_id, case_id);

CREATE TABLE source_calls (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    -- Only the host name: never a full URL, a key, or a response body.
    host TEXT NOT NULL CHECK (
        length(host) > 0
        AND instr(host, '/') = 0
        AND instr(host, '?') = 0
        AND instr(host, '@') = 0
    ),
    status INTEGER,
    outcome TEXT NOT NULL CHECK (outcome IN (
        'found', 'not_found', 'blocked', 'unknown', 'error', 'skipped'
    )),
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    from_cache INTEGER NOT NULL CHECK (from_cache IN (0, 1)),
    at TEXT NOT NULL
) STRICT;

CREATE INDEX source_calls_run_id ON source_calls (run_id);
