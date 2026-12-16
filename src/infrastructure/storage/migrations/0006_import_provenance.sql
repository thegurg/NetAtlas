-- Import provenance and report history.
--
-- Kept in its own migration (rather than appended to 0005) so databases that
-- already applied 0005 still receive these tables. IF NOT EXISTS makes this
-- safe for databases created from a 0005 that briefly contained the tables.

CREATE TABLE IF NOT EXISTS session_provenance (
    session_id      TEXT PRIMARY KEY REFERENCES scan_sessions(id) ON DELETE CASCADE,
    source          TEXT NOT NULL,
    recorded_at_ms  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_provenance_source ON session_provenance(source, recorded_at_ms DESC);

CREATE TABLE IF NOT EXISTS device_provenance (
    device_id       TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    source          TEXT NOT NULL,
    recorded_at_ms  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_device_provenance_source ON device_provenance(source, recorded_at_ms DESC);

CREATE TABLE IF NOT EXISTS import_reports (
    id              TEXT PRIMARY KEY,
    ran_at_ms       INTEGER NOT NULL,
    dry_run         INTEGER NOT NULL,
    schema_version  INTEGER NOT NULL,
    total_records   INTEGER NOT NULL,
    imported_count  INTEGER NOT NULL,
    conflict_count  INTEGER NOT NULL,
    notes_json      TEXT NOT NULL
);
