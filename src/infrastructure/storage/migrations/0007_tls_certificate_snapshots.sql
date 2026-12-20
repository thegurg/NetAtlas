-- Record TLS certificate fingerprints in per-session device snapshots so
-- certificate rotation can be detected between sessions.
ALTER TABLE device_sessions ADD COLUMN tls_certificates_json TEXT NOT NULL DEFAULT '[]';
