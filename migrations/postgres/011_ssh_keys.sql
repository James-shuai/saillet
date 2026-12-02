CREATE TABLE ssh_keys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL, key_type TEXT NOT NULL, fingerprint_sha256 TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL, last_used_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL);
CREATE INDEX ssh_keys_user ON ssh_keys(user_id, created_at);
