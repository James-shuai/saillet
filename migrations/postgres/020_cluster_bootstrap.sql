ALTER TABLE clusters ADD COLUMN bootstrap_method TEXT NOT NULL DEFAULT '';
ALTER TABLE clusters ADD COLUMN join_key_version TEXT NOT NULL DEFAULT '';
ALTER TABLE clusters ADD COLUMN join_nonce BYTEA;
ALTER TABLE clusters ADD COLUMN join_ciphertext BYTEA;
