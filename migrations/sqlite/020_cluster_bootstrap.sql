ALTER TABLE clusters ADD COLUMN bootstrap_method TEXT NOT NULL DEFAULT '';
ALTER TABLE clusters ADD COLUMN join_key_version TEXT NOT NULL DEFAULT '';
ALTER TABLE clusters ADD COLUMN join_nonce BLOB;
ALTER TABLE clusters ADD COLUMN join_ciphertext BLOB;
