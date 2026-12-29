-- Programs the user marked as expected. Rows are revoked, never deleted.
CREATE TABLE AllowEntry (
  entry_id TEXT PRIMARY KEY,
  sha256 TEXT NOT NULL CHECK (length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  image_path TEXT NOT NULL COLLATE NOCASE,
  decoy_path TEXT NOT NULL COLLATE NOCASE,
  action_id TEXT NOT NULL REFERENCES UserAction(action_id),
  created_utc TEXT NOT NULL,
  revoked_utc TEXT);
CREATE INDEX ix_allow ON AllowEntry(sha256, image_path, decoy_path);
