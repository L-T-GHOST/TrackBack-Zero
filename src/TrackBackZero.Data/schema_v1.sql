CREATE TABLE SchemaInfo (version INTEGER NOT NULL PRIMARY KEY, applied_utc TEXT NOT NULL);

CREATE TABLE Decoy (
  decoy_id TEXT PRIMARY KEY,
  path TEXT NOT NULL COLLATE NOCASE,
  format TEXT NOT NULL CHECK (format IN ('Txt','Csv','Json','Env','Ini','Config','VaultExport')),
  expected_sha256 TEXT NOT NULL CHECK (length(expected_sha256)=64 AND expected_sha256 NOT GLOB '*[^0-9a-f]*'),
  file_identity TEXT,
  status TEXT NOT NULL CHECK (status IN ('Active','Missing','Modified','Removed')),
  created_utc TEXT NOT NULL);
CREATE UNIQUE INDEX ux_decoy_live_path ON Decoy(path) WHERE status <> 'Removed';

CREATE TABLE ProcessInstance (
  process_instance_id TEXT PRIMARY KEY,
  pid INTEGER NOT NULL,
  start_utc TEXT,
  parent_pid INTEGER,
  image_path TEXT,
  sha256 TEXT CHECK (sha256 IS NULL OR (length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*')),
  signer_status TEXT NOT NULL CHECK (signer_status IN ('Valid','Invalid','Unsigned','Unavailable','Error')),
  publisher TEXT);

CREATE TABLE TelemetryEvent (
  event_id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  source_event_id TEXT,
  event_utc TEXT NOT NULL,
  event_type TEXT NOT NULL,
  raw_reference TEXT,
  decoy_id TEXT REFERENCES Decoy(decoy_id),
  process_instance_id TEXT REFERENCES ProcessInstance(process_instance_id),
  linkage_status TEXT NOT NULL CHECK (linkage_status IN ('Resolved','Unresolved')),
  pid INTEGER,
  access_mask INTEGER);
CREATE UNIQUE INDEX ux_event_source ON TelemetryEvent(source, source_event_id, event_utc) WHERE source_event_id IS NOT NULL;
CREATE INDEX ix_event_time ON TelemetryEvent(event_utc);
CREATE INDEX ix_event_process ON TelemetryEvent(process_instance_id);

CREATE TABLE Alert (
  alert_id TEXT PRIMARY KEY,
  created_utc TEXT NOT NULL,
  priority_score INTEGER NOT NULL CHECK (priority_score BETWEEN 0 AND 100),
  severity_tier TEXT NOT NULL CHECK (severity_tier IN ('Low','Medium','High','CriticalReview')),
  status TEXT NOT NULL CHECK (status IN ('Open','Benign','Closed')),
  ruleset_version INTEGER NOT NULL);
CREATE INDEX ix_alert_time ON Alert(created_utc);

CREATE TABLE EvidenceLink (
  link_id TEXT PRIMARY KEY,
  alert_id TEXT NOT NULL REFERENCES Alert(alert_id),
  event_id TEXT NOT NULL REFERENCES TelemetryEvent(event_id),
  link_basis TEXT NOT NULL CHECK (link_basis IN ('ExactProcess','ProcessTree','TimeOnly')),
  confidence TEXT NOT NULL CHECK (confidence IN ('Confirmed','Probable','Unknown')),
  rule_version INTEGER NOT NULL);
CREATE INDEX ix_link_alert ON EvidenceLink(alert_id);

CREATE TABLE AlertReason (
  reason_id TEXT PRIMARY KEY,
  alert_id TEXT NOT NULL REFERENCES Alert(alert_id),
  rule_id TEXT NOT NULL,
  rule_version INTEGER NOT NULL,
  contribution INTEGER NOT NULL,
  explanation TEXT NOT NULL);

CREATE TABLE UserAction (
  action_id TEXT PRIMARY KEY,
  alert_id TEXT REFERENCES Alert(alert_id),
  action_type TEXT NOT NULL CHECK (action_type IN ('Approve','Cancel','Restore','MarkBenign','RevokeAllow','Pause','Resume','Export')),
  action_utc TEXT NOT NULL,
  request_id TEXT NOT NULL UNIQUE,
  actor TEXT NOT NULL);

CREATE TABLE QuarantineItem (
  item_id TEXT PRIMARY KEY,
  process_instance_id TEXT REFERENCES ProcessInstance(process_instance_id),
  approval_action_id TEXT REFERENCES UserAction(action_id),
  original_path TEXT NOT NULL,
  quarantine_path TEXT,
  sha256 TEXT NOT NULL CHECK (length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  status TEXT NOT NULL CHECK (status IN ('Proposed','Pending','Quarantined','Restored','Failed')),
  created_utc TEXT NOT NULL,
  updated_utc TEXT NOT NULL,
  CHECK (status <> 'Quarantined' OR (approval_action_id IS NOT NULL AND quarantine_path IS NOT NULL)));

CREATE TABLE CollectorHealth (
  source TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK (status IN ('Active','Degraded','Unavailable','Paused')),
  last_event_utc TEXT,
  failure_info TEXT,
  updated_utc TEXT NOT NULL);
