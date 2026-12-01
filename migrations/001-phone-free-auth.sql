CREATE TABLE IF NOT EXISTS verifications (
  id_hash TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL UNIQUE,
  phone TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  verified_at INTEGER
);
CREATE TABLE IF NOT EXISTS verification_limits (
  phone TEXT PRIMARY KEY,
  failures INTEGER NOT NULL,
  stage INTEGER NOT NULL,
  blocked_until INTEGER NOT NULL,
  attempt_id TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS verification_ips (
  attempt_id TEXT PRIMARY KEY,
  ip TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS verification_ips_by_ip ON verification_ips (ip);
CREATE TABLE IF NOT EXISTS auth_challenges (
  id_hash TEXT PRIMARY KEY,
  message_hash TEXT NOT NULL UNIQUE,
  session_hash TEXT NOT NULL,
  ip TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  sender_phone TEXT,
  verified_at INTEGER,
  consumed_at INTEGER,
  rate_limited_until INTEGER,
  failure_counted INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_challenges_by_ip_expiry
  ON auth_challenges (ip, expires_at);
CREATE INDEX IF NOT EXISTS auth_challenges_by_session
  ON auth_challenges (session_hash, expires_at);
CREATE TABLE IF NOT EXISTS auth_limits (
  ip TEXT PRIMARY KEY,
  failures INTEGER NOT NULL,
  stage INTEGER NOT NULL,
  blocked_until INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_ip_verifications (
  ip TEXT NOT NULL,
  phone TEXT NOT NULL,
  verified_at INTEGER NOT NULL,
  PRIMARY KEY (ip, phone)
);
CREATE INDEX IF NOT EXISTS auth_ip_verifications_by_time
  ON auth_ip_verifications (ip, verified_at);
INSERT INTO auth_ip_verifications (ip, phone, verified_at)
SELECT verification_ips.ip, verifications.phone, MAX(verifications.verified_at)
FROM verification_ips
JOIN verifications ON verifications.id_hash = verification_ips.attempt_id
WHERE verifications.verified_at IS NOT NULL
GROUP BY verification_ips.ip, verifications.phone
ON CONFLICT (ip, phone) DO UPDATE SET
  verified_at = MAX(auth_ip_verifications.verified_at, excluded.verified_at);
CREATE TABLE IF NOT EXISTS verification_webhooks (
  id TEXT PRIMARY KEY,
  verification_ref TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  available_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS verification_webhooks_by_time
  ON verification_webhooks (available_at);
