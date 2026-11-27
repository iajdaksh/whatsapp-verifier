import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { DatabaseSync } from 'node:sqlite';

const phonePattern = /^\+[1-9]\d{6,14}$/;
const digest = value => createHash('sha256').update(value).digest('hex');
const hour = 3_600_000;
const day = 24 * hour;
const ipNumberLimit = 5;

export function normalizeIp(value) {
  if (typeof value !== 'string' || !isIP(value) || value.includes('%')) return null;
  if (isIP(value) === 4) return value;
  const ip = new URL(`http://[${value}]`).hostname.slice(1, -1);
  const mapped = ip.match(/^::ffff:([a-f0-9]{1,4}):([a-f0-9]{1,4})$/);
  if (!mapped) return ip;
  return mapped.slice(1).flatMap(part => {
    const word = Number.parseInt(part, 16);
    return [word >>> 8, word & 255];
  }).join('.');
}

function equal(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function createVerifier({ businessNumber, phoneNumberId, appSecret, verifyToken, database, seconds = 7, webhook = false }) {
  if (typeof businessNumber !== 'string' || !phonePattern.test(businessNumber)) {
    throw new TypeError('Set WHATSAPP_BUSINESS_NUMBER (businessNumber) in international format, starting with +, for example +919876543210.');
  }
  if (!database) throw new TypeError('A SQLite database path is required.');
  if (!Number.isInteger(seconds) || seconds < 1 || seconds > 600) {
    throw new RangeError('seconds must be an integer from 1 to 600.');
  }
  const db = new DatabaseSync(database);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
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
    CREATE TABLE IF NOT EXISTS verification_webhooks (
      id TEXT PRIMARY KEY,
      verification_ref TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      available_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS verification_webhooks_by_time ON verification_webhooks (available_at);
  `);
  const insert = db.prepare('INSERT INTO verifications VALUES (?, ?, ?, ?, NULL)');
  const lookup = db.prepare('SELECT phone, expires_at, verified_at FROM verifications WHERE id_hash = ?');
  const verify = db.prepare(`UPDATE verifications SET verified_at = ?
    WHERE code_hash = ? AND phone = ? AND expires_at > ? AND verified_at IS NULL
    RETURNING id_hash`);
  const getLimit = db.prepare('SELECT * FROM verification_limits WHERE phone = ?');
  const saveLimit = db.prepare(`
    INSERT INTO verification_limits VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(phone) DO UPDATE SET failures = excluded.failures, stage = excluded.stage,
      blocked_until = excluded.blocked_until, attempt_id = excluded.attempt_id`);
  const resetLimit = db.prepare('DELETE FROM verification_limits WHERE phone = ? AND attempt_id = ?');
  const enqueue = db.prepare('INSERT INTO verification_webhooks (id, verification_ref, available_at) VALUES (?, ?, ?)');
  const claim = db.prepare(`UPDATE verification_webhooks SET attempts = attempts + 1, available_at = ?
    WHERE id = (SELECT id FROM verification_webhooks WHERE available_at <= ? ORDER BY available_at LIMIT 1)
    RETURNING id, verification_ref, attempts`);
  const acknowledge = db.prepare('DELETE FROM verification_webhooks WHERE id = ? AND attempts = ?');
  const reschedule = db.prepare('UPDATE verification_webhooks SET available_at = ? WHERE id = ? AND attempts = ?');
  const invalidate = db.prepare("UPDATE verifications SET code_hash = 'expired:' || id_hash WHERE id_hash = ?");
  const claimIp = db.prepare('INSERT INTO verification_ips VALUES (?, ?)');
  const messageIp = db.prepare(`SELECT ip FROM verification_ips JOIN verifications
    ON attempt_id = id_hash WHERE code_hash = ? AND phone = ?`);
  const occupiedSlots = db.prepare(`
    SELECT MAX(COALESCE(verified_at + ?, expires_at)) AS release_at
    FROM verification_ips JOIN verifications ON attempt_id = id_hash
    WHERE ip = ? AND phone <> ?
    GROUP BY phone
    HAVING release_at > ?
    ORDER BY release_at ASC LIMIT ?`);
  const pruneIps = db.prepare(`DELETE FROM verification_ips WHERE attempt_id IN (
    SELECT attempt_id FROM verification_ips JOIN verifications ON attempt_id = id_hash
    WHERE COALESCE(verified_at + ?, expires_at) <= ?
  )`);
  const prune = db.prepare(`DELETE FROM verifications WHERE verified_at IS NULL AND expires_at < ?
    AND NOT EXISTS (SELECT 1 FROM verification_limits WHERE attempt_id = verifications.id_hash)`);
  function cleanExpired() {
    const now = Date.now();
    transaction(() => {
      pruneIps.run(day, now - day);
      prune.run(now - day);
    });
  }
  cleanExpired();
  const timer = setInterval(cleanExpired, hour).unref();

  function transaction(action) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = action();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  function currentLimit(phone, now) {
    let limit = getLimit.get(phone) ?? { failures: 0, stage: 0, blocked_until: 0, attempt_id: null };
    if (limit.attempt_id) {
      const attempt = lookup.get(limit.attempt_id);
      if (attempt.expires_at <= now) {
        invalidate.run(limit.attempt_id);
        limit.attempt_id = null;
        limit.failures++;
        if (limit.failures >= (limit.stage === 0 ? 5 : 3)) {
          limit.failures = 0;
          limit.stage++;
          limit.blocked_until = attempt.expires_at + (limit.stage === 1 ? hour : day);
        }
        saveLimit.run(phone, limit.failures, limit.stage, limit.blocked_until, null);
      }
    }
    if (limit.stage === 2 && limit.blocked_until <= now) {
      limit = { failures: 0, stage: 0, blocked_until: 0, attempt_id: null };
    }
    return limit;
  }

  function acceptMessage(phone, body, receivedAt = Date.now()) {
    if (!phonePattern.test(phone) || typeof body !== 'string' || !/^Verify [a-f0-9]{32}$/.test(body)) return false;
    return transaction(() => {
      const codeHash = digest(body);
      const source = messageIp.get(codeHash, phone);
      if (source && ipRetryAt(source.ip, phone, Date.now())) return false;
      const verified = verify.get(receivedAt, codeHash, phone, receivedAt);
      if (!verified) return false;
      resetLimit.run(phone, verified.id_hash);
      if (webhook) enqueue.run(randomBytes(16).toString('hex'), verified.id_hash, Date.now());
      return true;
    });
  }

  function ipRetryAt(ip, phone, now) {
    const slots = occupiedSlots.all(day, ip, phone, now, ipNumberLimit);
    return slots.length === ipNumberLimit ? slots[0].release_at : null;
  }

  return {
    acceptMessage,
    claimWebhook() {
      const now = Date.now();
      return claim.get(now + 30_000, now);
    },
    finishWebhook(event) { acknowledge.run(event.id, event.attempts); },
    retryWebhook(event) {
      const delay = Math.min(hour, 1000 * 2 ** Math.min(event.attempts, 12));
      reschedule.run(Date.now() + delay, event.id, event.attempts);
    },
    start(phone, { ip } = {}) {
      if (typeof phone !== 'string' || !phonePattern.test(phone)) {
        throw Object.assign(new Error('Enter a number with its country code.'), { status: 400 });
      }
      const clientIp = ip === undefined ? null : normalizeIp(ip);
      if (ip !== undefined && !clientIp) throw new TypeError('Expected a valid client IP address.');
      const id = randomBytes(32).toString('hex');
      const message = `Verify ${randomBytes(16).toString('hex')}`;
      const idHash = digest(id);
      const result = transaction(() => {
        const now = Date.now();
        const limit = currentLimit(phone, now);
        if (limit.blocked_until > now) return { retryAt: limit.blocked_until, scope: 'phone' };
        if (limit.attempt_id) return { pendingUntil: lookup.get(limit.attempt_id).expires_at };
        const retryAt = clientIp && ipRetryAt(clientIp, phone, now);
        if (retryAt) return { retryAt, scope: 'ip' };
        const expiresAt = now + seconds * 1000;
        insert.run(idHash, digest(message), phone, expiresAt);
        if (clientIp) claimIp.run(idHash, clientIp);
        saveLimit.run(phone, limit.failures, limit.stage, 0, idHash);
        return { expiresAt };
      });
      if (result.retryAt) {
        const message = result.scope === 'ip'
          ? 'This IP address already has five WhatsApp numbers verified or in progress.'
          : 'Too many failed verification attempts.';
        throw Object.assign(new Error(message), { status: 429, retryAt: result.retryAt });
      }
      if (result.pendingUntil) {
        throw Object.assign(new Error('A verification is already in progress for this number.'), {
          status: 409, retryAt: result.pendingUntil,
        });
      }
      const whatsappUrl = `https://wa.me/${businessNumber.slice(1)}?text=${encodeURIComponent(message)}`;
      return {
        id, expiresAt: result.expiresAt, whatsappUrl,
        ...(webhook && { verificationRef: idHash }),
      };
    },
    status(id) {
      if (typeof id !== 'string' || !/^[a-f0-9]{64}$/.test(id)) return null;
      const row = lookup.get(digest(id));
      if (!row) return null;
      if (row.verified_at !== null) {
        return { status: 'verified', phone: row.phone, verifiedAt: row.verified_at };
      }
      const now = Date.now();
      if (now < row.expires_at) return { status: 'pending' };
      return transaction(() => {
        const latest = lookup.get(digest(id));
        if (!latest) return null;
        if (latest.verified_at !== null) {
          return { status: 'verified', phone: latest.phone, verifiedAt: latest.verified_at };
        }
        const { blocked_until: retryAt } = currentLimit(latest.phone, now);
        return retryAt > now ? { status: 'expired', retryAt } : { status: 'expired' };
      });
    },
    challenge(query) {
      if (!verifyToken || query.get('hub.mode') !== 'subscribe' || !equal(query.get('hub.verify_token'), verifyToken)) return null;
      return query.get('hub.challenge') || null;
    },
    receive(rawBody, signature) {
      if (!appSecret || !phoneNumberId) return false;
      const receivedAt = Date.now();
      const expected = `sha256=${createHmac('sha256', appSecret).update(rawBody).digest('hex')}`;
      if (!equal(signature, expected)) return false;
      let payload;
      try { payload = JSON.parse(rawBody); }
      catch { throw Object.assign(new Error('Invalid JSON.'), { status: 400 }); }
      if (payload?.object !== 'whatsapp_business_account') return true;
      for (const entry of payload.entry ?? []) {
        for (const change of entry.changes ?? []) {
          if (change.field !== 'messages' || change.value?.metadata?.phone_number_id !== phoneNumberId) continue;
          for (const message of change.value.messages ?? []) {
            if (message.type === 'text') acceptMessage(`+${message.from}`, message.text?.body, receivedAt);
          }
        }
      }
      return true;
    },
    close() {
      clearInterval(timer);
      db.close();
    },
  };
}
