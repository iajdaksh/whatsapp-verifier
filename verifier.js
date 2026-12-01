import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { DatabaseSync } from 'node:sqlite';

const phonePattern = /^\+[1-9]\d{6,14}$/;
const tokenPattern = /^[a-f0-9]{64}$/;
const sessionPattern = /^[A-Za-z0-9_-]{43}$/;
const digest = value => createHash('sha256').update(value, 'utf8').digest('hex');
const hour = 3_600_000;
const day = 24 * hour;
const ipNumberLimit = 5;
const failureThresholds = [5, 3];
const applicationNamePattern = /^[^\r\n\u2028\u2029]{1,80}$/;

function validApplicationDomain(value) {
  if (typeof value !== 'string' || value.length > 260) return false;
  const match = value.match(/^([^:]+)(?::(\d{1,5}))?$/);
  if (!match) return false;
  const labels = match[1].split('.');
  if (labels.some(label => label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) return false;
  if (match[2] && (Number(match[2]) < 1 || Number(match[2]) > 65535)) return false;
  return true;
}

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

export function formatAuthenticationMessage({ applicationName, applicationDomain, token }) {
  if (typeof applicationName !== 'string' || !applicationName.trim() ||
      !applicationNamePattern.test(applicationName)) {
    throw new TypeError('applicationName must be a non-empty, single-line name of at most 80 characters.');
  }
  if (!validApplicationDomain(applicationDomain)) {
    throw new TypeError('applicationDomain must be a trusted hostname, optionally with a port.');
  }
  if (typeof token !== 'string' || !tokenPattern.test(token)) {
    throw new TypeError('token must be a 256-bit lowercase hexadecimal value.');
  }
  return [
    `Sign in to ${applicationName} (${applicationDomain})`,
    'Purpose: Verify ownership of your WhatsApp number.',
    `Security warning: Only send this message if you started verification on ${applicationDomain}. Never share it.`,
    `AUTH: ${token}`,
    'Valid for 7 seconds.',
  ].join('\n');
}

export function createVerifier({
  businessNumber, phoneNumberId, appSecret, verifyToken, database, webhook = false,
  applicationName = 'WhatsApp Verifier', applicationDomain = 'localhost:3000',
}) {
  if (typeof businessNumber !== 'string' || !phonePattern.test(businessNumber)) {
    throw new TypeError('Set WHATSAPP_BUSINESS_NUMBER (businessNumber) in international format, starting with +, for example +919876543210.');
  }
  if (!database) throw new TypeError('A SQLite database path is required.');
  if (typeof applicationName !== 'string' || !applicationName.trim() ||
      !applicationNamePattern.test(applicationName)) {
    throw new TypeError('Set a valid APPLICATION_NAME.');
  }
  if (!validApplicationDomain(applicationDomain)) {
    throw new TypeError('Set a valid APPLICATION_DOMAIN hostname, optionally with a port.');
  }

  const db = new DatabaseSync(database);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
  db.exec(readFileSync(new URL('./migrations/001-phone-free-auth.sql', import.meta.url), 'utf8'));

  const insertChallenge = db.prepare(`INSERT INTO auth_challenges
    (id_hash, message_hash, session_hash, ip, expires_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?)`);
  const findChallengeById = db.prepare(`SELECT id_hash, message_hash, session_hash, ip, expires_at,
    sender_phone, verified_at, consumed_at, rate_limited_until, failure_counted
    FROM auth_challenges WHERE id_hash = ?`);
  const findChallengeByMessage = db.prepare('SELECT * FROM auth_challenges WHERE message_hash = ?');
  const consumeChallenge = db.prepare(`UPDATE auth_challenges SET sender_phone = ?, verified_at = ?,
    consumed_at = ? WHERE id_hash = ? AND expires_at > ? AND verified_at IS NULL
    AND consumed_at IS NULL RETURNING id_hash`);
  const limitForIp = db.prepare('SELECT failures, stage, blocked_until FROM auth_limits WHERE ip = ?');
  const saveLimit = db.prepare(`INSERT INTO auth_limits (ip, failures, stage, blocked_until)
    VALUES (?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET failures = excluded.failures,
    stage = excluded.stage, blocked_until = excluded.blocked_until`);
  const resetLimit = db.prepare('DELETE FROM auth_limits WHERE ip = ?');
  const expiredChallenges = db.prepare(`SELECT id_hash, expires_at FROM auth_challenges
    WHERE ip = ? AND verified_at IS NULL AND consumed_at IS NULL AND failure_counted = 0
      AND expires_at <= ? ORDER BY expires_at`);
  const countFailure = db.prepare(`UPDATE auth_challenges SET consumed_at = expires_at,
    failure_counted = 1 WHERE id_hash = ? AND consumed_at IS NULL AND verified_at IS NULL
    AND expires_at <= ?`);
  const activeForIp = db.prepare(`SELECT expires_at FROM auth_challenges
    WHERE ip = ? AND expires_at > ? AND verified_at IS NULL AND consumed_at IS NULL
    ORDER BY expires_at`);
  const activeForSession = db.prepare(`SELECT expires_at FROM auth_challenges
    WHERE session_hash = ? AND expires_at > ? AND verified_at IS NULL AND consumed_at IS NULL
    LIMIT 1`);
  const activeLimit = db.prepare(`SELECT MIN(expires_at) AS retry_at FROM auth_challenges
    WHERE ip = ? AND expires_at > ? AND verified_at IS NULL AND consumed_at IS NULL`);
  const numberLimit = db.prepare(`SELECT phone, verified_at + ? AS release_at
    FROM auth_ip_verifications WHERE ip = ? AND verified_at + ? > ?
    ORDER BY release_at`);
  const saveIpVerification = db.prepare(`INSERT INTO auth_ip_verifications (ip, phone, verified_at)
    VALUES (?, ?, ?) ON CONFLICT(ip, phone) DO UPDATE SET verified_at = excluded.verified_at`);
  const legacyPhoneLimit = db.prepare('SELECT blocked_until FROM verification_limits WHERE phone = ?');
  const clearLegacyPhoneLimit = db.prepare('DELETE FROM verification_limits WHERE phone = ?');
  const rateLimitChallenge = db.prepare(`UPDATE auth_challenges SET consumed_at = ?,
    rate_limited_until = ? WHERE id_hash = ? AND consumed_at IS NULL AND verified_at IS NULL`);
  const enqueue = db.prepare(`INSERT INTO verification_webhooks (id, verification_ref, available_at)
    VALUES (?, ?, ?)`);
  const claim = db.prepare(`UPDATE verification_webhooks SET attempts = attempts + 1, available_at = ?
    WHERE id = (SELECT id FROM verification_webhooks WHERE available_at <= ? ORDER BY available_at LIMIT 1)
    RETURNING id, verification_ref, attempts`);
  const acknowledge = db.prepare('DELETE FROM verification_webhooks WHERE id = ? AND attempts = ?');
  const reschedule = db.prepare('UPDATE verification_webhooks SET available_at = ? WHERE id = ? AND attempts = ?');
  const cleanup = db.prepare(`DELETE FROM auth_challenges
    WHERE (verified_at IS NULL AND failure_counted = 1 AND expires_at < ?)
       OR (verified_at IS NULL AND rate_limited_until < ? AND rate_limited_until IS NOT NULL)`);
  const pruneIpVerifications = db.prepare('DELETE FROM auth_ip_verifications WHERE verified_at + ? <= ?');
  const pruneLegacyIps = db.prepare(`DELETE FROM verification_ips WHERE attempt_id IN (
    SELECT attempt_id FROM verification_ips JOIN verifications ON attempt_id = id_hash
    WHERE COALESCE(verified_at + ?, expires_at) <= ?
  )`);
  const pruneLegacyVerifications = db.prepare(`DELETE FROM verifications
    WHERE verified_at IS NULL AND expires_at < ?
      AND NOT EXISTS (SELECT 1 FROM verification_limits WHERE attempt_id = verifications.id_hash)`);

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

  function currentLimit(ip, now) {
    const current = limitForIp.get(ip);
    if (!current) return { failures: 0, stage: 0, blocked_until: 0 };
    if (current.stage === 2 && current.blocked_until <= now) {
      resetLimit.run(ip);
      return { failures: 0, stage: 0, blocked_until: 0 };
    }
    return current;
  }

  function recordFailure(ip, at) {
    const current = currentLimit(ip, at);
    const failures = current.failures + 1;
    const threshold = failureThresholds[current.stage] ?? failureThresholds.at(-1);
    if (failures < threshold) {
      saveLimit.run(ip, failures, current.stage, current.blocked_until);
      return;
    }
    const stage = Math.min(current.stage + 1, 2);
    const blockedUntil = at + (stage === 1 ? hour : day);
    saveLimit.run(ip, 0, stage, blockedUntil);
  }

  function expireForIp(ip, now) {
    for (const challenge of expiredChallenges.all(ip, now)) {
      if (countFailure.run(challenge.id_hash, now).changes === 1) recordFailure(ip, challenge.expires_at);
    }
  }

  function cleanExpired() {
    const now = Date.now();
    transaction(() => {
      cleanup.run(now - day, now - day);
      pruneIpVerifications.run(day, now);
      pruneLegacyIps.run(day, now);
      pruneLegacyVerifications.run(now - day);
    });
  }
  cleanExpired();
  const cleanupTimer = setInterval(() => {
    try {
      cleanExpired();
    } catch (error) {
      console.error('Challenge cleanup failed:', error.message);
    }
  }, hour).unref();

  function acceptMessage(phone, body, receivedAt = Date.now()) {
    if (typeof phone !== 'string' || !phonePattern.test(phone) || typeof body !== 'string') return false;
    const messageHash = digest(body);
    return transaction(() => {
      const row = findChallengeByMessage.get(messageHash);
      if (!row) return false;
      if (row.expires_at <= receivedAt || row.consumed_at !== null || row.verified_at !== null) {
        expireForIp(row.ip, Date.now());
        return false;
      }
      const oldPhoneLimit = legacyPhoneLimit.get(phone);
      if (oldPhoneLimit?.blocked_until > receivedAt) {
        rateLimitChallenge.run(receivedAt, oldPhoneLimit.blocked_until, row.id_hash);
        return false;
      }
      const priorNumbers = numberLimit.all(day, row.ip, day, receivedAt);
      const alreadyVerifiedHere = priorNumbers.some(entry => entry.phone === phone);
      if (!alreadyVerifiedHere && priorNumbers.length >= ipNumberLimit) {
        rateLimitChallenge.run(receivedAt, priorNumbers[0].release_at, row.id_hash);
        return false;
      }
      const consumed = consumeChallenge.get(phone, receivedAt, receivedAt, row.id_hash, receivedAt);
      if (!consumed) return false;
      saveIpVerification.run(row.ip, phone, receivedAt);
      clearLegacyPhoneLimit.run(phone);
      resetLimit.run(row.ip);
      if (webhook) enqueue.run(randomBytes(16).toString('hex'), consumed.id_hash, receivedAt);
      return true;
    });
  }

  return {
    createChallenge(token, { sessionId, ip } = {}) {
      if (typeof token !== 'string' || !tokenPattern.test(token)) {
        throw Object.assign(new Error('A 256-bit lowercase hexadecimal token is required.'), { status: 400 });
      }
      if (typeof sessionId !== 'string' || !sessionPattern.test(sessionId)) {
        throw Object.assign(new Error('An authorized browser session is required.'), { status: 401 });
      }
      const clientIp = normalizeIp(ip);
      if (!clientIp) throw Object.assign(new Error('Could not determine the client IP address.'), { status: 400 });

      const message = formatAuthenticationMessage({ applicationName, applicationDomain, token });
      const id = randomBytes(32).toString('hex');
      const sessionHash = digest(sessionId);
      const idHash = digest(id);
      const result = transaction(() => {
        const now = Date.now();
        expireForIp(clientIp, now);
        const limit = currentLimit(clientIp, now);
        if (limit.blocked_until > now) return { blockedUntil: limit.blocked_until };
        const existing = activeForSession.get(sessionHash, now);
        if (existing) return { pendingUntil: existing.expires_at };
        const active = activeForIp.all(clientIp, now);
        if (active.length >= ipNumberLimit) {
          return { retryAt: activeLimit.get(clientIp, now).retry_at };
        }
        const expiresAt = now + 7000;
        insertChallenge.run(idHash, digest(message), sessionHash, clientIp, expiresAt, now);
        return { expiresAt };
      });
      if (result.blockedUntil) {
        throw Object.assign(new Error('Too many failed verification attempts from this IP address.'), {
          status: 429, retryAt: result.blockedUntil,
        });
      }
      if (result.pendingUntil) {
        throw Object.assign(new Error('A verification is already in progress in this browser session.'), {
          status: 409, retryAt: result.pendingUntil,
        });
      }
      if (result.retryAt) {
        throw Object.assign(new Error('Five verification attempts are already in progress from this IP address.'), {
          status: 429, retryAt: result.retryAt,
        });
      }
      const whatsappUrl = `https://wa.me/${businessNumber.slice(1)}?text=${encodeURIComponent(message)}`;
      return {
        id, message, expiresAt: result.expiresAt, whatsappUrl,
        ...(webhook && { verificationRef: idHash }),
      };
    },
    status(id, sessionId) {
      if (typeof id !== 'string' || !/^[a-f0-9]{64}$/.test(id) ||
          typeof sessionId !== 'string' || !sessionPattern.test(sessionId)) return null;
      const sessionHash = digest(sessionId);
      return transaction(() => {
        const row = findChallengeById.get(digest(id));
        if (!row || !equal(row.session_hash, sessionHash)) return null;
        const now = Date.now();
        expireForIp(row.ip, now);
        const latest = findChallengeById.get(digest(id));
        if (latest.verified_at !== null) {
          return { status: 'verified', phone: latest.sender_phone, verifiedAt: latest.verified_at };
        }
        if (latest.rate_limited_until !== null && latest.rate_limited_until > now) {
          return { status: 'rate_limited', retryAt: latest.rate_limited_until };
        }
        if (now < latest.expires_at) return { status: 'pending', expiresAt: latest.expires_at };
        const limit = currentLimit(latest.ip, now);
        return limit.blocked_until > now
          ? { status: 'expired', retryAt: limit.blocked_until }
          : { status: 'expired' };
      });
    },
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
      if (payload?.object !== 'whatsapp_business_account' || !Array.isArray(payload.entry)) return true;
      for (const entry of payload.entry) {
        if (!Array.isArray(entry?.changes)) continue;
        for (const change of entry.changes) {
          if (change?.field !== 'messages' ||
              change.value?.metadata?.phone_number_id !== phoneNumberId ||
              !Array.isArray(change.value.messages)) continue;
          for (const message of change.value.messages) {
            if (message?.type !== 'text' || typeof message.from !== 'string' ||
                !/^[1-9]\d{6,14}$/.test(message.from)) continue;
            acceptMessage(`+${message.from}`, message.text?.body, receivedAt);
          }
        }
      }
      return true;
    },
    close() {
      clearInterval(cleanupTimer);
      db.close();
    },
  };
}
