import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createVerifier, formatAuthenticationMessage } from './verifier.js';
import { processMessage } from './whatsapp-web.js';

const config = {
  businessNumber: '+15551234567', phoneNumberId: 'business-id',
  appSecret: 'test-secret', verifyToken: 'test-token',
  applicationName: 'Trusted App', applicationDomain: 'example.test',
  database: ':memory:',
};
const phone = '+919876543210';
const ip = '192.0.2.42';
const sessionId = () => randomBytes(32).toString('base64url');
const token = () => randomBytes(32).toString('hex');
const start = (verifier, session = sessionId(), sourceIp = ip) => {
  const secret = token();
  return {
    session,
    secret,
    ...verifier.createChallenge(secret, { sessionId: session, ip: sourceIp }),
  };
};
const status = (verifier, challenge) => verifier.status(challenge.id, challenge.session);

function delivery(challenge, {
  from = phone.slice(1), destination = config.phoneNumberId, body = challenge.message,
} = {}) {
  const raw = Buffer.from(JSON.stringify({
    object: 'whatsapp_business_account',
    entry: [{ changes: [{ field: 'messages', value: {
      metadata: { phone_number_id: destination },
      messages: [{ from, type: 'text', text: { body } }],
    } }] }],
  }));
  return [raw, 'sha256=' + createHmac('sha256', config.appSecret).update(raw).digest('hex')];
}

test('formats a trusted, complete message with a 256-bit token and fixed validity', () => {
  const message = formatAuthenticationMessage({
    applicationName: 'Trusted App', applicationDomain: 'example.test', token: 'a'.repeat(64),
  });
  assert.equal(message, [
    'Sign in to Trusted App (example.test)',
    'Purpose: Verify ownership of your WhatsApp number.',
    'Security warning: Only send this message if you started verification on example.test. Never share it.',
    `AUTH: ${'a'.repeat(64)}`,
    'Valid for 7 seconds.',
  ].join('\n'));
  assert.throws(() => formatAuthenticationMessage({
    applicationName: 'Trusted\nInjected', applicationDomain: 'example.test', token: 'a'.repeat(64),
  }), /applicationName/);
  assert.throws(() => formatAuthenticationMessage({
    applicationName: 'Trusted App', applicationDomain: 'attacker.test\n', token: 'a'.repeat(64),
  }), /applicationDomain/);
  assert.throws(() => formatAuthenticationMessage({
    applicationName: 'Trusted App', applicationDomain: 'example.test', token: 'a'.repeat(32),
  }), /token/);
});

test('requires a valid signature and authorizes only the exact complete message once', t => {
  const verifier = createVerifier(config);
  t.after(() => verifier.close());
  const challenge = start(verifier);
  assert.equal(challenge.message.includes(challenge.secret), true);
  assert.equal(new URL(challenge.whatsappUrl).searchParams.get('text'), challenge.message);
  assert.equal(new URL(challenge.whatsappUrl).pathname, '/15551234567');

  const changedMessages = [
    challenge.message.slice(0, -1),
    challenge.message + ' ',
    challenge.message.replace('Trusted App', 'Trusted app'),
    challenge.message.replace('\nAUTH:', '\nAUTH :'),
    `AUTH: ${challenge.secret}`,
    challenge.secret,
    challenge.message.replace('Purpose:', 'Purpose: '),
  ];
  for (const body of changedMessages) {
    assert.equal(verifier.acceptMessage(phone, body), false);
    assert.equal(status(verifier, challenge).status, 'pending');
  }
  const verifiedAt = Date.now();
  assert.equal(verifier.acceptMessage(phone, challenge.message, verifiedAt), true);
  assert.deepEqual(status(verifier, challenge), {
    status: 'verified', phone, verifiedAt,
  });
  assert.equal(verifier.acceptMessage(phone, challenge.message), false);
  assert.equal(verifier.status(challenge.id, sessionId()), null);
});

test('enforces the exact 7-second deadline and persists verification', t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const directory = mkdtempSync(join(tmpdir(), 'whatsapp-verifier-expiry-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const settings = { ...config, database: join(directory, 'test.sqlite') };
  let verifier = createVerifier(settings);
  const valid = start(verifier);
  const late = start(verifier, sessionId());
  assert.equal(valid.expiresAt, 8000);
  t.mock.timers.tick(6999);
  assert.equal(verifier.acceptMessage(phone, valid.message), true);
  t.mock.timers.tick(1);
  assert.equal(verifier.acceptMessage(phone, late.message), false);
  assert.equal(status(verifier, late).status, 'expired');
  verifier.close();
  verifier = createVerifier(settings);
  assert.deepEqual(status(verifier, valid), { status: 'verified', phone, verifiedAt: 7999 });
  verifier.close();
});

test('accepts Web.js messages only from a reliably resolved WhatsApp sender', async t => {
  const verifier = createVerifier(config);
  t.after(() => verifier.close());
  const challenge = start(verifier);
  const message = { type: 'chat', body: challenge.message, from: '123456789@lid' };
  const client = {
    async getContactLidAndPhone(ids) {
      assert.deepEqual(ids, [message.from]);
      return [{ lid: message.from, pn: phone.slice(1) + '@c.us' }];
    },
  };
  assert.equal(await processMessage(client, verifier, { ...message, from: '123@g.us' }), false);
  assert.equal(await processMessage(client, verifier, { ...message, fromMe: true }), false);
  assert.equal(await processMessage(client, verifier, { ...message, body: challenge.message + '!' }), false);
  assert.equal(await processMessage(client, verifier, message), true);
  assert.equal(status(verifier, challenge).phone, phone);
  assert.equal(await processMessage(client, verifier, message), false);
});

test('validates Cloud API HMAC, destination and normalized sender, including duplicate webhooks', t => {
  const verifier = createVerifier(config);
  t.after(() => verifier.close());
  const challenge = start(verifier);
  assert.equal(verifier.challenge(new URLSearchParams(
    'hub.mode=subscribe&hub.verify_token=test-token&hub.challenge=123',
  )), '123');
  assert.equal(verifier.challenge(new URLSearchParams(
    'hub.mode=subscribe&hub.verify_token=wrong&hub.challenge=123',
  )), null);
  const [unsignedBody] = delivery(challenge);
  assert.equal(verifier.receive(unsignedBody, 'sha256=incorrect'), false);
  for (const mismatch of [
    { from: 'bad-number' },
    { destination: 'other-id' },
    { body: challenge.message + '\n' },
  ]) {
    assert.equal(verifier.receive(...delivery(challenge, mismatch)), true);
    assert.equal(status(verifier, challenge).status, 'pending');
  }
  assert.equal(verifier.receive(...delivery(challenge, { from: '919876543211' })), true);
  assert.equal(verifier.receive(...delivery(challenge)), true);
  assert.equal(status(verifier, challenge).phone, '+919876543211');
});

test('counts five expired challenges, escalates blocks, and resets after 24 hours', t => {
  const hour = 3_600_000;
  const day = 86_400_000;
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const verifier = createVerifier({ ...config, database: ':memory:' });
  t.after(() => verifier.close());
  let previous;
  for (let count = 0; count < 5; count++) {
    previous = start(verifier);
    t.mock.timers.tick(7000);
    assert.equal(status(verifier, previous).status, 'expired');
  }
  const firstRetry = previous.expiresAt + hour;
  assert.throws(() => start(verifier), { status: 429, retryAt: firstRetry });
  t.mock.timers.tick(hour);
  for (let count = 0; count < 3; count++) {
    previous = start(verifier);
    t.mock.timers.tick(7000);
    assert.equal(status(verifier, previous).status, 'expired');
  }
  const secondRetry = previous.expiresAt + day;
  assert.throws(() => start(verifier), { status: 429, retryAt: secondRetry });
  t.mock.timers.tick(day);
  assert.ok(start(verifier).id);
});

test('limits IPs to five verified numbers per rolling day, while allowing an existing identity', t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const verifier = createVerifier(config);
  t.after(() => verifier.close());
  const numbers = Array.from({ length: 6 }, (_, index) => `+9198765432${String(index).padStart(2, '0')}`);
  const completed = [];
  for (const number of numbers.slice(0, 5)) {
    const challenge = start(verifier);
    assert.equal(verifier.acceptMessage(number, challenge.message), true);
    completed.push(challenge);
    t.mock.timers.tick(1000);
  }
  const blocked = start(verifier);
  assert.equal(verifier.acceptMessage(numbers[5], blocked.message), false);
  assert.equal(status(verifier, blocked).status, 'rate_limited');
  assert.equal(verifier.acceptMessage(numbers[0], blocked.message), false);
  assert.equal(status(verifier, completed[0]).phone, numbers[0]);
});

test('reserves no more than five simultaneous challenges from one IP', t => {
  const verifier = createVerifier(config);
  t.after(() => verifier.close());
  for (let index = 0; index < 5; index++) start(verifier, sessionId());
  assert.throws(() => start(verifier, sessionId()), { status: 429 });
});

test('serializes competing challenges for one originating session', async t => {
  const verifier = createVerifier(config);
  t.after(() => verifier.close());
  const browserSession = sessionId();
  const attempts = await Promise.all(Array.from({ length: 12 }, async () => {
    try { return verifier.createChallenge(token(), { sessionId: browserSession, ip }); }
    catch (error) { return error; }
  }));
  assert.equal(attempts.filter(attempt => attempt.id).length, 1);
  assert.equal(attempts.filter(attempt => attempt.status === 409).length, 11);
});

test('preserves existing SQLite data when applying the phone-free migration', t => {
  const directory = mkdtempSync(join(tmpdir(), 'whatsapp-verifier-migration-'));
  const database = join(directory, 'existing.sqlite');
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const now = Date.now();
  const legacy = new DatabaseSync(database);
  legacy.exec(`CREATE TABLE verifications (id_hash TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE,
    phone TEXT NOT NULL, expires_at INTEGER NOT NULL, verified_at INTEGER);
    CREATE TABLE verification_ips (attempt_id TEXT PRIMARY KEY, ip TEXT NOT NULL);
    CREATE TABLE verification_limits (phone TEXT PRIMARY KEY, failures INTEGER NOT NULL,
      stage INTEGER NOT NULL, blocked_until INTEGER NOT NULL, attempt_id TEXT UNIQUE);`);
  legacy.prepare('INSERT INTO verifications VALUES (?, ?, ?, ?, ?)').run(
    'legacy-id', 'legacy-code', '+15551234567', now + 60_000, now,
  );
  legacy.prepare('INSERT INTO verification_ips VALUES (?, ?)').run('legacy-id', ip);
  legacy.prepare('INSERT INTO verification_limits VALUES (?, ?, ?, ?, ?)').run(
    '+15551234567', 0, 1, now + 60_000, null,
  );
  legacy.close();
  const verifier = createVerifier({ ...config, database });
  const imported = start(verifier, sessionId(), ip);
  assert.equal(verifier.acceptMessage('+15551234567', imported.message), false);
  assert.equal(status(verifier, imported).status, 'rate_limited');
  verifier.close();
  const reopened = new DatabaseSync(database);
  assert.deepEqual({ ...reopened.prepare('SELECT phone, verified_at FROM verifications').get() },
    { phone: '+15551234567', verified_at: now });
  assert.equal(reopened.prepare('SELECT verified_at FROM auth_ip_verifications WHERE ip = ? AND phone = ?')
    .get(ip, '+15551234567').verified_at, now);
  assert.ok(reopened.prepare("SELECT name FROM sqlite_master WHERE name = 'auth_challenges'").get());
  reopened.close();
});
