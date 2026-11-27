import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createVerifier } from 'whatsapp-verifier';
import { processMessage } from './whatsapp-web.js';

const config = {
  businessNumber: '+15551234567', phoneNumberId: 'business-id',
  appSecret: 'test-secret', verifyToken: 'test-token', database: ':memory:',
};
const phone = '+919876543210';

function delivery(attempt, {
  from = phone.slice(1), destination = config.phoneNumberId,
  body = new URL(attempt.whatsappUrl).searchParams.get('text'),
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

test('requires the correct subscription token and a signed webhook with the exact sender, destination, and code', t => {
  const verifier = createVerifier(config);
  t.after(() => verifier.close());
  const query = new URLSearchParams('hub.mode=subscribe&hub.verify_token=test-token&hub.challenge=123');
  assert.equal(verifier.challenge(query), '123');
  query.set('hub.verify_token', 'wrong');
  assert.equal(verifier.challenge(query), null);
  assert.throws(() => verifier.start('9876543210'), { status: 400 });
  const attempt = verifier.start(phone);
  const second = verifier.start('+919876543211');
  assert.notEqual(attempt.whatsappUrl, second.whatsappUrl);
  assert.notEqual(attempt.id, second.id);
  assert.equal(new URL(attempt.whatsappUrl).pathname, '/15551234567');
  assert.equal(verifier.receive(delivery(attempt)[0], 'sha256=incorrect'), false);
  for (const mismatch of [{ from: '919876543211' }, { destination: 'other-id' }, { body: 'Verify ' + 'a'.repeat(32) }]) {
    assert.equal(verifier.receive(...delivery(attempt, mismatch)), true);
    assert.deepEqual(verifier.status(attempt.id), { status: 'pending' });
  }
  assert.equal(verifier.status('a'.repeat(64)), null);
  assert.equal(verifier.receive(...delivery(attempt)), true);
  assert.equal(verifier.status(attempt.id).phone, phone);
  assert.equal(verifier.status(attempt.id).status, 'verified');
  assert.equal(verifier.status(second.id).status, 'pending');
});

test('rejects a webhook at the deadline, keeps the first success, and persists it across restarts', t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const directory = mkdtempSync(join(tmpdir(), 'whatsapp-verifier-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const settings = { ...config, database: join(directory, 'test.sqlite') };
  const verifier = createVerifier(settings);
  let first;
  try {
    first = verifier.start(phone);
    const latePhone = '+919876543211';
    const late = verifier.start(latePhone);
    assert.equal(first.expiresAt, 8000);
    t.mock.timers.tick(6999);
    verifier.receive(...delivery(first));
    t.mock.timers.tick(1);
    verifier.receive(...delivery(first));
    verifier.receive(...delivery(late, { from: latePhone.slice(1) }));
    assert.equal(verifier.status(late.id).status, 'expired');
    assert.equal(verifier.status(first.id).verifiedAt, 7999);
  } finally {
    verifier.close();
  }
  const restarted = createVerifier(settings);
  try {
    assert.deepEqual(restarted.status(first.id), { status: 'verified', phone, verifiedAt: 7999 });
  } finally {
    restarted.close();
  }
});

test('verifies linked-device messages with a resolved sender and no Meta credentials', async t => {
  const verifier = createVerifier({ businessNumber: config.businessNumber, database: ':memory:' });
  t.after(() => verifier.close());
  const attempt = verifier.start(phone);
  const body = new URL(attempt.whatsappUrl).searchParams.get('text');
  const message = { type: 'chat', body, from: '123456789@lid' };
  const client = {
    async getContactLidAndPhone(ids) {
      assert.deepEqual(ids, [message.from]);
      return [{ lid: message.from, pn: phone.slice(1) + '@c.us' }];
    },
  };
  assert.equal(await processMessage(client, verifier, { ...message, from: '123@g.us' }), false);
  assert.equal(await processMessage(client, verifier, { ...message, fromMe: true }), false);
  assert.equal(await processMessage(client, verifier, { ...message, from: '123456789@c.us' }), false);
  assert.equal(await processMessage(client, verifier, message, attempt.expiresAt), false);
  assert.equal(await processMessage(client, verifier, message, attempt.expiresAt - 1), true);
  assert.equal(verifier.status(attempt.id).phone, phone);
  assert.equal(await processMessage(client, verifier, message), false);
});

test('persists both lockouts, counts each expired attempt once, and resets after 24 hours', t => {
  const hour = 3_600_000;
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const directory = mkdtempSync(join(tmpdir(), 'whatsapp-verifier-limit-'));
  const settings = { ...config, database: join(directory, 'test.sqlite'), seconds: 1 };
  let verifier = createVerifier(settings);
  t.after(() => {
    verifier.close();
    rmSync(directory, { recursive: true, force: true });
  });

  function expire() {
    const attempt = verifier.start(phone);
    assert.throws(() => verifier.start(phone), { status: 409, retryAt: attempt.expiresAt });
    t.mock.timers.tick(1000);
    const result = verifier.status(attempt.id);
    assert.deepEqual(verifier.status(attempt.id), result);
    assert.equal(result.status, 'expired');
    return { attempt, result };
  }

  for (let index = 0; index < 4; index++) assert.equal(expire().result.retryAt, undefined);
  const fifth = expire();
  const firstRetry = Date.now() + hour;
  assert.equal(fifth.result.retryAt, firstRetry);
  assert.equal(verifier.acceptMessage(phone, new URL(fifth.attempt.whatsappUrl).searchParams.get('text'), Date.now() - 1), false);
  verifier.start('+919876543211');
  verifier.close();
  verifier = createVerifier(settings);
  assert.throws(() => verifier.start(phone), { status: 429, retryAt: firstRetry });
  t.mock.timers.tick(hour - 1);
  assert.throws(() => verifier.start(phone), { status: 429, retryAt: firstRetry });
  t.mock.timers.tick(1);
  assert.equal(expire().result.retryAt, undefined);
  assert.equal(expire().result.retryAt, undefined);

  // The client can abandon the attempt without polling status.
  const last = verifier.start(phone);
  t.mock.timers.tick(1001);
  const secondRetry = last.expiresAt + 24 * hour;
  assert.throws(() => verifier.start(phone), { status: 429, retryAt: secondRetry });
  verifier.close();
  verifier = createVerifier(settings);
  assert.throws(() => verifier.start(phone), { status: 429, retryAt: secondRetry });
  t.mock.timers.tick(24 * hour - 1);
  for (let index = 0; index < 4; index++) assert.equal(expire().result.retryAt, undefined);
  assert.equal(expire().result.retryAt, Date.now() + hour);
});

test('successful verification clears failures and starts a fresh five-attempt cycle', t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const verifier = createVerifier({ ...config, seconds: 1 });
  t.after(() => verifier.close());
  for (let count = 0; count < 5; count++) {
    verifier.start(phone);
    t.mock.timers.tick(1000);
  }
  assert.throws(() => verifier.start(phone), { status: 429 });
  t.mock.timers.tick(3_600_000);
  for (let count = 0; count < 2; count++) {
    verifier.start(phone);
    t.mock.timers.tick(1000);
  }
  const success = verifier.start(phone);
  assert.equal(verifier.receive(...delivery(success)), true);
  assert.equal(verifier.status(success.id).status, 'verified');
  for (let count = 0; count < 4; count++) {
    verifier.start(phone);
    t.mock.timers.tick(1000);
  }
  assert.ok(verifier.start(phone).id);
});

test('limits five distinct successful numbers per IP in a rolling window across restarts', t => {
  const day = 86_400_000;
  const ip = '192.0.2.42';
  const mappedIp = '::ffff:192.0.2.42';
  const numbers = Array.from({ length: 6 }, (_, index) => '+91987654322' + index);
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const directory = mkdtempSync(join(tmpdir(), 'whatsapp-verifier-ip-'));
  const settings = { ...config, database: join(directory, 'test.sqlite') };
  let verifier = createVerifier(settings);
  t.after(() => {
    verifier.close();
    rmSync(directory, { recursive: true, force: true });
  });

  function verifyNumber(number, sourceIp) {
    const attempt = verifier.start(number, { ip: sourceIp });
    verifier.receive(...delivery(attempt, { from: number.slice(1) }));
    assert.equal(verifier.status(attempt.id).status, 'verified');
  }

  for (const number of numbers.slice(0, 5)) {
    verifyNumber(number, ip);
    t.mock.timers.tick(1000);
  }
  verifyNumber(numbers[0], mappedIp);
  verifier.close();
  verifier = createVerifier(settings);
  assert.throws(() => verifier.start(numbers[5], { ip: mappedIp }), { status: 429, retryAt: day + 2000 });
  t.mock.timers.tick(day - 4001);
  assert.throws(() => verifier.start(numbers[5], { ip }), { status: 429 });
  t.mock.timers.tick(1);
  verifyNumber(numbers[5], ip);
  verifyNumber(numbers[1], '192.0.2.43');
  assert.throws(() => verifier.start(numbers[1], { ip }), { status: 429 });
});

test('reserves slots for concurrent challenges and releases expired attempts', t => {
  const ip = '2001:db8::42';
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const verifier = createVerifier(config);
  t.after(() => verifier.close());

  const first = verifier.start(phone, { ip });
  t.mock.timers.tick(1000);
  for (const lastDigit of [1, 2, 3, 4]) verifier.start('+91987654321' + lastDigit, { ip });
  assert.throws(() => verifier.start('+919876543215', { ip: '2001:0DB8:0:0:0:0:0:42' }), {
    status: 429, retryAt: first.expiresAt,
  });
  t.mock.timers.tick(6000);
  assert.ok(verifier.start('+919876543215', { ip }).id);
  const code = new URL(first.whatsappUrl).searchParams.get('text');
  assert.equal(verifier.acceptMessage(phone, code, first.expiresAt - 1), false);
});
