import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createVerifier } from './verifier.js';
import { deliverWebhook, parseWebhookTarget } from './webhook.js';

test('queues one opaque signed event and retries the same event after reopening SQLite', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const directory = mkdtempSync(join(tmpdir(), 'whatsapp-webhook-test-'));
  const settings = { businessNumber: '+15551234567', database: join(directory, 'queue.sqlite'), webhook: true };
  let verifier = createVerifier(settings);
  const secret = 'local-test-secret-at-least-32-characters';
  const deliveries = [];
  const receiver = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    deliveries.push({ body: Buffer.concat(chunks), headers: req.headers });
    res.writeHead(deliveries.length === 1 ? 503 : 204).end();
  });
  t.after(async () => {
    await new Promise(resolve => receiver.close(resolve));
    verifier.close();
    rmSync(directory, { recursive: true, force: true });
  });
  await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve));
  const target = parseWebhookTarget('http://127.0.0.1:' + receiver.address().port, secret);
  assert.throws(() => parseWebhookTarget('https://example.com/events', secret));

  const phone = '+919876543210';
  const sessionId = Buffer.alloc(32, 7).toString('base64url');
  const attempt = verifier.createChallenge(Buffer.alloc(32, 9).toString('hex'), {
    sessionId, ip: '192.0.2.42',
  });
  assert.equal(verifier.acceptMessage(phone, attempt.message), true);
  assert.equal(verifier.acceptMessage(phone, attempt.message), false);
  assert.equal(await deliverWebhook(verifier, target), true);
  assert.equal(await deliverWebhook(verifier, target), false);
  verifier.close();
  verifier = createVerifier(settings);
  t.mock.timers.tick(2000);
  assert.equal(await deliverWebhook(verifier, target), true);
  assert.equal(await deliverWebhook(verifier, target), false);
  assert.equal(deliveries.length, 2);
  assert.deepEqual(deliveries[0].body, deliveries[1].body);
  const event = JSON.parse(deliveries[1].body);
  assert.match(event.id, /^[a-f0-9]{32}$/);
  assert.deepEqual(event, { id: event.id, type: 'whatsapp.verified', verificationRef: attempt.verificationRef });
  assert.equal(deliveries[1].headers['x-webhook-id'], event.id);
  const expected = createHmac('sha256', secret).update(deliveries[1].body).digest('hex');
  assert.equal(deliveries[1].headers['x-webhook-signature'], 'sha256=' + expected);
});
