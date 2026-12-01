import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { createHttpServer } from './server.js';
import { createVerifier } from './verifier.js';

const config = {
  businessNumber: '+15551234567',
  applicationName: 'Trusted App',
  applicationDomain: 'example.test',
  database: ':memory:',
};

test('v2 challenges are bound to an HttpOnly browser session and reject the legacy API', async t => {
  const verifier = createVerifier(config);
  const server = createHttpServer({ verifier });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    verifier.close();
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const configResponse = await fetch(`${origin}/api/v2/config`);
  assert.equal(configResponse.status, 200);
  const cookie = configResponse.headers.get('set-cookie');
  assert.match(cookie, /^wv_session=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; SameSite=Strict/);
  const sessionCookie = cookie.split(';', 1)[0];
  const token = randomBytes(32).toString('hex');
  const created = await fetch(`${origin}/api/v2/challenges`, {
    method: 'POST',
    headers: { Cookie: sessionCookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ token }),
  });
  assert.equal(created.status, 201);
  const challenge = await created.json();
  assert.equal(challenge.message.includes(token), true);
  assert.equal(challenge.expiresAt - Date.now() <= 7000, true);

  const noSession = await fetch(`${origin}/api/v2/challenges/${challenge.id}`);
  assert.equal(noSession.status, 404);
  const wrongSession = await fetch(`${origin}/api/v2/challenges/${challenge.id}`, {
    headers: { Cookie: `wv_session=${randomBytes(32).toString('base64url')}` },
  });
  assert.equal(wrongSession.status, 404);
  const authorized = await fetch(`${origin}/api/v2/challenges/${challenge.id}`, {
    headers: { Cookie: sessionCookie },
  });
  assert.equal((await authorized.json()).status, 'pending');

  const manualPhone = await fetch(`${origin}/api/v2/challenges`, {
    method: 'POST',
    headers: { Cookie: sessionCookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ token, phone: '+919876543210' }),
  });
  assert.equal(manualPhone.status, 400);
  const legacy = await fetch(`${origin}/api/verifications`, { method: 'POST' });
  assert.equal(legacy.status, 410);
});

test('only one concurrent request can create an active challenge for a session', async t => {
  const verifier = createVerifier(config);
  const server = createHttpServer({ verifier });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    verifier.close();
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const configResponse = await fetch(`${origin}/api/v2/config`);
  const cookie = configResponse.headers.get('set-cookie').split(';', 1)[0];
  const responses = await Promise.all(Array.from({ length: 8 }, () => fetch(`${origin}/api/v2/challenges`, {
    method: 'POST',
    headers: { Cookie: cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: randomBytes(32).toString('hex') }),
  })));
  assert.equal(responses.filter(response => response.status === 201).length, 1);
  assert.equal(responses.filter(response => response.status === 409).length, 7);
});

test('requires HTTPS in production and uses a host-only secure session cookie behind the trusted proxy', async t => {
  const verifier = createVerifier(config);
  const server = createHttpServer({
    verifier, production: true, trustedProxyIp: '127.0.0.1',
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    verifier.close();
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  assert.equal((await fetch(`${origin}/api/v2/config`)).status, 426);
  const headers = { 'X-Forwarded-Proto': 'https' };
  const configResponse = await fetch(`${origin}/api/v2/config`, { headers });
  assert.equal(configResponse.status, 200);
  const cookie = configResponse.headers.get('set-cookie');
  assert.match(cookie, /^__Host-wv_session=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; SameSite=Strict; Max-Age=86400; Secure$/);
  const created = await fetch(`${origin}/api/v2/challenges`, {
    method: 'POST',
    headers: {
      ...headers, Cookie: cookie.split(';', 1)[0], 'X-Real-IP': '192.0.2.84',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ token: randomBytes(32).toString('hex') }),
  });
  assert.equal(created.status, 201);
});
