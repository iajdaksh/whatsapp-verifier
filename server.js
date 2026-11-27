import { createServer } from 'node:http';
import { mkdirSync, readFileSync } from 'node:fs';
import { createVerifier, normalizeIp } from './verifier.js';
import { connectWhatsApp } from './whatsapp-web.js';
import { parseWebhookTarget, startWebhookWorker } from './webhook.js';

const {
  WHATSAPP_BUSINESS_NUMBER, WHATSAPP_PHONE_NUMBER_ID, META_APP_SECRET, META_VERIFY_TOKEN,
  WHATSAPP_TRANSPORT = 'web', WHATSAPP_SESSION_PATH, TRUSTED_PROXY_IP, WEBHOOK_URL, WEBHOOK_SECRET,
  PORT = '3000', HOST = '127.0.0.1', VERIFICATION_SECONDS = '7', DATABASE_PATH,
} = process.env;
const seconds = Number(VERIFICATION_SECONDS);
const trustedProxy = normalizeIp(TRUSTED_PROXY_IP);
if (TRUSTED_PROXY_IP && !trustedProxy) throw new Error('TRUSTED_PROXY_IP must be a single IP address.');
if (!['web', 'cloud'].includes(WHATSAPP_TRANSPORT)) throw new Error('WHATSAPP_TRANSPORT must be web or cloud.');
const cloud = WHATSAPP_TRANSPORT === 'cloud';
const webhookTarget = parseWebhookTarget(WEBHOOK_URL, WEBHOOK_SECRET);
const configured = Boolean(WHATSAPP_BUSINESS_NUMBER &&
  (!cloud || (WHATSAPP_PHONE_NUMBER_ID && META_APP_SECRET && META_VERIFY_TOKEN)));
let ready = configured && cloud;
let verifier;
let disconnectWhatsApp;
let stopWebhookWorker;
if (configured) {
  const dataDirectory = new URL('./data/', import.meta.url);
  if (!DATABASE_PATH) mkdirSync(dataDirectory, { recursive: true });
  verifier = createVerifier({
    businessNumber: WHATSAPP_BUSINESS_NUMBER,
    phoneNumberId: WHATSAPP_PHONE_NUMBER_ID,
    appSecret: META_APP_SECRET,
    verifyToken: META_VERIFY_TOKEN,
    database: DATABASE_PATH || new URL('verifications.sqlite', dataDirectory),
    seconds,
    webhook: Boolean(webhookTarget),
  });
  if (webhookTarget) stopWebhookWorker = startWebhookWorker(verifier, webhookTarget);
  if (!cloud) {
    const { fileURLToPath } = await import('node:url');
    disconnectWhatsApp = await connectWhatsApp({
      businessNumber: WHATSAPP_BUSINESS_NUMBER,
      sessionPath: WHATSAPP_SESSION_PATH || fileURLToPath(new URL('whatsapp-session/', dataDirectory)),
      verifier,
      onReady: connected => { ready = connected; },
    });
  }
}

const assets = new Map([
  ['/', ['text/html; charset=utf-8', 'index.html']],
  ['/style.css', ['text/css; charset=utf-8', 'style.css']],
  ['/app.js', ['text/javascript; charset=utf-8', 'app.js']],
].map(([route, [type, file]]) => [route, [type, readFileSync(new URL(`./public/${file}`, import.meta.url))]]));

function send(res, status, body, type = 'application/json; charset=utf-8', headers = {}) {
  res.writeHead(status, {
    'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    ...headers,
  });
  res.end(type.startsWith('application/json') ? JSON.stringify(body) : body);
}
async function readBody(req, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > limit) {
      req.resume();
      throw Object.assign(new Error('Request too large.'), { status: 413 });
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
function parse(body) {
  try { return JSON.parse(body); }
  catch { throw Object.assign(new Error('Invalid JSON.'), { status: 400 }); }
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    const route = url.pathname;
    if (req.method === 'GET' && assets.has(route)) {
      const [type, body] = assets.get(route);
      return send(res, 200, body, type);
    }
    if (req.method === 'GET' && route === '/api/config') return send(res, 200, { configured, ready, seconds });
    if (cloud && route === '/webhook' && req.method === 'GET') {
      const challenge = verifier?.challenge(url.searchParams);
      return send(res, challenge ? 200 : 403, challenge ?? 'Forbidden', 'text/plain; charset=utf-8');
    }
    if (cloud && route === '/webhook' && req.method === 'POST') {
      if (!verifier) return send(res, 503, { error: 'Webhook setup required.' });
      const body = await readBody(req, 1_048_576);
      if (!verifier.receive(body, req.headers['x-hub-signature-256'])) return send(res, 401, { error: 'Invalid signature.' });
      return send(res, 200, { received: true });
    }
    if (route === '/api/verifications' && req.method === 'POST') {
      if (!ready) return send(res, 503, { error: 'The server WhatsApp account is offline. Try again once it connects.' });
      const peer = normalizeIp(req.socket.remoteAddress);
      const ip = trustedProxy && peer === trustedProxy ? normalizeIp(req.headers['x-real-ip']) : peer;
      if (!ip) return send(res, 400, { error: 'Could not determine the client IP address.' });
      if (req.headers['content-type']?.split(';', 1)[0].trim().toLowerCase() !== 'application/json') {
        return send(res, 415, { error: 'Expected JSON.' });
      }
      const { phone } = parse(await readBody(req, 1024)) ?? {};
      return send(res, 201, verifier.start(phone, { ip }));
    }
    if (route === '/api/verification-status' && req.method === 'GET') {
      if (!verifier) return send(res, 503, { error: 'WhatsApp is awaiting setup.' });
      const id = req.headers.authorization?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];
      const result = verifier.status(id);
      return result ? send(res, 200, result) : send(res, 404, { error: 'Verification not found.' });
    }
    return send(res, 404, { error: 'Not found.' });
  } catch (error) {
    if (!error.status) console.error(error.message);
    if (error.retryAt) {
      const retryAfter = Math.max(1, Math.ceil((error.retryAt - Date.now()) / 1000));
      return send(res, error.status, { error: error.message, retryAt: error.retryAt }, undefined, {
        'Retry-After': String(retryAfter),
      });
    }
    return send(res, error.status ?? 500, { error: error.status ? error.message : 'Service unavailable.' });
  }
});
server.on('close', async () => {
  await Promise.all([disconnectWhatsApp?.(), stopWebhookWorker?.()]);
  verifier?.close();
});
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => server.close());
server.listen(Number(PORT), HOST, () => console.log(`WhatsApp verifier listening on http://${HOST}:${server.address().port}`));
