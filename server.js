import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, resolve } from 'node:path';
import { createVerifier, normalizeIp } from './verifier.js';
import { connectWhatsApp } from './whatsapp-web.js';
import { parseWebhookTarget, startWebhookWorker } from './webhook.js';

const sessionPattern = /^[A-Za-z0-9_-]{43}$/;
const assets = new Map([
  ['/', ['text/html; charset=utf-8', 'index.html']],
  ['/style.css', ['text/css; charset=utf-8', 'style.css']],
  ['/app.js', ['text/javascript; charset=utf-8', 'app.js']],
].map(([route, [type, file]]) => [route, [type, readFileSync(new URL(`./public/${file}`, import.meta.url))]]));

function send(res, status, body, type = 'application/json; charset=utf-8', headers = {}) {
  res.writeHead(status, {
    'Content-Type': type,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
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

function cookieName(secure) {
  return secure ? '__Host-wv_session' : 'wv_session';
}

function cookieSession(req, secure) {
  const name = cookieName(secure);
  const cookies = req.headers.cookie?.split(';') ?? [];
  const value = cookies.map(cookie => cookie.trim()).find(cookie => cookie.startsWith(`${name}=`))
    ?.slice(name.length + 1);
  return sessionPattern.test(value ?? '') ? value : null;
}

function sessionCookie(value, secure) {
  return `${cookieName(secure)}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400${secure ? '; Secure' : ''}`;
}

export function createHttpServer({
  verifier, configured = true, isReady = () => true, applicationName = 'WhatsApp Verifier',
  applicationDomain = 'localhost:3000', trustedProxyIp = null, production = false,
  cloud = false,
}) {
  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      const route = url.pathname;
      const peer = normalizeIp(req.socket.remoteAddress);
      const secure = Boolean(req.socket.encrypted ||
        (trustedProxyIp && peer === trustedProxyIp && req.headers['x-forwarded-proto'] === 'https'));
      if (secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
      if (production && !secure && route.startsWith('/api/')) {
        return send(res, 426, { error: 'HTTPS is required for authentication.' });
      }
      if (req.method === 'GET' && assets.has(route)) {
        const [type, body] = assets.get(route);
        return send(res, 200, body, type);
      }

      if (req.method === 'GET' && route === '/api/v2/config') {
        if (!configured) return send(res, 200, { configured: false, ready: false, seconds: 7 });
        const sessionId = cookieSession(req, secure);
        if (!sessionId) {
          const newSession = randomBytes(32).toString('base64url');
          res.setHeader('Set-Cookie', sessionCookie(newSession, secure));
        }
        return send(res, 200, {
          configured: true, ready: Boolean(isReady()), seconds: 7,
          applicationName, applicationDomain,
        });
      }

      if (cloud && route === '/webhook' && req.method === 'GET') {
        const challenge = verifier?.challenge(url.searchParams);
        return send(res, challenge ? 200 : 403, challenge ?? 'Forbidden', 'text/plain; charset=utf-8');
      }
      if (cloud && route === '/webhook' && req.method === 'POST') {
        if (!verifier) return send(res, 503, { error: 'Webhook setup required.' });
        const body = await readBody(req, 1_048_576);
        if (!verifier.receive(body, req.headers['x-hub-signature-256'])) {
          return send(res, 401, { error: 'Invalid signature.' });
        }
        return send(res, 200, { received: true });
      }

      if (route === '/api/verifications' || route === '/api/verification-status') {
        return send(res, 410, { error: 'This endpoint was replaced by the phone-free API v2.' });
      }

      if (req.method === 'POST' && route === '/api/v2/challenges') {
        if (!configured || !verifier) return send(res, 503, { error: 'WhatsApp verification is awaiting setup.' });
        if (!isReady()) return send(res, 503, { error: 'The server WhatsApp account is offline. Try again once it connects.' });
        if (req.headers['content-type']?.split(';', 1)[0].trim().toLowerCase() !== 'application/json') {
          return send(res, 415, { error: 'Expected JSON.' });
        }
        const sessionId = cookieSession(req, secure);
        const issuedSession = sessionId ?? randomBytes(32).toString('base64url');
        if (!sessionId) {
          res.setHeader('Set-Cookie', sessionCookie(issuedSession, secure));
        }
        const ip = trustedProxyIp && peer === trustedProxyIp
          ? normalizeIp(req.headers['x-real-ip'])
          : peer;
        if (!ip) return send(res, 400, { error: 'Could not determine the client IP address.' });
        const input = parse(await readBody(req, 1024));
        if (!input || typeof input !== 'object' || Array.isArray(input) ||
            Object.keys(input).length !== 1 || typeof input.token !== 'string') {
          return send(res, 400, { error: 'Expected a JSON object containing only a token.' });
        }
        return send(res, 201, verifier.createChallenge(input.token, { sessionId: issuedSession, ip }));
      }

      const statusMatch = route.match(/^\/api\/v2\/challenges\/([a-f0-9]{64})$/);
      if (req.method === 'GET' && statusMatch) {
        if (!verifier) return send(res, 503, { error: 'WhatsApp verification is awaiting setup.' });
        const sessionId = cookieSession(req, secure);
        const result = sessionId ? verifier.status(statusMatch[1], sessionId) : null;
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
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const {
    WHATSAPP_BUSINESS_NUMBER, WHATSAPP_PHONE_NUMBER_ID, META_APP_SECRET, META_VERIFY_TOKEN,
    WHATSAPP_TRANSPORT = 'web', WHATSAPP_SESSION_PATH, TRUSTED_PROXY_IP, WEBHOOK_URL, WEBHOOK_SECRET,
    APPLICATION_NAME = 'WhatsApp Verifier', APPLICATION_DOMAIN,
    PORT = '3000', HOST = '127.0.0.1', DATABASE_PATH,
  } = process.env;
  const applicationDomain = APPLICATION_DOMAIN || 'localhost:3000';
  if (process.env.NODE_ENV === 'production' && !APPLICATION_DOMAIN) {
    throw new Error('Set APPLICATION_DOMAIN to the public trusted hostname in production.');
  }
  const trustedProxyIp = normalizeIp(TRUSTED_PROXY_IP);
  if (TRUSTED_PROXY_IP && !trustedProxyIp) throw new Error('TRUSTED_PROXY_IP must be a single IP address.');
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
    const dataDirectory = fileURLToPath(new URL('./data/', import.meta.url));
    mkdirSync(dataDirectory, { recursive: true });
    verifier = createVerifier({
      businessNumber: WHATSAPP_BUSINESS_NUMBER,
      phoneNumberId: WHATSAPP_PHONE_NUMBER_ID,
      appSecret: META_APP_SECRET,
      verifyToken: META_VERIFY_TOKEN,
      applicationName: APPLICATION_NAME,
      applicationDomain,
      database: DATABASE_PATH || join(dataDirectory, 'verifications.sqlite'),
      webhook: Boolean(webhookTarget),
    });
    if (webhookTarget) stopWebhookWorker = startWebhookWorker(verifier, webhookTarget);
    if (!cloud) {
      disconnectWhatsApp = await connectWhatsApp({
        businessNumber: WHATSAPP_BUSINESS_NUMBER,
        sessionPath: WHATSAPP_SESSION_PATH || join(dataDirectory, 'whatsapp-session'),
        verifier,
        onReady: connected => { ready = connected; },
      });
    }
  }

  const server = createHttpServer({
    verifier, configured, isReady: () => ready, cloud, trustedProxyIp,
    applicationName: APPLICATION_NAME, applicationDomain,
    production: process.env.NODE_ENV === 'production',
  });
  server.on('close', async () => {
    await Promise.all([disconnectWhatsApp?.(), stopWebhookWorker?.()]);
    verifier?.close();
  });
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => server.close());
  server.listen(Number(PORT), HOST, () => console.log(`WhatsApp verifier listening on http://${HOST}:${server.address().port}`));
}
