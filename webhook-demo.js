import { timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { signWebhook } from './webhook.js';

const secret = process.env.WEBHOOK_SECRET;
if (!secret || Buffer.byteLength(secret) < 32) throw new Error('Set WEBHOOK_SECRET in .env before running the demo.');

createServer(async (req, res) => {
  if (req.method !== 'POST' || req.url !== '/events') {
    res.writeHead(404).end();
    return;
  }
  const parts = [];
  let size = 0;
  try {
    for await (const chunk of req.iterator({ destroyOnReturn: false })) {
      size += chunk.length;
      if (size > 4096) {
        req.resume();
        res.writeHead(413).end();
        return;
      }
      parts.push(chunk);
    }
    const body = Buffer.concat(parts);
    const supplied = Buffer.from(req.headers['x-webhook-signature'] ?? '');
    const expected = Buffer.from(signWebhook(secret, body));
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
      res.writeHead(401).end();
      return;
    }
    const event = JSON.parse(body);
    if (event?.type !== 'whatsapp.verified' || !/^[a-f0-9]{32}$/.test(event.id) ||
        !/^[a-f0-9]{64}$/.test(event.verificationRef) || req.headers['x-webhook-id'] !== event.id) {
      res.writeHead(400).end();
      return;
    }
    console.log('Verified webhook received:', event.id);
    res.writeHead(204).end();
  } catch {
    res.writeHead(400).end();
  }
}).listen(3001, '127.0.0.1', () => console.log('Demo webhook receiver listening on http://127.0.0.1:3001/events'));
