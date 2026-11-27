import { createHmac } from 'node:crypto';

export function signWebhook(secret, body) {
  return 'sha256=' + createHmac('sha256', secret).update(body).digest('hex');
}

export function parseWebhookTarget(value, secret) {
  if (!value && !secret) return null;
  if (!value || !secret || Buffer.byteLength(secret) < 32) {
    throw new Error('Set WEBHOOK_URL and a WEBHOOK_SECRET of at least 32 bytes.');
  }
  const url = new URL(value);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || url.username || url.password || url.hash) {
    throw new Error('WEBHOOK_URL must be a loopback HTTP URL starting with http://127.0.0.1.');
  }
  return { url, secret };
}

export async function deliverWebhook(verifier, target) {
  const event = verifier.claimWebhook();
  if (!event) return false;
  const body = JSON.stringify({
    id: event.id, type: 'whatsapp.verified', verificationRef: event.verification_ref,
  });
  let delivered = false;
  try {
    const response = await fetch(target.url, {
      method: 'POST',
      body,
      headers: {
        'Content-Type': 'application/json',
        'X-Webhook-Id': event.id,
        'X-Webhook-Signature': signWebhook(target.secret, body),
      },
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });
    await response.body?.cancel();
    delivered = response.ok;
  } catch {
    // The persisted event is retried when the receiver is available.
  }
  if (delivered) verifier.finishWebhook(event);
  else verifier.retryWebhook(event);
  return true;
}

export function startWebhookWorker(verifier, target) {
  let running;
  async function drain() {
    try {
      while (timer && await deliverWebhook(verifier, target)) {}
    } catch (error) {
      console.error('Webhook queue error:', error.message);
    }
  }
  let timer = setInterval(() => {
    running ??= drain().finally(() => { running = undefined; });
  }, 1000).unref();
  return async () => {
    clearInterval(timer);
    timer = null;
    await running;
  };
}
