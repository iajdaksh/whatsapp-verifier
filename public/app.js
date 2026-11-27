const form = document.querySelector('form');
const phone = document.querySelector('#phone');
const submit = form.querySelector('button');
const result = document.querySelector('.result');
const status = document.querySelector('#status');
const countdown = document.querySelector('#countdown');
const reopen = document.querySelector('#reopen');
const reset = document.querySelector('#reset');
const storageKey = 'whatsapp-verification';
let active;
let timer;

function show(message) {
  result.hidden = false;
  status.textContent = message;
}
function retryMessage(message, retryAt) {
  return `${message} Try again after ${new Date(retryAt).toLocaleString()}.`;
}
function finish(message, action) {
  clearTimeout(timer);
  timer = undefined;
  show(message);
  countdown.hidden = true;
  reopen.hidden = true;
  reset.textContent = action;
  reset.hidden = false;
}
async function check() {
  clearTimeout(timer);
  try {
    const response = await fetch('/api/verification-status', {
      headers: { Authorization: `Bearer ${active.id}` },
      signal: AbortSignal.timeout(5000),
    });
    if (response.status === 404) return finish('This verification is unavailable.', 'Try again');
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (data.status === 'verified') return finish(`${data.phone} is verified and saved.`, 'Verify another number');
    if (data.status === 'expired') {
      const message = data.retryAt
        ? retryMessage('Too many failed verification attempts.', data.retryAt)
        : 'Time ran out before we received your message.';
      return finish(message, data.retryAt ? 'Use another number' : 'Try again');
    }
    show('Waiting for your WhatsApp message. Tap Send in WhatsApp.');
    const remaining = Math.max(0, Math.ceil((active.expiresAt - Date.now()) / 1000));
    countdown.textContent = `${remaining} seconds remaining`;
    countdown.hidden = false;
  } catch {
    show('Connection interrupted. Rechecking verification status.');
    countdown.hidden = true;
  }
  timer = setTimeout(check, 500);
}
function begin(attempt, whatsappUrl) {
  active = attempt;
  form.hidden = true;
  reset.hidden = true;
  if (whatsappUrl) {
    reopen.href = whatsappUrl;
    reopen.hidden = false;
  }
  show('Waiting for your WhatsApp message. Tap Send in WhatsApp.');
  check();
}
form.addEventListener('submit', async event => {
  event.preventDefault();
  const normalized = phone.value.replace(/[\s().-]/g, '');
  if (!/^\+[1-9]\d{6,14}$/.test(normalized)) {
    show('Enter a number with its country code.');
    phone.focus();
    return;
  }
  const chat = window.open('about:blank', '_blank');
  if (chat) chat.opener = null;
  submit.disabled = true;
  show('Creating your verification code.');
  try {
    const response = await fetch('/api/verifications', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ phone: normalized }), signal: AbortSignal.timeout(5000),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.retryAt ? retryMessage(data.error, data.retryAt) : data.error);
    const attempt = { id: data.id, expiresAt: data.expiresAt };
    try { sessionStorage.setItem(storageKey, JSON.stringify(attempt)); } catch {}
    begin(attempt, data.whatsappUrl);
    if (chat && !chat.closed) chat.location.replace(data.whatsappUrl);
  } catch (error) {
    chat?.close();
    if (!active) show(error.message || 'Could not start verification. Try again.');
  } finally {
    submit.disabled = false;
  }
});
reset.addEventListener('click', () => {
  active = undefined;
  try { sessionStorage.removeItem(storageKey); } catch {}
  result.hidden = true;
  form.hidden = false;
  reopen.removeAttribute('href');
  phone.focus();
});
async function initialize() {
  try {
    const response = await fetch('/api/config', { signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error();
    const { configured, ready, seconds } = await response.json();
    if (!configured) return show('WhatsApp verification is awaiting setup.');
    document.querySelector('#phone-help').textContent = `Include your country code. Send the message within ${seconds} seconds.`;
    let saved;
    try { saved = JSON.parse(sessionStorage.getItem(storageKey)); } catch {}
    if (saved?.id && !active) begin(saved);
    if (!ready) {
      if (!saved?.id) show('Waiting for the server WhatsApp account to connect.');
      setTimeout(initialize, 2000);
      return;
    }
    submit.disabled = false;
    if (!active) result.hidden = true;
  } catch {
    show('Could not connect to the verifier. Reload the page to try again.');
  }
}
initialize();
