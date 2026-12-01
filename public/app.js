const button = document.querySelector('#continue');
const result = document.querySelector('.result');
const status = document.querySelector('#status');
const countdown = document.querySelector('#countdown');
const storageKey = 'whatsapp-verification-v2';
let active;
let timer;
let verifiedPhone;
let pendingWhatsAppUrl;
let ready = false;

function show(message) {
  result.hidden = false;
  status.textContent = message;
}

function setStartButton() {
  button.textContent = 'Continue with WhatsApp';
  button.disabled = !ready;
}

function finish(message, phone) {
  clearTimeout(timer);
  timer = undefined;
  show(message);
  countdown.hidden = true;
  if (phone) {
    verifiedPhone = phone;
    pendingWhatsAppUrl = undefined;
    button.textContent = 'Continue';
    button.disabled = false;
  } else {
    active = undefined;
    pendingWhatsAppUrl = undefined;
    try { sessionStorage.removeItem(storageKey); } catch {}
    setStartButton();
  }
}

async function check() {
  clearTimeout(timer);
  if (!active) return;
  try {
    const response = await fetch(`/api/v2/challenges/${active.id}`, {
      signal: AbortSignal.timeout(5000),
    });
    if (response.status === 404) return finish('This verification is unavailable. Start again.');
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (data.status === 'verified') {
      return finish(`${data.phone} is verified. Select Continue to return to your application.`, data.phone);
    }
    if (data.status === 'expired' || data.status === 'rate_limited') {
      const message = data.retryAt
        ? `Verification could not be completed. Try again after ${new Date(data.retryAt).toLocaleString()}.`
        : 'The 7-second verification window expired. Start again.';
      return finish(message);
    }
    show('Waiting for your exact WhatsApp message. Press Send in WhatsApp.');
    const remaining = Math.max(0, Math.ceil((active.expiresAt - Date.now()) / 1000));
    countdown.textContent = `${remaining} seconds remaining`;
    countdown.hidden = false;
  } catch {
    show('Connection interrupted. Rechecking verification status.');
    countdown.hidden = true;
  }
  timer = setTimeout(check, 500);
}

function begin(challenge, chat) {
  active = { id: challenge.id, expiresAt: challenge.expiresAt };
  verifiedPhone = undefined;
  button.textContent = 'Waiting for WhatsApp…';
  try { sessionStorage.setItem(storageKey, JSON.stringify(active)); } catch {}
  if (chat && !chat.closed) {
    pendingWhatsAppUrl = undefined;
    button.disabled = true;
    chat.location.replace(challenge.whatsappUrl);
    show('WhatsApp is open with the complete security message. Press Send within 7 seconds.');
  } else {
    pendingWhatsAppUrl = challenge.whatsappUrl;
    button.textContent = 'Open WhatsApp to Send';
    button.disabled = false;
    show('Allow the WhatsApp window, then press Send within 7 seconds.');
  }
  check();
}

button.addEventListener('click', async () => {
  if (verifiedPhone) {
    window.dispatchEvent(new CustomEvent('whatsapp-verifier:continue', {
      detail: { phone: verifiedPhone },
    }));
    button.disabled = true;
    show(`${verifiedPhone} is verified. You can now continue in your application.`);
    return;
  }
  if (active && pendingWhatsAppUrl) {
    const chat = window.open(pendingWhatsAppUrl, '_blank');
    if (chat) {
      chat.opener = null;
      pendingWhatsAppUrl = undefined;
      button.textContent = 'Waiting for WhatsApp…';
      button.disabled = true;
    }
    return;
  }
  if (!ready || active) return;
  if (!globalThis.crypto?.getRandomValues) {
    show('A secure browser context is required to start verification.');
    return;
  }

  const chat = window.open('about:blank', '_blank');
  if (chat) chat.opener = null;
  button.disabled = true;
  show('Creating a secure WhatsApp challenge.');
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const token = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
  try {
    const response = await fetch('/api/v2/challenges', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
      signal: AbortSignal.timeout(5000),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.retryAt
      ? `${data.error} Try again after ${new Date(data.retryAt).toLocaleString()}.`
      : data.error);
    begin(data, chat);
  } catch (error) {
    chat?.close();
    button.disabled = false;
    show(error.message || 'Could not start verification. Try again.');
  }
});

async function initialize() {
  try {
    const response = await fetch('/api/v2/config', { signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error();
    const config = await response.json();
    if (!config.configured) {
      button.disabled = true;
      return show('WhatsApp verification is awaiting server setup.');
    }
    document.querySelector('#intro').textContent =
      `Send the exact message to ${config.applicationName} (${config.applicationDomain}) from the WhatsApp number you want to verify.`;
    document.querySelector('#warning').textContent =
      'Only send this message if you started this verification on this trusted site. Never share it. This confirms control of the account, not complete protection from phishing or social engineering.';
    ready = Boolean(config.ready);
    const saved = (() => {
      try { return JSON.parse(sessionStorage.getItem(storageKey)); } catch { return undefined; }
    })();
    if (saved?.id && Number.isSafeInteger(saved.expiresAt)) {
      active = saved;
      button.textContent = 'Waiting for WhatsApp…';
      button.disabled = true;
      check();
    } else {
      setStartButton();
      if (!ready) show('Waiting for the server WhatsApp account to connect.');
      else result.hidden = true;
    }
    if (!ready) {
      setTimeout(initialize, 2000);
    }
  } catch {
    button.disabled = true;
    show('Could not connect to the verifier. Reload the page to try again.');
  }
}

initialize();
