async function resolvePhone(client, id) {
  if (typeof id !== 'string') return null;
  const direct = id.match(/^([1-9]\d{6,14})@c\.us$/);
  if (direct) return '+' + direct[1];
  if (!/^\d+@lid$/.test(id)) return null;
  const contacts = await client.getContactLidAndPhone([id]);
  const number = contacts.find(contact => contact.lid === id)?.pn?.match(/^([1-9]\d{6,14})@c\.us$/)?.[1];
  return number ? '+' + number : null;
}

export async function processMessage(client, verifier, message, receivedAt = Date.now()) {
  if (message.fromMe || message.type !== 'chat' || !/^Verify [a-f0-9]{32}$/.test(message.body)) return false;
  const phone = await resolvePhone(client, message.from);
  return phone ? verifier.acceptMessage(phone, message.body, receivedAt) : false;
}

export async function connectWhatsApp({ businessNumber, sessionPath, verifier, onReady }) {
  const [{ default: whatsapp }, { default: qrCode }] = await Promise.all([
    import('whatsapp-web.js'),
    import('qrcode-terminal'),
  ]);
  let client;
  let retryTimer;
  let stopping = false;
  let ready = false;
  let generation = 0;
  function disconnect() {
    generation++;
    ready = false;
    onReady(false);
  }
  function reconnect(source, delay = 5000) {
    if (stopping || source !== client || retryTimer) return;
    disconnect();
    console.log('WhatsApp is offline. Reconnecting shortly.');
    retryTimer = setTimeout(async () => {
      retryTimer = undefined;
      client = undefined;
      await source.destroy().catch(() => {});
      if (!stopping) open();
    }, delay);
  }
  function open() {
    const source = new whatsapp.Client({
      authStrategy: new whatsapp.LocalAuth({ dataPath: sessionPath }),
      puppeteer: { headless: true },
      webVersionCache: { type: 'none' },
    });
    client = source;
    source.on('qr', qr => {
      if (source !== client || stopping) return;
      clearTimeout(retryTimer);
      retryTimer = undefined;
      disconnect();
      console.log('Scan this QR in WhatsApp > Linked devices > Link a device:');
      qrCode.generate(qr, { small: true });
    });
    source.on('ready', () => confirmAccount(source));
    source.on('message', message => {
      if (source === client && ready) {
        processMessage(source, verifier, message).catch(() => console.error('Could not process a WhatsApp verification message.'));
      }
    });
    source.on('auth_failure', () => reconnect(source));
    source.on('disconnected', reason => reconnect(source, reason === 'LOGOUT' ? 20_000 : 5000));
    source.initialize().then(() => {
      if (stopping || source !== client) return source.destroy();
      const browser = source.pupBrowser;
      if (browser?.isConnected()) browser.once('disconnected', () => reconnect(source));
      else reconnect(source);
    }).catch(() => reconnect(source));
  }
  async function confirmAccount(source) {
    if (source !== client || stopping) return;
    const current = ++generation;
    try {
      const linkedPhone = await resolvePhone(source, source.info?.wid?._serialized);
      if (current !== generation) return;
      if (linkedPhone !== businessNumber) {
        console.error('Linked WhatsApp account does not match WHATSAPP_BUSINESS_NUMBER, or its phone number could not be resolved.');
        return;
      }
      clearTimeout(retryTimer);
      retryTimer = undefined;
      ready = true;
      onReady(true);
      console.log('Linked WhatsApp account is ready.');
    } catch {
      if (current === generation) console.error('Could not check the linked WhatsApp number.');
    }
  }
  open();
  return async () => {
    stopping = true;
    clearTimeout(retryTimer);
    disconnect();
    await client?.destroy().catch(() => {});
  };
}
