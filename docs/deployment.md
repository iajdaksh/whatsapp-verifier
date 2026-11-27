# Deploy the verifier

Run one Node.js process on an always-on Linux VM with Chromium runtime dependencies and persistent storage. QR mode needs outbound connectivity to WhatsApp Web. Run under a dedicated non-root service user with access to the Chromium binary installed by Puppeteer. Install dependencies as that user so Chromium is available in the same user's browser cache. [WhatsApp Web authentication](https://wwebjs.dev/guide/creating-your-bot/authentication.html)

## Prepare and link the account

1. Clone the repository, run `npm ci`, and configure `.env` as in the [README](../README.md).
2. Keep `HOST=127.0.0.1` and `PORT=3000` when the app sits behind a local reverse proxy. Keep `data/` on persistent storage, or point `DATABASE_PATH` and `WHATSAPP_SESSION_PATH` at persistent locations writable by the service user.
3. As the service user, run `npm start` from the checkout. Scan the QR privately and wait for `Linked WhatsApp account is ready.` Stop the foreground process before starting the service to release the browser profile.

## Run with systemd

Create `/etc/systemd/system/whatsapp-verifier.service` on the VM. Adjust the user, checkout path, and absolute Node.js path to match your installation.

```ini
[Unit]
Description=WhatsApp number verifier
Wants=network-online.target
After=network-online.target

[Service]
User=whatsapp-verifier
WorkingDirectory=/opt/whatsapp-verifier
ExecStart=/usr/bin/node --env-file-if-exists=.env server.js
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now whatsapp-verifier
curl http://127.0.0.1:3000/api/config
```

Monitor `ready` in the config response. The worker retries temporary disconnects. A revoked linked session requires a fresh QR scan. Stop the service and run the verifier in a private terminal as the same user to relink it. Treat service logs as sensitive because they may contain a login QR. [systemd service reference](https://freedesktop.org/software/systemd/man/latest/systemd.service.html)

## Expose the HTTP API

Terminate HTTPS at the reverse proxy and forward to `127.0.0.1:3000`. Set `TRUSTED_PROXY_IP` to the proxy's actual socket IP. Configure the proxy to overwrite `X-Real-IP` with the client address it trusts so rate limits are applied per client. If your application backend forwards requests, preserve the trusted client address through that proxy design. Apply an additional request limit at the public entry point to protect challenge creation.

For push notifications, run the webhook consumer on the same host and configure `WEBHOOK_URL` with its `http://127.0.0.1` address. Keep a persistent copy of processed event IDs in your application if handling an event twice would cause duplicate work. The demo receiver is for local testing. See the [webhook format](../README.md#test-a-signed-webhook-on-localhost).
