# Deploy the verifier

Run one Node.js 24 process on an always-on host with persistent storage. Web.js mode also needs Chromium runtime dependencies and outbound connectivity to WhatsApp Web. Use a dedicated non-root service account. Store the SQLite database, linked WhatsApp profile, `.env`, and backups on private persistent storage.

## Configure and link

1. Clone the repository, run `npm ci`, and configure `.env` using the [README](../README.md).
2. Set `WHATSAPP_BUSINESS_NUMBER` to the receiving account. Set `APPLICATION_NAME` and `APPLICATION_DOMAIN` to the application identity users should recognize. Do not rely on request `Host` headers to choose these values.
3. Keep `data/` on persistent storage, or configure persistent `DATABASE_PATH` and (in Web.js mode) `WHATSAPP_SESSION_PATH` locations.
4. For Web.js mode, run `npm start` as the service user, scan the QR privately, and wait for `Linked WhatsApp account is ready.` Stop the foreground process before starting the service to release Chromium's profile lock.

## Production HTTPS and reverse proxy

Production mode (`NODE_ENV=production`) rejects authentication API requests over HTTP. Terminate TLS at the public reverse proxy and forward to a loopback listener. Configure the proxy to overwrite `X-Forwarded-Proto` and `X-Real-IP`, set `TRUSTED_PROXY_IP` to the proxy's exact socket IP, and do not let untrusted clients reach the app listener directly. The API trusts those forwarded headers only from that proxy. Without a trusted proxy, the socket IP is used for limits.

The browser session cookie is `HttpOnly`, `SameSite=Strict`, and `Secure` on HTTPS. The seven-second timer begins when the challenge is created, so the browser, WhatsApp launch, user tap, and delivery are all within the validity window. The configured app name and domain appear in the exact message and should match the site the user intentionally opened.

An example reverse proxy must preserve the application's same-origin paths and must not cache `/api/` responses. Do not enable cross-origin access. Protect access logs from challenge IDs and request bodies.

## systemd example

Create `/etc/systemd/system/whatsapp-verifier.service` and adjust the user, checkout, and Node.js paths.

```ini
[Unit]
Description=WhatsApp verifier
Wants=network-online.target
After=network-online.target

[Service]
User=whatsapp-verifier
WorkingDirectory=/opt/whatsapp-verifier
Environment=NODE_ENV=production
ExecStart=/usr/bin/node --env-file-if-exists=.env server.js
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now whatsapp-verifier
curl https://verifier.example.com/api/v2/config
```

When HTTPS is terminated externally, probe the public HTTPS address or a request routed through the configured trusted proxy; direct HTTP probes are intentionally rejected in production. Monitor `ready` in the config response. Web.js reconnects after temporary disconnects. A revoked linked session requires a private QR scan. Treat terminal output as sensitive because it can include a login QR.

## Meta WhatsApp Cloud API

Set `WHATSAPP_TRANSPORT=cloud`, `WHATSAPP_PHONE_NUMBER_ID`, `META_APP_SECRET`, and `META_VERIFY_TOKEN`. Configure Meta's webhook callback at `<public-origin>/webhook` and subscribe to the WhatsApp Business Account `messages` field. The POST handler verifies the HMAC on raw request bytes. Use HTTPS at the public origin. Cloud and Web.js messages are checked by the same challenge verifier.

## Signed application webhooks

The optional `WEBHOOK_URL` receiver must be on loopback and uses a persistent SQLite retry queue. Set a random `WEBHOOK_SECRET` of at least 32 bytes. Keep durable event IDs at the receiver if processing must be idempotent. The event includes no phone number; it contains only an opaque verification reference. See [API v2](api-v2.md#signed-application-webhooks).

## Backups and credentials

Keep the database and linked profile private, restrict file permissions, and include them in encrypted backups if needed. The database holds verified phone numbers, exact-message hashes, and rate-limit data. Do not log full messages, tokens, challenge IDs, webhook signatures, Meta secrets, or QR codes. Rotate credentials and unlink the linked device if session data is exposed.
