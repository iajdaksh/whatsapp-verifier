# WhatsApp number verifier

MIT-licensed verifier for any web stack. Use the standalone HTTP API from any backend, or import the verifier directly in a Node.js application.

[Deployment guide](docs/deployment.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

The page opens a chat with the WhatsApp number linked to your server and fills in a one-time code. The user taps **Send**. The linked WhatsApp Web session receives the message, and the server saves the number and verification time in SQLite if both the sender and code match. The browser checks the backend every 500 ms.

## Run locally

Use Node.js 24 or later on a machine that can run Chromium.

```sh
git clone https://github.com/iajdaksh/whatsapp-verifier.git
cd whatsapp-verifier
npm ci
cp .env.example .env
```

On PowerShell, use `Copy-Item .env.example .env` and replace `npm` with `npm.cmd` if script execution is disabled.

| Setting | Value |
| --- | --- |
| `WHATSAPP_BUSINESS_NUMBER` | Your linked WhatsApp number in international format, starting with `+`. A personal or business account can be linked |
| `WHATSAPP_TRANSPORT` | Defaults to `web` for QR login |
| `WHATSAPP_SESSION_PATH` | Optional private directory for the linked session. Defaults to `data/whatsapp-session/` |
| `VERIFICATION_SECONDS` | Time from issuing the code to message receipt. Defaults to 7 seconds |
| `DATABASE_PATH` | Optional SQLite path. Defaults to `data/verifications.sqlite` |
| `HOST`, `PORT` | Listen address and port. Default to `127.0.0.1` and `3000` |
| `TRUSTED_PROXY_IP` | Optional IP of the immediate reverse proxy. The proxy must overwrite `X-Real-IP` with the client's IP |

1. Set `WHATSAPP_BUSINESS_NUMBER` to the number you will link.
2. Run `npm start` (`npm.cmd start` in PowerShell if script execution is disabled).
3. On your phone, open WhatsApp → **Linked devices** → **Link a device** and scan the QR shown in the server terminal.
4. When the terminal says the account is ready, open `http://127.0.0.1:3000`. Verify using a different WhatsApp account that can send a message to the linked number.

QR mode requires no Meta credentials or public webhook. Keep the browser session directory private and on persistent storage so it survives restarts. The terminal displays the login QR, so keep terminal access private. This mode uses the unofficial [whatsapp-web.js client](https://github.com/wwebjs/whatsapp-web.js), which depends on WhatsApp Web behavior and can stop working when WhatsApp changes it.

For a mobile test on the same Wi-Fi, set `HOST=0.0.0.0` temporarily and open `http://<computer-LAN-IP>:3000` on the phone. Allow the Node.js listener through the firewall for the private network if needed.

### Test a signed webhook on localhost

1. Generate a shared secret with `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`. Set `WEBHOOK_SECRET` to that value and `WEBHOOK_URL=http://127.0.0.1:3001/events` in `.env`.
2. Run `npm run webhook:demo` in one terminal and `npm start` in another. On PowerShell, use `npm.cmd` if script execution is disabled.
3. Scan the WhatsApp QR if requested. Open `http://127.0.0.1:3000` and verify from a different WhatsApp account. The demo terminal will print the received event ID.

The service automatically tries to reconnect after a disconnect. If WhatsApp revokes the linked session, scan the new QR. For an always-on Linux host, run a single verifier process under a service manager such as systemd and monitor the `ready` field in `GET /api/config`.

Webhook delivery is optional and targets a local receiver on the same host. When enabled, challenge creation includes a `verificationRef` that an application can store to correlate the event with its account. The webhook body contains `id`, `type` (`whatsapp.verified`), and `verificationRef`. Verify `X-Webhook-Signature` against `sha256=<hex HMAC-SHA256 of the raw body>` using the shared secret. Use the event ID, also sent as `X-Webhook-Id`, to deduplicate retries. The SQLite queue survives restarts, retries failed deliveries with backoff, and treats any 2xx response as delivered.

## Optional Meta Cloud API

To use signed webhooks instead of QR login, set `WHATSAPP_TRANSPORT=cloud` and provide `WHATSAPP_PHONE_NUMBER_ID`, `META_APP_SECRET`, and `META_VERIFY_TOKEN`. Configure `<public-origin>/webhook` and subscribe to the WhatsApp Business Account's `messages` field. [Meta webhook setup](https://developers.facebook.com/docs/graph-api/webhooks/getting-started/)

The seven-second limit includes opening WhatsApp, tapping Send, and message delivery. Set `VERIFICATION_SECONDS` higher if users need more time. [WhatsApp click-to-chat behavior](https://faq.whatsapp.com/5913398998672934/?locale=en_US)

Keep `data/` on a persistent volume when hosting. It contains phone numbers and verification timestamps. The status endpoint requires the challenge's separate bearer ID, stored in the originating browser tab. When integrating with a signed-in application, associate each challenge with its account server-side and use the saved backend result to grant access. Apply request rate limits at your public reverse proxy.

## Integrate with an existing project

The included page is a standalone example. Any backend that can make HTTPS requests can use the service.

| Method and path | Input | Response |
| --- | --- | --- |
| `GET /api/config` | None | `200` with `configured`, `ready`, and `seconds` |
| `POST /api/verifications` | JSON such as `{"phone":"+919876543210"}` | `201` with `id`, `whatsappUrl`, and `expiresAt` in Unix milliseconds |
| `GET /api/verification-status` | `Authorization: Bearer <id>` | `200` with `status` (`pending`, `expired`, or `verified`). A verified response includes `phone` and `verifiedAt` in Unix milliseconds. Unknown IDs return `404` |
| `GET /webhook` (cloud only) | Meta subscription challenge query | `200` with the plain-text challenge for the configured token, or `403` |
| `POST /webhook` (cloud only) | Meta's raw JSON body and its `X-Hub-Signature-256` header | `200` after processing a genuine delivery, or `401` for an invalid signature |

For account verification, create the challenge from your application backend and store its ID against the authenticated account. Send `whatsappUrl` to your UI and direct the user to open it immediately. Check status from your backend using the account's stored ID. On `verified`, update that account with the returned phone number. Keep the challenge ID out of URLs and logs.

### Attempt limits

Limits are per phone number and persist in SQLite. An attempt counts as failed when its code expires without verification. Each number can have one active challenge at a time. Five failures trigger a one-hour block, then three more failures trigger a 24-hour block. A successful verification or the end of the 24-hour block resets the cycle.

When issuing a challenge, the service returns `429` for a blocked number or `409` if the number already has an active challenge. Both responses include a `Retry-After` header in seconds and a `retryAt` timestamp in Unix milliseconds. An expired status response includes `retryAt` while the number is blocked.

An IP can verify up to five distinct WhatsApp numbers in a rolling 24-hour window. A successful verification counts for 24 hours from its verification time. An active challenge reserves a slot until it expires or succeeds. Verifying the same number again uses the same slot and refreshes its expiry. A sixth number receives `429` with the earliest retry time. The IP limit also persists in SQLite.

The HTTP service reads the socket IP by default. Behind a reverse proxy, set `TRUSTED_PROXY_IP` to the proxy's socket IP and configure it to overwrite `X-Real-IP` with the client's actual IP. The service accepts that header only from the configured proxy. Historical verifications created before IP tracking have no IP association.

### Node.js library

Install directly from GitHub with `npm install github:iajdaksh/whatsapp-verifier`, or run `npm pack` from a checkout and install the resulting tarball in your project.

```js
import { createVerifier } from 'whatsapp-verifier';

const verifier = createVerifier({
  businessNumber: process.env.WHATSAPP_BUSINESS_NUMBER,
  database: './verifications.sqlite',
  seconds: 7,
});
```

- `verifier.start(phone, { ip })` issues a challenge and returns the same fields as the HTTP endpoint. Pass the IP from your trusted request context to apply the IP limit. For a block or an active challenge, it throws an error with `status` and `retryAt`.
- `verifier.status(id)` returns the result or `null` for an unknown ID.
- `verifier.acceptMessage(phone, body, receivedAt)` accepts a message from a trusted server-side adapter. Pass the sender number from the authenticated WhatsApp session and a Unix millisecond timestamp. Keep this method behind your server boundary.
- For Cloud API integrations, pass `phoneNumberId`, `appSecret`, and `verifyToken` to enable `verifier.challenge(searchParams)` and `verifier.receive(rawBody, signature)`. Pass the original body bytes before your framework parses JSON.
- `verifier.close()` releases the SQLite connection and cleanup timer during shutdown.

## Development and license

Run `npm test` for webhook authentication, sender matching, expiry, replay handling, and persistence. This project uses the [MIT license](LICENSE).
