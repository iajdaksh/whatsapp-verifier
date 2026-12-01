# HTTP API v2 and SDK

Version 2 removes all caller-supplied phone numbers. A challenge identifies its sender only from an authenticated incoming WhatsApp message. Version 1 package integrations are breaking-changed with release 1.0.0; the old unversioned HTTP challenge routes return `410 Gone`.

## Trust and session model

Configure `APPLICATION_NAME` and `APPLICATION_DOMAIN` on the verifier. These server-side values are used to construct the message; incoming `Host` headers and client-supplied names are not trusted. `APPLICATION_DOMAIN` is a hostname, optionally with a port, and must be the domain the user can independently recognize.

The browser first calls `GET /api/v2/config`. The response sets an opaque, random session cookie with `HttpOnly`, `SameSite=Strict`, and `Path=/` (`__Host-wv_session` on HTTPS, `wv_session` on local HTTP). It is `Secure` on HTTPS requests. Production mode refuses API requests over HTTP; when TLS terminates at a reverse proxy, configure `TRUSTED_PROXY_IP` and have that proxy overwrite `X-Forwarded-Proto` and `X-Real-IP`. The cookie is the authorization boundary for polling and receiving the verified identity. Challenge IDs alone do not authorize access.

Challenge creation generates no phone identity on the server. The browser creates 32 random bytes with Web Crypto, encodes them as 64 lowercase hex characters, and sends that token over HTTPS. The server combines it with trusted configuration and the fixed seven-second validity to form the complete message. It stores only the SHA-256 hash of the full UTF-8 message, bound to the session and client IP, then returns the message and WhatsApp click-to-chat URL. The browser opens that URL immediately. WhatsApp's incoming message is accepted only when the complete text hashes to that challenge's stored digest.

The standardized message is:

```text
Sign in to {APPLICATION_NAME} ({APPLICATION_DOMAIN})
Purpose: Verify ownership of your WhatsApp number.
Security warning: Only send this message if you started verification on {APPLICATION_DOMAIN}. Never share it.
AUTH: {64 lowercase hex characters}
Valid for 7 seconds.
```

Line breaks, spacing, case, punctuation, token, and every other UTF-8 byte are part of the authenticated content. Partial token matches, changed text, and additional text do not verify.

## Endpoints

All browser requests are same-origin. Responses use `Cache-Control: no-store`; there is no CORS allowance.

### `GET /api/v2/config`

Starts/reuses the browser session cookie.

```json
{
  "configured": true,
  "ready": true,
  "seconds": 7,
  "applicationName": "Example App",
  "applicationDomain": "app.example.com"
}
```

The two identity configuration fields are omitted when not configured. If `configured` or `ready` is false, do not start a challenge.

### `POST /api/v2/challenges`

Requires the session cookie and `Content-Type: application/json`. Body fields other than `token` are rejected.

```json
{ "token": "64-lowercase-hex-characters-generated-with-Web-Crypto" }
```

Returns `201`:

```json
{
  "id": "opaque-64-hex-character-challenge-id",
  "message": "complete standardized message",
  "expiresAt": 1800000000000,
  "whatsappUrl": "https://wa.me/..."
}
```

When signed application webhooks are enabled, `verificationRef` is also returned. Store the challenge ID only in server-side application state when integrating with an authenticated account; do not put it in a URL or logs.

### `GET /api/v2/challenges/{id}`

Requires the same session cookie that created the challenge. An unknown ID and a challenge belonging to another session both return `404`.

- `200 {"status":"pending","expiresAt":...}`
- `200 {"status":"verified","phone":"+...","verifiedAt":...}`
- `200 {"status":"expired"}` or `{"status":"expired","retryAt":...}`
- `200 {"status":"rate_limited","retryAt":...}` when the sender exceeds the IP's distinct-number limit

Phone number and verification time are disclosed only to the authorized originating session. A successful challenge remains single-use even if WhatsApp retries a webhook.

The included page enables its single **Continue** button after success. Selecting it dispatches a same-page `whatsapp-verifier:continue` event whose `detail.phone` contains the verified number, then disables the button. Integrating applications can listen for that event to resume their own authorized flow.

### Legacy endpoints

`POST /api/verifications` and `GET /api/verification-status` return `410 Gone`. Use the session-bound v2 routes; there is no compatibility mode for manually specified phone numbers.

### Meta webhook

Cloud API mode still uses `GET /webhook` for Meta's subscription handshake and `POST /webhook` for message notifications. The POST handler verifies `X-Hub-Signature-256` against the original request bytes using `META_APP_SECRET` before parsing JSON. Events for other phone-number IDs, non-text messages, or sender IDs that cannot be normalized are ignored. Duplicate deliveries cannot consume an already-used challenge.

## Node.js SDK

The SDK API is server-side. `sessionId` must be a stable, unpredictable identifier derived from the application's authenticated session, never a value chosen by an unauthenticated caller. The application must store the returned challenge ID against its own authorized account.

```js
import { createVerifier } from 'whatsapp-verifier';

const verifier = createVerifier({
  businessNumber: process.env.WHATSAPP_BUSINESS_NUMBER,
  applicationName: process.env.APPLICATION_NAME,
  applicationDomain: process.env.APPLICATION_DOMAIN,
  database: './verifications.sqlite',
});

// Generate this in the browser with crypto.getRandomValues(), then send it
// to this trusted backend over HTTPS. Obtain these from trusted request state.
const challenge = verifier.createChallenge(browserToken, {
  sessionId: authenticatedSessionId,
  ip: trustedClientIp,
});
const result = verifier.status(challenge.id, authenticatedSessionId);
```

- `createVerifier(options)` applies the SQL migration on the configured SQLite database and preserves existing verifier tables.
- `createChallenge(token, { sessionId, ip })` requires a 256-bit lowercase-hex browser token, trusted session ID, and valid client IP. It returns `id`, `message`, `expiresAt`, and `whatsappUrl`, with `verificationRef` when signed webhooks are enabled.
- `status(id, sessionId)` returns pending/expired/verified data only for the matching session, or `null` for unknown and unauthorized IDs.
- `acceptMessage(phone, body, receivedAt)` is an internal trusted-adapter method. Pass only sender numbers resolved from WhatsApp metadata; the text must be the full exact message. Do not expose it directly to callers.
- `challenge(searchParams)` and `receive(rawBody, signature)` support Meta Cloud API. Pass unparsed body bytes to `receive`.
- `close()` closes SQLite and its maintenance timer.

`whatsapp-web.js` continues to use `processMessage(client, verifier, message)`. Both transports call the same `acceptMessage` logic.

## Signed application webhooks

Set both `WEBHOOK_URL` and `WEBHOOK_SECRET` to enable persistent webhook delivery. For self-hosted safety the receiver URL must be a loopback HTTP URL; delivery is local, with no external notification service. The event has `id`, `type: "whatsapp.verified"`, and opaque `verificationRef`, but never includes the phone number. The receiver can verify `X-Webhook-Signature` as `sha256=<hex HMAC-SHA256 of raw body>` and deduplicate by `X-Webhook-Id`. Retries preserve the event ID and body.

The application should correlate `verificationRef` with its own server-side challenge/account record and retrieve identity only through its authorized session workflow. Do not treat possession of a webhook reference as user authentication.

## Limits and failure behavior

- At most five distinct verified numbers per IP in a rolling 24-hour window. A sixth unknown sender is rejected when their exact message arrives; the challenge status returns `rate_limited` and the earliest retry time.
- At most five challenges may be in progress per IP, and one per originating browser session.
- Expired challenges count as failed attempts for the originating IP. Five failures trigger a one-hour block; three further failures trigger a 24-hour block. A successful verification resets that IP's failure cycle.
- The previous per-number lockout cannot be applied before the number is known. In v2, the equivalent failure escalation is therefore scoped to the challenge's originating IP. A message that does not exactly match any active challenge is ignored; the verifier intentionally does not parse partial tokens to attribute it.
- The migration imports still-active IP verification history and continues to honor unexpired legacy phone blocks when that sender is identified. New failure escalation uses IP scope; legacy phone failure counts cannot be reliably assigned to an initiating IP.
- `429` responses include `retryAt` in Unix milliseconds and `Retry-After` seconds. `409` means an active challenge already exists for the session. `503` means transport setup/offline. The validity window is fixed at seven seconds.
