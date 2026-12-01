# WhatsApp Verifier

MIT-licensed, self-hosted WhatsApp authentication for web applications. The user selects **Continue with WhatsApp**, reviews and sends one complete prefilled message, and the verifier identifies the sender from trusted WhatsApp metadata. No phone-number field, OTP, outgoing message, template, or automatic reply is used.

The backend stores a SHA-256 hash of the complete expected UTF-8 message and accepts only an exact byte-for-byte match. A match consumes the challenge atomically, is bound to the browser session that created it, and expires seven seconds after issue. This confirms access to a WhatsApp account; it is **not complete phishing resistance**. Social engineering remains possible.

[API v2 and integration](docs/api-v2.md) · [Deployment](docs/deployment.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Run locally

Requires Node.js 24 or later. WhatsApp Web mode also needs a host that can run Chromium.

```sh
git clone https://github.com/iajdaksh/whatsapp-verifier.git
cd whatsapp-verifier
npm ci
cp .env.example .env
```

Set `WHATSAPP_BUSINESS_NUMBER` to the WhatsApp account that receives the verification messages. Set `APPLICATION_NAME` and `APPLICATION_DOMAIN` to the exact trusted name and public hostname shown in the security message; the domain is a hostname only, without scheme or path. The default domain is for local use only.

Start the service with `npm start`. In Web.js mode, scan the QR shown in the private server terminal using **WhatsApp → Linked devices → Link a device**. When the linked account is ready, open `http://127.0.0.1:3000` and click **Continue with WhatsApp**. On a production deployment use HTTPS, private persistent storage, and a dedicated service account. See the [deployment guide](docs/deployment.md).

### Transports

- **WhatsApp Web.js** is the default QR-linked transport. It resolves LID senders using WhatsApp Web contact metadata and rejects unresolved numbers. It relies on unofficial WhatsApp Web behavior.
- **Meta WhatsApp Cloud API** uses signed incoming webhooks. Set `WHATSAPP_TRANSPORT=cloud`, `WHATSAPP_PHONE_NUMBER_ID`, `META_APP_SECRET`, and `META_VERIFY_TOKEN`, then subscribe the Meta webhook to the `messages` field at `/webhook`.

Both adapters submit incoming text to the same exact-message verifier. Neither sends messages.

## API and SDK

HTTP integrations use the versioned `/api/v2` endpoints and the session cookie issued by `GET /api/v2/config`. The API returns a phone number only to the same browser session that created the challenge. A breaking SDK/API migration is included in package version 1.0.0; the previous unversioned challenge endpoints return `410 Gone`.

See [API v2](docs/api-v2.md) for request/response shapes, session requirements, SDK use, webhook signatures, limits, and error handling.

## Data and privacy

SQLite is stored at `data/verifications.sqlite` by default. The migration adds phone-free challenge tables without deleting the existing verifier tables. The database contains verified phone numbers, hashed message/challenge values, IP rate-limit records, and verification timestamps. Keep it, backups, `.env`, the linked WhatsApp profile, and server logs private.

## Tests

Run `npm test`. Tests use synthetic data and exercise expiry, exact-message tampering and partial messages, replay and duplicate delivery, session authorization, concurrent creation, both transports, webhook signatures, rate limits, and migration preservation. Live WhatsApp/Meta credentials are not required.

## License

This project is distributed under the [MIT License](LICENSE).
