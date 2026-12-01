# Security

Report vulnerabilities privately using **Report a vulnerability** in the repository's Security tab when available. Include the affected version, reproduction steps, and impact. Keep phone numbers, authentication messages, tokens, challenge IDs, webhook secrets, QR codes, and session files out of public reports.

## Deployment requirements

- Use HTTPS for all production API traffic. If TLS terminates at a reverse proxy, trust forwarded IP/protocol headers only from the configured immediate proxy and prevent direct public access to the app port.
- Set a trusted `APPLICATION_NAME` and `APPLICATION_DOMAIN`. These values are included in every complete authentication message and must not be derived from an untrusted request.
- Keep `.env`, `data/`, SQLite files/backups, and the linked WhatsApp profile private. The linked profile grants access to the receiving account.
- Apply OS-level access controls and retain persistent storage. Do not log full authentication messages, tokens, or session IDs.

## Protocol boundaries

The browser creates a 256-bit random token. The server builds a fixed-format message from trusted configuration and stores only its SHA-256 digest, bound to the initiating browser session and client IP. A WhatsApp message is accepted only when its entire UTF-8 body matches that digest and arrives within seven seconds. Successful use is consumed atomically. The authenticated originating session is required to read the verified number. Cloud API webhooks additionally require a valid Meta HMAC signature; Web.js senders must resolve to a valid international number.

The system accepts incoming messages only. It sends no OTPs, templates, or automatic replies. A verified WhatsApp message demonstrates access to that account, but does **not** provide complete phishing resistance. An attacker may still socially engineer a user into sending a message. The security warning and trusted app/domain in the message reduce confusion but cannot eliminate that risk.

The IP failure policy and distinct-number limits are documented in [API v2](docs/api-v2.md#limits-and-failure-behavior). Applications must continue to apply their own account authorization, session protections, and business-specific access rules.
