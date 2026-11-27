# Security

Report vulnerabilities privately using **Report a vulnerability** in the repository's Security tab when available. Include the affected version, reproduction steps, and the impact. Keep phone numbers, authentication secrets, QR codes, and session files out of reports and public issues.

Keep `.env` and `data/` private, including backups. The linked Chromium profile grants access to the receiver account. SQLite contains verification and rate-limit data. Delete a linked session through WhatsApp's **Linked devices** screen if its files or login QR are exposed, and rotate any exposed webhook secrets.

The verifier establishes access to a WhatsApp account by confirming a message from that account. This can include messages from linked devices. Applications should associate each attempt with their own authenticated account and apply their own authorization checks. Keep the bearer attempt ID server-side where possible.
