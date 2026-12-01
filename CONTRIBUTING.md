# Contributing

1. Fork and clone the repository, then create a branch for your change.
2. Install Node.js 24 or later and run `npm ci`.
3. Run `npm test` before opening a pull request. Tests use synthetic numbers and do not require a WhatsApp account or Meta credentials.
4. Explain the problem, the changes, and how you verified them. For protocol changes, include focused regression tests and update [API v2](docs/api-v2.md) and deployment guidance.

For bugs, include the OS, Node.js version, transport mode, expected behavior, and steps to reproduce. Remove phone numbers, secrets, full authentication messages, challenge/session IDs, QR codes, and session files before sharing logs or screenshots. See [Security](SECURITY.md) for vulnerability reports.
