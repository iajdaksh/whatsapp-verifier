# Contributing

1. Fork and clone the repository, then create a branch for your change.
2. Install Node.js 24 or later and run `npm ci`.
3. Run `npm test` before opening a pull request. Tests use synthetic numbers and do not require a WhatsApp account or Meta credentials.
4. Explain the problem, the changes, and how you verified them. For behavior changes, include a regression test and update the relevant docs.

For bugs, include the OS, Node.js version, transport mode, expected behavior, and steps to reproduce. Remove phone numbers, secrets, QR codes, session files, and bearer IDs before sharing logs or screenshots. See [Security](SECURITY.md) for vulnerability reports.
