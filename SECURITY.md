# Security Policy

## How Credentials Are Handled

- **No plaintext passwords on disk**: Interactive setup (`npm start`) masks your password input and saves only the MD5 hash required by TCL's login endpoint (`TCL_PASS_MD5`) to `.env` with mode `0600` (owner read/write only).
- **No token logging**: SSO tokens, SaaS tokens, Cognito tokens, and AWS STS credentials are kept strictly in memory and never printed to stdout/stderr or written to disk.
- **Per-install Matter pairing credentials**: First run generates a cryptographically random Matter setup passcode and 12-bit discriminator unique to your installation (no shared default pairing code).
- **Strict endpoint allowlisting**: Regional TCL and AWS IoT URLs returned dynamically during login are validated against strict HTTPS/WSS host allowlists (`*.tcljd.com`, `*.amazonaws.com`) before any credentials or SigV4 signatures are sent.
- **No inbound internet exposure**: The Matter server listens only on your local network (UDP port `5541` + mDNS `5353`).

## Protecting Your Installation

- Never commit `.env` or `matter-storage/` (both are listed in `.gitignore`).
- Keep `.env` and `matter-storage/` readable only by your user account (`chmod 600 .env && chmod 700 matter-storage`).
- If you suspect your `.env` or `matter-storage/` was leaked, change your TCL Home password and re-pair the Matter device after deleting `matter-storage/`.

## Reporting a Vulnerability

If you discover a security issue in this repository, please open a GitHub Security Advisory (private vulnerability report) rather than a public issue with exploit details.
