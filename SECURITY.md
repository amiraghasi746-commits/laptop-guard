# Security Policy

## Reporting a vulnerability

Please open a private security advisory (Security → Advisories) or contact the
maintainer directly instead of filing a public issue.

## Security model summary

- Secrets (bot token, argon2id password hash, TOTP seed, audit chain key) live
  only in the OS keyring (Windows Credential Manager / SecretService).
- Only `long polling` is used; the bot opens no inbound ports and sets no webhook.
- Strict whitelist: both `user_id` and `chat_id` must match, and the chat must be private.
- Sensitive commands (`/image`) require password + one-shot TOTP; every step has a
  60s timeout, messages containing secrets are deleted, and three consecutive
  failures lock sensitive commands until a local unlock.
- The audit log is an append-only HMAC-SHA256 hash chain (`python -m guard.cli verify-audit`).

## Supported versions

Only the latest `main` branch is supported with security fixes.
