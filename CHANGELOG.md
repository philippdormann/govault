# Changelog

## Unreleased

- Search qualifiers (`title:`, `domain:`, `note:`, `field:`, `tag:`, `folder:`, `password:` and more), quoted phrases, `-` exclusions, and accent-insensitive matching for text fields.
- Import Chrome, Firefox, Safari and LastPass CSV exports and 1Password 1PUX archives, in the app's reviewed import and with `gv import` (`chromecsv`, `firefoxcsv`, `safaricsv`, `lastpasscsv`, `onepassword1pux`).
- One-time passwords: 1–10 digit TOTP, HOTP counters (advanced on copy), mOTP, `otpauth://steam`, and Google Authenticator migration codes pasted into the authenticator key field.
- Bulk Add to Favorites and Remove from Favorites.
- Bitwarden Sends end to end: text and file sends with optional password, access limit and expiration, in the app and with `gv send` / `gv receive`.
- Copy or move items to another account on this device from the item and selection menus.
- GPG Key items: secure notes with standard `govault.gpg.*` fields, parsed fingerprint, user IDs and per-subkey expiry, an Ed25519 key generator, expired or revoked keys flagged in the list and in Vault Health.

## 0.9.7 — 2026-12-09

- Add localized hover tooltips and stateful accessibility labels to the item header favorite, archive/unarchive, and clone icon buttons across all 10 locales (#29).

## 0.9.6 — 2026-12-07

- Automatically prompt for biometric unlock when the SSH agent opens or raises a locked vault with Prompt automatically enabled, while keeping Master Password / App Password fallback available if biometrics are cancelled or fail (#28).

## 0.9.5 — 2026-12-05

- Upgrade the desktop UI to NSGo v0.5.0. Icons and vault panes retain their widths, and the password generator’s scroll area can shrink when space is limited.
