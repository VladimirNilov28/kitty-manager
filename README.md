# Kitty Manager

[![License: PolyForm Strict 1.0.0](https://img.shields.io/badge/license-PolyForm%20Strict%201.0.0-blue)](LICENSE)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange)

A self-hosted, multi-user password manager delivered as a Telegram Mini App. Records are encrypted on
the user's device; the server stores only ciphertext.

**Source-available, not open source.** The code is published under the
[PolyForm Strict License 1.0.0](LICENSE) so that anyone can read and audit it, and use it for
noncommercial purposes; it is *not* an open-source license. See [License](#license).

> **Alpha. Do not store real passwords in it yet.** It has had an internal security review, not an
> independent audit, and it has not been tested on real phones (biometrics, file handling and
> lifecycle locking are verified only with synthetic Telegram hosts). Use synthetic data in the
> controlled alpha. See [Known limitations](#known-limitations) and `docs/security-review.md`.

<p>
  <img src="docs/screenshots/mobile-light-vault.png" alt="Vault list, light theme" width="220">
  <img src="docs/screenshots/mobile-dark-vault.png" alt="Vault list, dark theme" width="220">
  <img src="docs/screenshots/mobile-light-unlock.png" alt="Unlock screen" width="220">
</p>

All screenshots use synthetic data (`docs/screenshots/`).

## Features

- Telegram sign-in (initData verified on the server) for many users; one vault per user.
- Client-side encryption: Argon2id master-password key derivation, AES-256-GCM records, Web Worker
  crypto with non-extractable keys. The server never sees a master password, key or plaintext.
- Authenticated writes: every change is signed with a per-vault key and a single-use challenge, so a
  stolen Telegram session cannot modify a vault (`docs/account-takeover-protection.md`).
- Master-password fallback, optional device-local biometric unlock through Telegram's
  BiometricManager, recovery key, portable encrypted `.kittybackup` export and import.
- Password generator, local search, one-minute auto-lock, lock on backgrounding.
- Production CSP and security headers, restricted database role, fail-closed startup checks.

## Using the app

Open the Mini App from the bot. On first launch choose a master password; there is no account-based
recovery, so save the recovery key (Settings > Security) and keep encrypted backups
(`docs/recovery.md`, `docs/backup-format.md`). Later launches ask for the master password again:
being signed in with Telegram never unlocks the vault. The vault locks after one minute of
inactivity and whenever the app is backgrounded. Store backups and their password outside Telegram.

## Architecture

A modular monolith in one package: `src/client` (Svelte 5), `src/server` (Elysia API, grammY bot,
Drizzle), `src/crypto` (browser-side cryptography), `src/shared`. PostgreSQL 17 stores users,
sessions, and opaque encrypted vault rows. See `docs/architecture.md`.

Stack: Bun, TypeScript (strict), Svelte 5, Vite, Elysia, grammY, PostgreSQL 17, Drizzle ORM,
libsodium (WebAssembly), Web Crypto, Bits UI, Lucide, Svelte Sonner, Playwright.

## Security model in short

- A passive database reader sees ciphertext. Telegram account or session compromise does not unlock,
  decrypt or modify a vault.
- It does **not** protect against a malicious frontend (whoever serves the JavaScript can capture the
  master password), a compromised device or Telegram client, or a malicious server operator who
  deletes, omits or rolls back data. Rewrapping keys does not revoke old copies.
- Details, attacker matrix and accepted limitations: `docs/threat-model.md`,
  `docs/security-review.md`. Reporting a vulnerability: `SECURITY.md`.

## Supported clients

Telegram for iOS, Android and desktop with Mini App support (Bot API 7.2+ for biometrics). Telegram
Web is **not supported**. Browsers outside Telegram cannot sign in.

## Known limitations

- Real-device biometrics, file download/picker and lifecycle locking are unverified.
- No independent security audit. No DEK rotation; first-account provisioning can be raced by whoever
  controls a Telegram account before its owner creates a vault (the alpha allowlist narrows this).
- The server can roll back or omit data; this is detectable only by the user noticing.
- The Telegram SDK is loaded from telegram.org at run time and is trusted.
- Licensing: source-available under the PolyForm Strict License, not open source (see [License](#license)).

## Local development

Requirements: Bun 1.4.5 (see `package.json`), Docker (for PostgreSQL).

```sh
bun install
cp .env.example .env        # PowerShell: Copy-Item .env.example .env
docker compose up -d        # PostgreSQL 17 on 127.0.0.1:5433
bun run db:migrate          # builds the schema on an EMPTY database
bun run dev                 # Vite on :5173 and the API on :3000
```

`BOT_TOKEN` is optional locally (without it the bot and sign-in are disabled; tests use synthetic
tokens). A development database created before the migrations were consolidated cannot be upgraded:
create a new empty one (`docs/disaster-recovery.md`); nothing deletes your databases for you.

## Testing

```sh
bun run check       # svelte-check + tsc
bun run build       # production frontend into dist/
bun test            # unit, crypto, API and PostgreSQL integration tests (disposable kitty_test_* databases)
bunx playwright install chromium firefox webkit    # once
bun run test:e2e    # browsers against the real API and PostgreSQL (needs a fresh build for the CSP test)
```

Production image check (Docker, openssl, curl and bun required; synthetic, disposable, no Azure access):

```sh
docker build -t kitty-manager:local .
bash deploy/scripts/smoke-local.sh kitty-manager:local
```

## Deployment status

Kitty Manager is deployed and operational on Azure as a controlled alpha (owner-confirmed, 4 December 2026). The deployment uses an Ubuntu VM, Docker Compose, Caddy and Azure Database for PostgreSQL with private VNet integration. See `docs/deployment.md` and `docs/operations.md` for deployment and operational procedures. Alpha limitations and the security warning above still apply.

## Self-hosting

Running your own unmodified instance for noncommercial purposes is within the license (see
[License](#license)); modifying the code, redistributing it or its images, or using it commercially is not.
One image, a small Compose project and Caddy: `docs/deployment.md` (Azure VM and Azure Database for
PostgreSQL; nothing is Azure-specific except the registry login), `docs/operations.md`,
`docs/ci-cd.md`, `docs/alpha-testing.md`. Production requires explicit configuration
(`deploy/app.env.example`): a verified-TLS `DATABASE_URL` for a restricted role, `BOT_TOKEN`,
`WEBAPP_URL`, `TRUST_PROXY` and an explicit alpha access mode. The server refuses to start otherwise.

## Documentation

`docs/`: architecture, cryptography, threat model, security review, vault API, account-takeover
protection, biometrics, recovery, backup format, data integrity, key rotation, disaster recovery,
frontend, deployment, CI/CD, operations, alpha testing. Release notes: `CHANGELOG.md`.

## License

Kitty Manager is **source-available**, licensed under the
[PolyForm Strict License 1.0.0](LICENSE) (SPDX: `PolyForm-Strict-1.0.0`;
<https://polyformproject.org/licenses/strict/1.0.0>). It is **not** an open-source license as defined by
the Open Source Initiative.

In plain words (the `LICENSE` text is what binds, and it is unmodified):

- **Permitted:** reading and studying the code, and using it for any noncommercial purpose, which the
  license says includes personal use (research, experiment and testing for the benefit of public
  knowledge, personal study, private entertainment, hobby projects, amateur pursuits, religious
  observance, with no anticipated commercial application) and use by charitable, educational, public
  research, public safety or health, environmental protection and government organizations.
- **Not licensed:** distributing the software, making changes or new works based on it, and any
  commercial use. These need separate written permission from the copyright holder.
- **No warranty.** Alpha software, see the warning above.

Dependencies keep their own licenses, which are reproduced in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (also shipped in the container image and served by the
production app at `/THIRD_PARTY_NOTICES.txt`). Nothing in this repository relicenses them.

Questions about permissions beyond the license: contact the repository owner through GitHub.

