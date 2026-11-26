# Alpha testing

Purpose: exercise the deployed app, the Telegram integration and the real-device behaviour that the
automated tests cannot cover. **Use synthetic data only.** Do not store real passwords. The alpha is
private: an allowlist of numeric Telegram user ids decides who may sign in.

## Who is in the alpha

Set in `app.env` on the VM (`docs/deployment.md`):

```
ALPHA_ACCESS=allowlist
ALPHA_ALLOWED_TELEGRAM_IDS=111111111,222222222
```

Telegram **usernames are not accepted** (they can change and be re-registered); only numeric ids. An
empty or malformed list stops the server. Telegram ids are not secrets but are personal: keep them out
of the repository, issues and logs (the app does not log them). Anyone else gets a generic
"private alpha" message from the bot and `403 access_denied` from the API.

### Finding your own numeric id safely

Pick one:

1. Telegram Desktop: Settings → Advanced → Experimental settings → *Show Peer IDs in Profile*, then open
   your own profile.
2. Message a lookup bot such as `@userinfobot` (a third party sees your id and name; acceptable for an id,
   never send it anything else).
3. Your own bot: stop the app container, send `/start` to your bot, then call
   `getUpdates` and read `message.from.id`. Treat the bot token like a password: do not paste the URL into
   chat, and restart the app afterwards (`getUpdates` consumes updates and conflicts with polling).

## Scenarios (synthetic data)

1. **Sign-in:** allowlisted user opens the Mini App from the bot; a non-allowlisted account sees the refusal.
2. **Vault:** create a vault, add/edit/delete records, search, generate a password, lock/unlock.
3. **Locking:** one-minute inactivity, switching away from Telegram, reopening starts locked.
4. **Recovery key:** set up, confirm, forget the master password on purpose, recover.
5. **Backup:** export, import into a second allowlisted account, duplicate handling.
6. **Master password change** and its effect on biometric enrolment.
7. **Biometrics** (needs a phone; see the checklist).
8. **Allowlist change:** remove a user, they are signed out on their next request; add them back.
9. **Restart:** `deploy` a new digest while the app is open: sign-in survives (sessions are in PostgreSQL),
   the vault stays locked as designed.

## Real-device verification checklist (none of this has been done)

Run on current Telegram for iOS and Android (and desktop for item 9).

1. Open the Mini App; every launch and reload starts **locked**.
2. Enable biometrics (needs the master password), lock, unlock with the native prompt; cancel the prompt;
   deny the permission; background the app **during** the prompt: the vault must be locked afterwards.
3. Delete the stored token in Telegram's settings: biometric unlock must fail and the master password work.
4. Two Telegram accounts on one device: the second account has no biometric unlock for the first's vault.
5. Change the device's enrolled fingerprint or face: note whether unlock survives; the password must always work.
6. Export a backup: does the download start, where does the file land, can it be re-imported through the file picker?
7. Background the app during Argon2id work (unlock, backup, import) and on a low-end phone: no stuck state, vault locked.
8. Copy a password: observe what remains on the clipboard.
9. Confirm that native clients do not frame the app (the CSP still allows Telegram Web origins to frame it).
10. Telegram Web: expect failure (unsupported).
11. Record device, OS, Telegram version and result for each item; do not include real data or screenshots of secrets.

## Reporting

Findings that look like security problems: `SECURITY.md` (private reporting). Anything else: a normal issue
with synthetic data only.
