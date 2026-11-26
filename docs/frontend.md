# Frontend

Svelte 5 (runes) + Vite + strict TypeScript, in `src/client`. No router, no global state library,
no CSS framework. Read `docs/architecture.md` and `docs/threat-model.md` first: the frontend is
part of the trusted computing base.

## Component libraries

| Library | Version | Used for |
| --- | --- | --- |
| Bits UI | 2.x | Headless, accessible primitives: Dialog, AlertDialog, DropdownMenu, Select, Switch, Slider, RadioGroup, Checkbox, Progress, Tooltip |
| @lucide/svelte | 1.x | All icons (imported per icon, so only used icons are bundled) |
| svelte-sonner | 1.x | Toast notifications |

Why this set: Bits UI is the maintained Svelte 5 headless library (Melt UI's successor and what
shadcn-svelte is built on). It supplies focus trapping, Escape/outside-click handling, roving
focus, typeahead, ARIA wiring and portals, which we do not want to hand-write. Headless means it
ships no styling, so the pastel design system stays ours without Tailwind (shadcn-svelte would add
Tailwind and copy-pasted component sources; Melt UI is the older API). Lucide is the icon set;
svelte-sonner is the de-facto toast for Svelte and small. We evaluated no other UI kit: one
primary system, three small dependencies.

Wrapper components live in `components/ui` (`Button`, `IconButton`, `TextField`, `Sheet`,
`ConfirmDialog`, `SwitchRow`, `StrengthMeter`, `Skeleton`) and only add Kitty Manager styling and
behaviour on top of those primitives. Loading spinners use the Lucide `loader-circle` icon.

Security review of the libraries: none of the used components renders HTML from data; the app
never uses `{@html}` (grep-verified, keep it so). Dialogs and menus render through portals into
`document.body`, which is why dialog contents that contain secrets (the conflict view masks
passwords) must be treated like page content. Toasts only receive fixed strings (`services/notify.ts`).
The only third-party script is Telegram's own `telegram-web-app.js` (see Telegram integration).

## Design system

`styles/tokens.css` holds the CSS custom properties, `styles/ui.css` the component styles that
Bits UI primitives hook into (global classes, because portalled content is outside component
scope). Brand palette: primary `#F5B8CC`, accent `#D98CA7`, secondary `#FCE4EC`. Light: bg
`#FFF7FA`, surface `#FFFFFF`, text `#49343D`, border `#F1D1DD`, strong accent `#A65374`. Dark: bg
`#20191E`, surface `#30242B`, text `#FCE7EF`, border `#59404C`, accent `#F5B8CC`.

Additions for accessibility: `--text-muted`, `--input-border` (3:1 against surfaces),
`--accent-text` (the strong accent darkened slightly so text on the tinted `--surface-2` reaches
4.5:1; `#A65374` alone gives 4.24:1 there), semantic `--danger`, `--warning`, `--success` with
background tints, `--on-primary` (dark text on the pink buttons: white on `#F5B8CC` would fail).
`tests/contrast.test.ts` parses `tokens.css` and asserts WCAG AA for every text/background pair
in both themes, so palette edits cannot silently regress contrast.

Style: rounded corners, subtle borders and shadows, system rounded font stack (no web fonts are
loaded), restrained motion (`prefers-reduced-motion` is honoured), original cat-head logo with a
keyhole nose (`components/layout/Logo.svelte`, `public/favicon.svg`). Avatars are initials on a
locally derived tone; no favicon or other request is ever made for a stored website.

Themes: "Telegram" (default) follows `WebApp.colorScheme` and falls back to
`prefers-color-scheme`; "Light" and "Dark" are explicit. Telegram only chooses the scheme: the
palette is always Kitty Manager's own.

## Structure

```
src/client/
  App.svelte            state machine: capabilities -> session -> vault -> shell; theme; auto-lock wiring
  main.ts
  components/ui/        wrappers over Bits UI / Lucide / sonner
  components/layout/    AppShell (header, bottom nav / desktop sidebar), Logo, tabs type
  components/shared/    StatusScreen, ServiceAvatar
  features/auth/        session.svelte.ts (Telegram <-> server session), capabilities, strength
  features/vault/       vault.svelte.ts (lock state + decrypted records), autolock, Onboarding, Unlock
  features/entries/     record model/codec, url validation, search, RecordDetail/Editor, ConflictDialog
  features/generator/   GeneratorPanel (uses src/crypto generatePassword)
  features/settings/    prefs, ChangePasswordDialog
  pages/                VaultPage, GeneratorPage, SettingsPage
  services/             http, backend (typed API), crypto-client, telegram, notify
  workers/              crypto.worker.ts + protocol.ts
```

Navigation is a `tab` variable plus a small view state inside `VaultPage` (list / detail / edit);
pages stay mounted (`hidden`) so an unsaved edit survives a tab switch. A locked app always
reopens on the Vault tab. The Telegram BackButton mirrors in-app "back" while a detail or editor
is open.

## State management

Plain Svelte 5 runes in three singleton classes, deliberately separate:

- `session` (authentication): `loading | outside-telegram | authenticated | expired | signed-out | error`.
  Reuses an existing cookie session only if it belongs to the Telegram user that launched the app;
  any 401 from a protected endpoint turns it into `expired`.
- `vault` (cryptographic state): `idle | checking | none | locked | unlocking | unlocked | error`,
  decrypted `records`, wrapped-key metadata. Authentication never unlocks it.
- `prefs`: theme, auto-lock minutes, lock-in-background. The only thing persisted in browser
  storage (`localStorage`, key `kitty.prefs`); none of it is secret.

UI state (current view, form values, dialogs) lives in the components and dies with them. `App.svelte`
connects the stores: when the session user changes or disappears, `vault.reset()` runs.

## Worker architecture

`workers/crypto.worker.ts` runs Argon2id and AES-GCM so the UI stays responsive, and holds the
unlocked DEK as a non-extractable `CryptoKey`. The UI thread never has the key. The protocol
(`workers/protocol.ts`) is a typed request/response map with numeric ids; failures are short
codes (`wrong_password`, `invalid_vault`, `locked`, ...) that never contain secrets.

`services/crypto-client.ts` owns the lifecycle:

- `reset()` (every lock) terminates the worker, which drops the DEK and any in-flight derivation,
  rejects all pending calls with `cancelled` and bumps an `epoch`.
- Responses from a terminated worker and unknown ids are ignored.
- A worker crash (`onerror`, `onmessageerror`) rejects pending calls and discards the worker; a
  fresh one is created on demand.
- A request that cannot be posted rejects immediately (it previously could hang; covered by a test).
- Every `await` in `vault.svelte.ts` re-checks the epoch before touching state, so a late worker
  or API response cannot repopulate a locked vault or unlock it after a lock.

Argon2id memory (64 MiB default) is allocated inside the worker; terminating the worker frees it.

## Secret lifecycle

- Master password: typed into a field, passed once to the worker (create/unlock/rotate), cleared
  from component state as soon as the request is sent. It is never stored.
- DEK: exists only as a non-extractable key inside the worker until lock or worker termination.
- Decrypted records: in `vault.records` (UI thread) only while unlocked. Locking replaces the
  array, terminates the worker and unmounts the app shell, which destroys editor forms and any
  revealed passwords.
- Passwords are masked in the DOM by default (a fixed number of bullets, so length is not leaked)
  and only rendered after an explicit reveal.
- Nothing secret is written to `localStorage`, `sessionStorage`, IndexedDB, cookies or URLs.
  Unit and browser tests assert this and also assert that no request body, URL or console line
  contains a synthetic secret.
- Errors and toasts use fixed messages; no secret or error object is interpolated.
- Records are handed to the worker as plain objects (reactive proxies cannot be structured-cloned).

JavaScript offers no guaranteed memory zeroization: strings cannot be wiped, and the garbage
collector may leave copies until it runs. Worker termination and dropping references reduce the
window; they are not a guarantee. The clipboard is outside the app's control: copied passwords
stay there until replaced, and clipboard managers or other apps may read them. Screenshots,
screen recording and shoulder surfing are not prevented (Telegram may offer protected content for
chats, not for Mini Apps).

## Auto-lock

`features/vault/autolock.ts` (`InactivityTimer`, injectable clock, unit-tested). Default 1 minute
(options 1, 5, 15, 30). Activity (pointer, key, touch, wheel, input events) moves a deadline; one
timer wakes at the deadline. When the page becomes visible again `check()` locks immediately if
the deadline passed while timers were throttled. Other triggers: manual Lock (header and
settings), page `visibilitychange` to hidden and Telegram `deactivated` (switchable: "Lock in the
background"), session expiry, a different Telegram account, and any worker failure.

## Telegram integration

`services/telegram.ts` wraps the official `telegram-web-app.js` (loaded from telegram.org, as
Telegram requires; it is the only third-party script, so a compromised telegram.org is in the trust
boundary). Every API is feature-detected: version-gated calls (BackButton, safe areas,
`enableClosingConfirmation`, haptics, `setHeaderColor`) are skipped when unsupported. Used:
`initData` (sent to the server for validation, never `initDataUnsafe`), `colorScheme`,
`themeChanged`, `activated`/`deactivated`, the CSS variables the Telegram script maintains
(`--tg-safe-area-inset-*`, `--tg-content-safe-area-inset-*` with `env(safe-area-inset-*)` as
fallback, and `--tg-viewport-height` for the keyboard-aware app height), BackButton, haptic
feedback on success/error/conflict, closing confirmation while an editor has unsaved changes,
`openLink` for website links (only after re-validating the URL as http/https).

Biometric unlocking (Phase 6, `features/biometrics/`, `services/biometric.ts`; protocol and limits in
`docs/biometrics.md`):

- Unlock screen: on an enrolled device "Unlock with <label>" is the primary action and "Use master
  password" is always available; the prompt is only ever started by a tap. On other devices the
  password form is shown and no biometric control is rendered. The label is `Face ID`/`Touch ID` on
  Apple platforms, `Face unlock`/`Fingerprint` elsewhere, and `Biometric unlock` when unknown.
- Settings > Security: status (off, enabled on this device, not supported, not available, access
  denied, needs attention), enable (sheet with consent text and master password), replace, turn off
  (confirmation), open Telegram biometric settings, and the note that biometrics are per device and
  never replace the master password.
- A tap during a pending prompt is ignored; backgrounding invalidates a pending prompt.

## Accessibility

Focus management, focus trapping, Escape handling and ARIA roles come from Bits UI. Additionally:
every control has an accessible name (icon buttons carry `aria-label`; tooltips are extras),
errors are `role="alert"` and linked with `aria-describedby`, status screens use
`role="status"`, the nav marks `aria-current="page"`, headings receive focus on navigation, the
unlock field is focused on arrival and Enter submits, touch targets are at least 40 px, text
meets AA contrast (tested), and `prefers-reduced-motion` disables animation. Tests drive the
keyboard path (Enter to unlock, Tab inside dialogs, Escape to close, slider with arrow keys).
Not done: a full screen-reader audit (NVDA/VoiceOver) and forced-colors testing.

## Browser compatibility

Required: Web Crypto, secure random, Workers (module workers), WebAssembly, secure context; the
app shows an "Unsupported browser" screen naming what is missing. Browser tests run in Chromium,
Firefox and WebKit (desktop) plus Pixel 7 (Chromium) and iPhone 14 (WebKit) emulation. Emulation
does not prove that Telegram's Android/iOS/desktop webviews behave identically; test on real
devices before release.

## Known limitations

- Cookie sessions can fail inside Telegram Web's third-party iframe (see `docs/architecture.md`).
- The unlocked DEK is not extractable, but a compromised page or script can still *use* it while
  the vault is unlocked; the trusted-computing-base caveats apply.
- Revisions are server-managed: the conflict UI prevents accidental lost updates, not a
  malicious server's rollback.
- Records are loaded entirely into memory (bounded by the server's per-user entry limit); there is
  no virtualised list.
- The password strength meter is a heuristic and knows nothing about leaked passwords.
- Search covers title, username, URL and notes (not passwords) and runs on decrypted data in memory.
- Changing the master password re-wraps the same DEK; it does not rotate the DEK or invalidate
  old wrapped copies.
- Recovery key (Settings > Security, lock-screen "Use your recovery key") and Backup & Restore
  (Settings) are described in `docs/recovery.md` and `docs/backup-format.md`. Their dialogs follow the
  same rules as the rest of the app: secrets only in component state that is wiped on close, lock,
  logout, account switch and session expiry (`$effect` on `vault.status` and on `open`); plain, not
  `$state` proxy, objects reach the worker (`$state.raw` for plans and remaining records); no secret
  in toasts, logs, URLs or storage. The recovery key and the backup file are saved only by explicit
  user action (Copy, Download), via a Blob URL (`services/download.ts`).
- Shared vaults do not exist; no PIN unlock (by design).
- A production CSP is sent by the server (see `docs/account-takeover-protection.md`); the Vite dev
  server sends none. The app needs no inline styles or scripts.

## Testing

- `bun test`: codec, URL validation, search, strength, preferences, capabilities, auto-lock timer
  (fake clock), crypto-client lifecycle (fake worker), the real worker handlers with real
  Argon2id/AES-GCM, and contrast of the design tokens.
- `bun run test:e2e`: Playwright against the real Elysia app and PostgreSQL (test database,
  `tests/e2e/server.ts`) through the Vite proxy, with synthetic signed Telegram launches. Covers
  onboarding, unlock, CRUD, pagination, conflicts, failures, auto-lock, backgrounding, session
  expiry, account switching, user isolation, rotation, generator, themes, layout and keyboard use,
  and leak checks over requests, URLs, console output and web storage.
- `tests/e2e/app-recovery-backup.e2e.ts`: recovery setup, cancel, wrong re-entry, recovery after a
  forgotten password, backup creation and verification, restore into another account with preview and
  duplicate handling, junk files, leak checks.
- `SCREENSHOTS=1 bun run test:e2e -g screenshots` regenerates `docs/screenshots/` (synthetic data),
  including `recovery-*` (recovery setup, recovery access, backup create, restore, preview).
- Cold starts are deterministic: `vite.config.ts` pre-bundles all dependencies of both entry pages at
  server start (`optimizeDeps.entries`, `server.warmup`) and Playwright waits for the app page.
