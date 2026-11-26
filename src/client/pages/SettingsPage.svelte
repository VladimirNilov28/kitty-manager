<script lang="ts">
  import { RadioGroup, Select } from 'bits-ui'
  import Check from '@lucide/svelte/icons/check'
  import ChevronsUpDown from '@lucide/svelte/icons/chevrons-up-down'
  import KeyRound from '@lucide/svelte/icons/key-round'
  import Lock from '@lucide/svelte/icons/lock'
  import LogOut from '@lucide/svelte/icons/log-out'
  import Logo from '../components/layout/Logo.svelte'
  import Button from '../components/ui/Button.svelte'
  import SwitchRow from '../components/ui/SwitchRow.svelte'
  import { session } from '../features/auth/session.svelte'
  import BackupSettings from '../features/backup/BackupSettings.svelte'
  import BiometricSettings from '../features/biometrics/BiometricSettings.svelte'
  import RecoverySettings from '../features/recovery/RecoverySettings.svelte'
  import ChangePasswordDialog from '../features/settings/ChangePasswordDialog.svelte'
  import { AUTO_LOCK_MINUTES, prefs } from '../features/settings/prefs.svelte'
  import type { ThemePref } from '../features/settings/prefs-model'
  import { vault } from '../features/vault/vault.svelte'

  let passwordOpen = $state(false)

  const THEMES: { value: ThemePref; label: string }[] = [
    { value: 'telegram', label: 'Telegram' },
    { value: 'light', label: 'Light' },
    { value: 'dark', label: 'Dark' },
  ]
  const timeoutItems = AUTO_LOCK_MINUTES.map((m) => ({ value: String(m), label: m === 1 ? '1 minute' : `${m} minutes` }))
  const timeoutLabel = $derived(timeoutItems.find((i) => i.value === String(prefs.autoLockMinutes))?.label ?? '')

  async function signOut() {
    vault.lock()
    await session.signOut()
    vault.reset()
  }
</script>

<section class="settings stack" data-testid="settings">
  <h1>Settings</h1>

  <div class="card stack">
    <h2>Security</h2>
    <BiometricSettings />
    <RecoverySettings />

    <Button variant="secondary" block onclick={() => vault.lock('manual')}><Lock size={18} aria-hidden="true" /> Lock vault now</Button>

    <div class="setting-row">
      <div class="label">
        <span class="field-label" id="autolock-label">Auto-lock</span>
        <span class="field-hint">Lock after this much inactivity</span>
      </div>
      <Select.Root type="single" value={String(prefs.autoLockMinutes)} onValueChange={(v) => prefs.update({ autoLockMinutes: Number(v) })} items={timeoutItems}>
        <Select.Trigger class="select-trigger" aria-labelledby="autolock-label" data-testid="autolock-select">
          <span>{timeoutLabel}</span>
          <ChevronsUpDown size={16} aria-hidden="true" />
        </Select.Trigger>
        <Select.Portal>
          <Select.Content class="select-content" sideOffset={6}>
            <Select.Viewport>
              {#each timeoutItems as item (item.value)}
                <Select.Item class="select-item" value={item.value} label={item.label}>
                  {#snippet children({ selected })}
                    <span>{item.label}</span>
                    <span class="spacer"></span>
                    {#if selected}<Check size={16} aria-hidden="true" />{/if}
                  {/snippet}
                </Select.Item>
              {/each}
            </Select.Viewport>
          </Select.Content>
        </Select.Portal>
      </Select.Root>
    </div>

    <SwitchRow
      label="Lock in the background"
      description="Lock when you switch away from the app"
      checked={prefs.lockOnBackground}
      onchange={(value) => prefs.update({ lockOnBackground: value })}
    />

    <Button variant="secondary" block onclick={() => (passwordOpen = true)}><KeyRound size={18} aria-hidden="true" /> Change master password</Button>
    <Button variant="ghost" block onclick={signOut}><LogOut size={18} aria-hidden="true" /> Sign out</Button>
  </div>

  <div class="card stack">
    <h2>Backup &amp; Restore</h2>
    <BackupSettings />
  </div>

  <div class="card stack">
    <h2>Appearance</h2>
    <RadioGroup.Root class="radio-group" value={prefs.theme} onValueChange={(v) => prefs.update({ theme: v as ThemePref })} aria-label="Theme">
      {#each THEMES as theme (theme.value)}
        <RadioGroup.Item class="radio-item" value={theme.value}>{theme.label}</RadioGroup.Item>
      {/each}
    </RadioGroup.Root>
    <p class="field-hint">“Telegram” follows the light or dark mode of your Telegram app.</p>
  </div>

  <div class="card stack">
    <h2>About</h2>
    <div class="row">
      <Logo size={44} />
      <div>
        <strong>Kitty Manager</strong>
        <p class="muted">Version {__APP_VERSION__}</p>
      </div>
    </div>
    <p>
      Your records are encrypted on this device with AES-256-GCM before they are sent anywhere. The key is protected by your master password
      using Argon2id. The server stores only encrypted data.
    </p>
    <ul class="limits">
      <li>There is no account-based recovery. A forgotten master password can only be recovered with a recovery key you set up and saved yourself; without it, your data cannot be recovered.</li>
      <li>Changing the master password or replacing the recovery key does not change the vault key itself.</li>
      <li>This app cannot prove that the server is honest: whoever delivers the app’s code could change it.</li>
      <li>Copied passwords stay on the clipboard until you replace them, and screenshots or screen recording may capture what is on screen.</li>
      <li>An encrypted backup protects against losing the server, not against a malicious server serving old data; keep backups current and outside Telegram.</li>
    </ul>
  </div>
</section>

<ChangePasswordDialog bind:open={passwordOpen} />

<style>
  .settings {
    width: min(100%, 640px);
    margin: 0 auto;
  }

  .limits {
    margin: 0;
    padding-left: 1.2em;
    color: var(--text-muted);
    font-size: 0.9rem;
  }

  .limits li + li {
    margin-top: 6px;
  }
</style>
