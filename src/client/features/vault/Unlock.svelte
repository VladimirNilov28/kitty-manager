<script lang="ts">
  import { onMount } from 'svelte'
  import Fingerprint from '@lucide/svelte/icons/fingerprint'
  import KeyRound from '@lucide/svelte/icons/key-round'
  import LockOpen from '@lucide/svelte/icons/lock-open'
  import Info from '@lucide/svelte/icons/info'
  import LifeBuoy from '@lucide/svelte/icons/life-buoy'
  import Logo from '../../components/layout/Logo.svelte'
  import Button from '../../components/ui/Button.svelte'
  import TextField from '../../components/ui/TextField.svelte'
  import { biometricLabel } from '../../services/biometric'
  import { haptic } from '../../services/telegram'
  import { biometrics } from '../biometrics/biometrics.svelte'
  import RecoveryForm from '../recovery/RecoveryForm.svelte'
  import { vault, type LockReason, type UnlockError } from './vault.svelte'

  let password = $state('')
  let input = $state<HTMLInputElement | HTMLTextAreaElement | null>(null)
  // Biometrics are the primary action on an enrolled device; the master password is always one tap away.
  let passwordMode = $state(false)
  let recoveryMode = $state(false)
  const hasRecovery = $derived(vault.meta?.recoveryEnvelope != null)
  const bioLabel = $derived(biometricLabel(biometrics.type, biometrics.platform))
  const bioPrimary = $derived(biometrics.status === 'enrolled' && !passwordMode)
  const bioBusy = $derived(biometrics.busy === 'unlocking')
  const BIO_MESSAGES = {
    cancelled: 'Biometric unlock was cancelled.',
    failed: 'Biometric unlock did not work on this device. Use your master password.',
    stale: 'Biometric unlock was interrupted. Try again, or use your master password.',
    unavailable: 'Biometric unlock is not available right now. Use your master password.',
  } as const
  const unlocking = $derived(vault.status === 'unlocking')

  const REASONS: Record<LockReason, string> = {
    manual: 'Your vault is locked.',
    auto: 'Locked after a period of inactivity.',
    background: 'Locked because the app was in the background.',
    session: 'Your session ended, so the vault was locked.',
    account: 'Locked because the Telegram account changed.',
  }
  const ERRORS: Record<UnlockError, string> = {
    wrong_password: 'Incorrect master password.',
    invalid_vault: 'The stored vault key is damaged or in an unsupported format.',
    network: 'Cannot reach the server.',
    unknown: 'Could not unlock the vault. Please try again.',
  }

  onMount(() => {
    void biometrics.refresh()
    if (!bioPrimary) input?.focus()
  })

  async function unlockWithBiometrics() {
    const outcome = await biometrics.unlock() // explicit tap only: never started automatically
    if (outcome === 'ok') haptic.notify('success')
    else if (outcome === 'failed') {
      haptic.notify('error')
      passwordMode = true
    }
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault()
    if (unlocking || password === '') return
    const attempt = password
    password = '' // do not keep the password in component state while the key is derived
    await vault.unlock(attempt)
    if (vault.status === 'unlocked') haptic.notify('success')
    else if (vault.unlockError) {
      haptic.notify('error')
      input?.focus()
    }
  }
</script>

<section class="unlock" data-testid="unlock">
  <div class="hero">
    <Logo size={84} />
    <h1>Welcome back</h1>
    <p class="muted">Enter your master password to unlock your vault.</p>
  </div>

  {#if vault.vaultAlreadyExisted}
    <p class="notice notice-success" role="status">
      <Info size={18} aria-hidden="true" />
      A vault already exists for your account (probably created on another device). Unlock it with its master password.
    </p>
  {:else if vault.lockReason}
    <p class="notice" role="status" data-testid="lock-reason">
      <Info size={18} aria-hidden="true" />
      {REASONS[vault.lockReason]}
    </p>
  {/if}

  {#if recoveryMode}
    <RecoveryForm onback={() => (recoveryMode = false)} />
  {:else if bioPrimary}
    <div class="card stack" data-testid="biometric-unlock">
      <Button block loading={bioBusy} onclick={unlockWithBiometrics} data-testid="biometric-unlock-button">
        {#if !bioBusy}<Fingerprint size={20} aria-hidden="true" />{/if}
        {bioBusy ? 'Waiting for your device…' : `Unlock with ${bioLabel}`}
      </Button>
      {#if biometrics.lastUnlock && biometrics.lastUnlock in BIO_MESSAGES}
        <p class="field-error" role="alert" data-testid="biometric-message">{BIO_MESSAGES[biometrics.lastUnlock as keyof typeof BIO_MESSAGES]}</p>
      {/if}
      <Button variant="secondary" block onclick={() => (passwordMode = true)} disabled={bioBusy}>
        <KeyRound size={18} aria-hidden="true" /> Use master password
      </Button>
    </div>
  {:else}
  {#if biometrics.status === 'invalid'}
    <p class="notice" role="status" data-testid="biometric-invalid-notice">
      <Info size={18} aria-hidden="true" />
      Biometric unlock is not valid on this device any more. Unlock with your master password, then set it up again in Settings.
    </p>
  {/if}
  <form class="card stack" onsubmit={submit} novalidate>
    <TextField
      label="Master password"
      reveal
      type="password"
      bind:value={password}
      bind:inputEl={input}
      error={vault.unlockError ? ERRORS[vault.unlockError] : ''}
      disabled={unlocking}
      autocomplete="current-password"
      autocapitalize="off"
      autocorrect="off"
      spellcheck={false}
      enterkeyhint="go"
      name="kitty-master-password"
    />
    <Button type="submit" block loading={unlocking} disabled={password === ''}>
      {#if !unlocking}<LockOpen size={18} aria-hidden="true" />{/if}
      {unlocking ? 'Unlocking…' : 'Unlock'}
    </Button>
    {#if unlocking}
      <Button variant="ghost" block onclick={() => vault.cancelUnlock()}>Cancel</Button>
    {/if}
    {#if biometrics.status === 'enrolled'}
      <Button variant="ghost" block onclick={() => (passwordMode = false)} disabled={unlocking}>
        <Fingerprint size={18} aria-hidden="true" /> Use {bioLabel}
      </Button>
    {/if}
  </form>
  {/if}

  {#if !recoveryMode}
    {#if hasRecovery}
      <Button variant="ghost" block onclick={() => (recoveryMode = true)} disabled={unlocking} data-testid="use-recovery-key">
        <LifeBuoy size={18} aria-hidden="true" /> Forgot your master password? Use your recovery key
      </Button>
    {:else}
      <p class="field-hint centered" data-testid="no-recovery-hint">
        Forgot your master password? No recovery key was set up for this vault, so it cannot be reset or recovered: your vault key never leaves your
        device unencrypted.
      </p>
    {/if}
  {/if}
</section>

<style>
  .unlock {
    display: flex;
    flex-direction: column;
    gap: var(--space-5);
    width: min(100%, 440px);
    margin: 0 auto;
    padding: calc(var(--space-6) + var(--safe-top)) var(--space-4) calc(var(--space-5) + var(--safe-bottom));
  }

  .hero {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--space-3);
    text-align: center;
  }

  .centered {
    text-align: center;
  }
</style>
