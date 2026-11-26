<script lang="ts">
  import { onMount } from 'svelte'
  import ArrowLeft from '@lucide/svelte/icons/arrow-left'
  import LifeBuoy from '@lucide/svelte/icons/life-buoy'
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert'
  import Button from '../../components/ui/Button.svelte'
  import StrengthMeter from '../../components/ui/StrengthMeter.svelte'
  import TextField from '../../components/ui/TextField.svelte'
  import { notify } from '../../services/notify'
  import { haptic } from '../../services/telegram'
  import { MIN_MASTER_PASSWORD_LENGTH } from '../auth/strength'
  import { biometrics } from '../biometrics/biometrics.svelte'
  import { vault, type RecoverError } from '../vault/vault.svelte'

  let { onback }: { onback: () => void } = $props()

  let recoveryKey = $state('')
  let next = $state('')
  let confirm = $state('')
  let submitted = $state(false)
  let failure = $state<RecoverError | ''>('')
  let input = $state<HTMLInputElement | HTMLTextAreaElement | null>(null)
  const busy = $derived(vault.status === 'unlocking')

  const MESSAGES: Record<RecoverError, string> = {
    wrong_recovery_key: 'This recovery key does not match this vault. Check that it is the latest one you saved.',
    invalid_recovery_key: 'That is not a Kitty Manager recovery key.',
    recovery_typo: 'The recovery key has a typing mistake. Check every character against your saved copy.',
    no_recovery: 'No recovery key was set up for this vault, so it cannot be recovered this way.',
    invalid_vault: 'The stored recovery data is damaged or in an unsupported format. Nothing was changed.',
    network: 'Cannot reach the server. Nothing was changed.',
    conflict: 'The vault was changed on another device while recovering. Nothing was replaced; try again.',
    auth: 'The change could not be authorised. Nothing was changed.',
    locked: 'Recovery was interrupted. Nothing was changed.',
    server: 'Recovery did not complete. Nothing was changed.',
  }

  const keyError = $derived(submitted && recoveryKey.trim() === '' ? 'Enter your recovery key.' : '')
  const nextError = $derived(submitted && [...next].length < MIN_MASTER_PASSWORD_LENGTH ? `Use at least ${MIN_MASTER_PASSWORD_LENGTH} characters.` : '')
  const confirmError = $derived(submitted && confirm !== next ? 'The passwords do not match.' : '')

  onMount(() => input?.focus())

  async function submit(event: SubmitEvent) {
    event.preventDefault()
    submitted = true
    failure = ''
    if (busy || recoveryKey.trim() === '' || [...next].length < MIN_MASTER_PASSWORD_LENGTH || confirm !== next) return
    const attempt = { key: recoveryKey, password: next }
    const result = await vault.recoverWithKey(attempt.key, attempt.password)
    if (result.ok) {
      recoveryKey = next = confirm = ''
      haptic.notify('success')
      notify.success('Vault recovered. Your master password is changed.')
      // This device's biometric enrollment is tied to the old key setup: it must be set up again.
      if (biometrics.status === 'enrolled' || biometrics.status === 'invalid') {
        await biometrics.invalidateAfterPasswordChange()
        notify.info('Biometric unlock was turned off on this device. Set it up again in Settings.')
      }
      return
    }
    haptic.notify('error')
    failure = result.reason
    if (result.reason === 'wrong_recovery_key' || result.reason === 'invalid_recovery_key' || result.reason === 'recovery_typo') input?.focus()
  }
</script>

<form class="card stack" onsubmit={submit} novalidate data-testid="recovery-form">
  <div class="row">
    <LifeBuoy size={20} aria-hidden="true" />
    <strong>Recover with your recovery key</strong>
  </div>
  <p class="field-hint">Enter the recovery key you saved, then choose a new master password. Signing in to Telegram alone is not enough.</p>
  <TextField label="Recovery key" multiline bind:value={recoveryKey} bind:inputEl={input} error={keyError} disabled={busy} rows={3} autocomplete="off" autocapitalize="characters" autocorrect="off" spellcheck={false} name="kitty-recovery-key" class="mono" />
  <TextField label="New master password" reveal type="password" bind:value={next} error={nextError} disabled={busy} autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck={false} name="kitty-recovery-new-password" />
  <StrengthMeter password={next} />
  <TextField label="Confirm new master password" reveal type="password" bind:value={confirm} error={confirmError} disabled={busy} autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck={false} name="kitty-recovery-new-password-confirm" />
  {#if failure}
    <p class="notice notice-warning" role="alert" data-testid="recovery-error">
      <TriangleAlert size={18} aria-hidden="true" />
      {MESSAGES[failure]}
    </p>
  {/if}
  <Button type="submit" block loading={busy}>{busy ? 'Recovering…' : 'Recover vault'}</Button>
  <Button variant="ghost" block onclick={onback} disabled={busy}><ArrowLeft size={18} aria-hidden="true" /> Back to unlock</Button>
  <p class="field-hint">
    Recovery keeps your records. Biometric unlock on this device is turned off and must be set up again; other devices keep their own
    enrollments until you remove them.
  </p>
</form>
