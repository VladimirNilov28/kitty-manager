<script lang="ts">
  import Info from '@lucide/svelte/icons/info'
  import Button from '../../components/ui/Button.svelte'
  import Sheet from '../../components/ui/Sheet.svelte'
  import StrengthMeter from '../../components/ui/StrengthMeter.svelte'
  import TextField from '../../components/ui/TextField.svelte'
  import { notify } from '../../services/notify'
  import { MIN_MASTER_PASSWORD_LENGTH } from '../auth/strength'
  import { biometrics } from '../biometrics/biometrics.svelte'
  import { vault } from '../vault/vault.svelte'

  let { open = $bindable() }: { open: boolean } = $props()

  let current = $state('')
  let next = $state('')
  let confirm = $state('')
  let busy = $state(false)
  let submitted = $state(false)
  let failure = $state('')

  const currentError = $derived(submitted && current === '' ? 'Enter your current master password.' : '')
  const nextError = $derived(submitted && [...next].length < MIN_MASTER_PASSWORD_LENGTH ? 'Use at least ' + MIN_MASTER_PASSWORD_LENGTH + ' characters.' : '')
  const confirmError = $derived(submitted && confirm !== next ? 'The passwords do not match.' : '')

  function reset() {
    current = ''
    next = ''
    confirm = ''
    submitted = false
    failure = ''
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault()
    submitted = true
    failure = ''
    if (busy || current === '' || [...next].length < MIN_MASTER_PASSWORD_LENGTH || confirm !== next) return
    busy = true
    const result = await vault.rotatePassword(current, next)
    busy = false
    if (result.ok) {
      reset()
      open = false
      notify.success('Master password changed')
      // This device's biometric enrollment is invalidated and must be set up again.
      if (biometrics.status === 'enrolled' || biometrics.status === 'invalid') {
        await biometrics.invalidateAfterPasswordChange()
        notify.info('Biometric unlock was turned off on this device. Set it up again in Settings.')
      }
      return
    }
    if (result.reason === 'wrong_password') failure = 'The current master password is incorrect.'
    else if (result.reason === 'conflict') failure = 'Your vault key was changed on another device. Review and try again.'
    else if (result.reason === 'network') failure = 'Cannot reach the server. Nothing was changed.'
    else if (result.reason === 'locked') open = false
    else if (result.reason === 'readonly') failure = 'This vault is read-only, so the master password cannot be changed. Nothing was changed.'
    else if (result.reason === 'auth') failure = 'The change could not be authorised. Lock and unlock the vault, then try again.'
    else failure = 'The master password could not be changed. Nothing was changed.'
  }
</script>

<Sheet bind:open title="Change master password" locked={busy} onclose={reset}>
  <div class="notice" role="note">
    <Info size={18} aria-hidden="true" />
    <p>
      This re-protects your vault key with the new password; your records are not re-encrypted. The vault key itself does not change, so
      anyone who already holds a copy of your old encrypted key <em>and</em> your old password could still open it.
    </p>
  </div>

  <form class="stack" onsubmit={submit} novalidate>
    <TextField label="Current master password" reveal type="password" bind:value={current} error={currentError} autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck={false} name="kitty-current-password" />
    <TextField label="New master password" reveal type="password" bind:value={next} error={nextError} autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck={false} name="kitty-new-password" />
    <StrengthMeter password={next} />
    <TextField label="Confirm new master password" reveal type="password" bind:value={confirm} error={confirmError} autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck={false} name="kitty-new-password-confirm" />
    {#if failure}<p class="field-error" role="alert">{failure}</p>{/if}
    <div class="sheet-actions">
      <Button variant="secondary" onclick={() => (open = false)} disabled={busy}>Cancel</Button>
      <Button type="submit" loading={busy}>{busy ? 'Changing…' : 'Change password'}</Button>
    </div>
  </form>
</Sheet>
