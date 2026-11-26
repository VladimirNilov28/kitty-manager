<script lang="ts">
  import Check from '@lucide/svelte/icons/check'
  import Fingerprint from '@lucide/svelte/icons/fingerprint'
  import Info from '@lucide/svelte/icons/info'
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert'
  import Button from '../../components/ui/Button.svelte'
  import Sheet from '../../components/ui/Sheet.svelte'
  import TextField from '../../components/ui/TextField.svelte'
  import { Checkbox } from 'bits-ui'
  import { biometricLabel } from '../../services/biometric'
  import { notify } from '../../services/notify'
  import { biometrics, type EnrollResult } from './biometrics.svelte'

  let { open = $bindable() }: { open: boolean } = $props()

  let password = $state('')
  let busy = $state(false)
  let submitted = $state(false)
  let error = $state('')
  let needsReplaceConfirm = $state(false)
  let replaceConfirmed = $state(false)

  const label = $derived(biometricLabel(biometrics.type, biometrics.platform))

  const MESSAGES: Record<Exclude<Extract<EnrollResult, { ok: false }>['reason'], 'confirm_replace' | 'wrong_password'>, string> = {
    denied: 'Biometric access was not granted. You can allow it in Telegram’s biometric settings.',
    unavailable: 'Biometric unlock is not available on this device right now.',
    cancelled: 'Biometric confirmation was cancelled. Nothing was changed.',
    token_failed: 'Telegram could not store the biometric key. Nothing was changed.',
    storage_failed: 'This device could not store the enrollment. Nothing was changed.',
    inconsistent: 'The enrollment could not be verified and was removed. Nothing was changed.',
    locked: 'The vault was locked, so enrollment was cancelled. Nothing was changed.',
    server: 'Enrollment failed. Nothing was changed.',
  }

  function reset() {
    password = ''
    submitted = false
    error = ''
    needsReplaceConfirm = false
    replaceConfirmed = false
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault()
    submitted = true
    error = ''
    if (busy || password === '' || (needsReplaceConfirm && !replaceConfirmed)) return
    busy = true
    const attempt = password
    const result = await biometrics.enroll(attempt, replaceConfirmed)
    busy = false
    if (result.ok) {
      reset()
      open = false
      notify.success(`${label} enabled on this device`)
      return
    }
    if (result.reason === 'wrong_password') error = 'Incorrect master password.'
    else if (result.reason === 'confirm_replace') needsReplaceConfirm = true
    else error = MESSAGES[result.reason]
    if (result.reason === 'locked') open = false
  }
</script>

<Sheet bind:open title={`Enable ${label}`} locked={busy} onclose={reset}>
  <div class="notice" role="note">
    <Info size={18} aria-hidden="true" />
    <div class="stack tight">
      <p>This sets up quick unlock on <strong>this device only</strong>.</p>
      <ul class="points">
        <li>It does not replace your master password, and a new device always needs the master password.</li>
        <li>If you forget the master password, biometrics cannot recover your vault.</li>
        <li>Enter your master password now to confirm it is you, then confirm with your device.</li>
      </ul>
    </div>
  </div>

  <form class="stack" onsubmit={submit} novalidate>
    <TextField
      label="Master password"
      reveal
      type="password"
      bind:value={password}
      error={submitted && password === '' ? 'Enter your master password.' : ''}
      autocomplete="current-password"
      autocapitalize="off"
      autocorrect="off"
      spellcheck={false}
      name="kitty-enroll-password"
    />

    {#if needsReplaceConfirm}
      <div class="notice notice-warning" role="alert">
        <TriangleAlert size={18} aria-hidden="true" />
        <div class="stack tight">
          <p>
            Telegram already holds a biometric key for Kitty Manager on this device that this account did not create (for example from
            another account). Enabling will replace it and switch off biometric unlock for that account.
          </p>
          <div class="row">
            <Checkbox.Root class="check" bind:checked={replaceConfirmed} aria-labelledby="replace-label">
              {#snippet children({ checked })}
                {#if checked}<Check size={16} aria-hidden="true" />{/if}
              {/snippet}
            </Checkbox.Root>
            <span id="replace-label">Replace the existing biometric key</span>
          </div>
        </div>
      </div>
    {/if}

    {#if error}<p class="field-error" role="alert">{error}</p>{/if}

    <div class="sheet-actions">
      <Button variant="secondary" onclick={() => (open = false)} disabled={busy}>Cancel</Button>
      <Button type="submit" loading={busy} disabled={needsReplaceConfirm && !replaceConfirmed}>
        {#if !busy}<Fingerprint size={18} aria-hidden="true" />{/if}
        {busy ? 'Waiting…' : 'Enable'}
      </Button>
    </div>
  </form>
</Sheet>

<style>
  .points {
    margin: 0;
    padding-left: 1.1em;
    font-size: 0.9rem;
  }
  .tight {
    gap: var(--space-2);
  }
</style>
