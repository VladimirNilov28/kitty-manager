<script lang="ts">
  import { onMount } from 'svelte'
  import Fingerprint from '@lucide/svelte/icons/fingerprint'
  import Info from '@lucide/svelte/icons/info'
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert'
  import Button from '../../components/ui/Button.svelte'
  import ConfirmDialog from '../../components/ui/ConfirmDialog.svelte'
  import { biometricLabel } from '../../services/biometric'
  import { notify } from '../../services/notify'
  import { biometrics, type InvalidReason } from './biometrics.svelte'
  import EnrollDialog from './EnrollDialog.svelte'

  let enrollOpen = $state(false)
  let disableOpen = $state(false)

  const label = $derived(biometricLabel(biometrics.type, biometrics.platform))

  const INVALID: Record<InvalidReason, string> = {
    pending: 'An earlier setup was interrupted, so it is not active.',
    other_account: 'This enrollment belongs to a different Telegram account.',
    other_vault: 'This enrollment belongs to a different vault.',
    other_device: 'This enrollment was made on a different device.',
    token_missing: 'Telegram no longer holds the biometric key for this device.',
    token_mismatch: 'The biometric key no longer matches this enrollment (it may have been replaced by another account).',
  }

  onMount(() => void biometrics.refresh())

  async function disable() {
    const result = await biometrics.disable()
    disableOpen = false
    if (result.local && result.token) notify.success(`${label} turned off on this device`)
    else if (result.local) notify.info(`${label} is off. Telegram could not confirm deleting its stored key; it cannot unlock anything without the local record.`)
    else notify.error('Could not remove the local enrollment. Try again.')
  }
</script>

<div class="stack tight" data-testid="biometric-settings" data-status={biometrics.status}>
  <div class="row head">
    <Fingerprint size={20} aria-hidden="true" />
    <strong>{label}</strong>
    <span class="spacer"></span>
    <span class="status" data-testid="biometric-status">
      {#if biometrics.status === 'enrolled'}Enabled on this device
      {:else if biometrics.status === 'loading'}Checking…
      {:else if biometrics.status === 'unsupported'}Not supported here
      {:else if biometrics.status === 'unavailable'}Not available
      {:else if biometrics.status === 'denied'}Access denied
      {:else if biometrics.status === 'invalid'}Needs attention
      {:else}Off{/if}
    </span>
  </div>

  {#if biometrics.status === 'unsupported'}
    <p class="field-hint" data-testid="biometric-unsupported">
      This Telegram client does not offer biometric access to Mini Apps (it needs Telegram 7.2 or newer on a phone or tablet). Telegram Web and
      some desktop apps do not support it. Your master password always works.
    </p>
  {:else if biometrics.status === 'unavailable'}
    <p class="field-hint" data-testid="biometric-unavailable">
      This device reports no usable biometrics. Set up fingerprint or face recognition in your device settings, then come back.
    </p>
  {:else if biometrics.status === 'denied'}
    <div class="notice notice-warning" role="status" data-testid="biometric-denied">
      <TriangleAlert size={18} aria-hidden="true" />
      <div class="stack tight">
        <p>Kitty Manager is not allowed to use biometrics on this device.</p>
        <div class="row">
          <Button variant="secondary" size="sm" onclick={() => biometrics.openSettings()}>Open Telegram biometric settings</Button>
          <Button variant="ghost" size="sm" onclick={() => biometrics.refresh()}>Check again</Button>
        </div>
      </div>
    </div>
  {:else if biometrics.status === 'invalid'}
    <div class="notice notice-warning" role="alert" data-testid="biometric-invalid">
      <TriangleAlert size={18} aria-hidden="true" />
      <p>{biometrics.invalidReason ? INVALID[biometrics.invalidReason] : ''} Unlock with your master password; biometric unlock is off until you set it up again.</p>
    </div>
    <div class="row">
      <Button size="sm" onclick={() => (enrollOpen = true)}>Set up again</Button>
      <Button variant="ghost" size="sm" onclick={() => (disableOpen = true)}>Remove</Button>
    </div>
  {:else if biometrics.status === 'enrolled'}
    <div class="row">
      <Button variant="secondary" size="sm" onclick={() => (enrollOpen = true)}>Replace…</Button>
      <Button variant="ghost" size="sm" onclick={() => (disableOpen = true)}>Turn off</Button>
    </div>
  {:else if biometrics.status === 'not_enrolled'}
    <Button size="sm" onclick={() => (enrollOpen = true)} data-testid="biometric-enable">Enable {label}</Button>
  {/if}

  <p class="field-hint">
    <Info size={14} aria-hidden="true" style="display:inline;vertical-align:-2px" />
    Biometric unlock is specific to this device. It never replaces the master password, new devices need the master password, and it is not
    a recovery option.
  </p>
</div>

<EnrollDialog bind:open={enrollOpen} />

<ConfirmDialog
  bind:open={disableOpen}
  title={`Turn off ${label}?`}
  description="Quick unlock stops working on this device right away. You will use your master password. Other devices are not affected."
  confirmLabel="Turn off"
  danger
  busy={biometrics.busy === 'disabling'}
  onconfirm={disable}
/>

<style>
  .head {
    gap: var(--space-2);
  }
  .status {
    font-size: 0.85rem;
    color: var(--text-muted);
  }
  .tight {
    gap: var(--space-2);
  }
</style>
