<script lang="ts">
  import { Checkbox } from 'bits-ui'
  import Check from '@lucide/svelte/icons/check'
  import ShieldCheck from '@lucide/svelte/icons/shield-check'
  import Info from '@lucide/svelte/icons/info'
  import Logo from '../../components/layout/Logo.svelte'
  import Button from '../../components/ui/Button.svelte'
  import StrengthMeter from '../../components/ui/StrengthMeter.svelte'
  import TextField from '../../components/ui/TextField.svelte'
  import { haptic } from '../../services/telegram'
  import { MIN_MASTER_PASSWORD_LENGTH } from '../auth/strength'
  import { vault } from './vault.svelte'

  let password = $state('')
  let confirm = $state('')
  let understood = $state(false)
  let busy = $state(false)
  let submitted = $state(false)
  let failure = $state('')

  const tooShort = $derived([...password].length < MIN_MASTER_PASSWORD_LENGTH)
  const mismatch = $derived(confirm !== password)
  const passwordError = $derived(submitted && tooShort ? 'Use at least ' + MIN_MASTER_PASSWORD_LENGTH + ' characters.' : '')
  const confirmError = $derived(submitted && mismatch ? 'The passwords do not match.' : '')

  async function submit(event: SubmitEvent) {
    event.preventDefault()
    submitted = true
    failure = ''
    if (tooShort || mismatch || !understood || busy) return
    busy = true
    const result = await vault.create(password)
    busy = false
    if (result.ok) {
      password = ''
      confirm = ''
      haptic.notify('success')
      return
    }
    haptic.notify('error')
    if (result.reason === 'network') failure = 'Cannot reach the server. Nothing was saved; try again.'
    else if (result.reason === 'server') failure = 'The vault could not be created. Please try again.'
    // 'exists' / 'locked': the store already switched screens.
  }
</script>

<section class="onboarding" data-testid="onboarding">
  <div class="hero">
    <Logo size={72} />
    <h1>Create your vault</h1>
    <p class="muted">
      Your passwords are encrypted on this device with a key derived from your master password. The server only ever stores
      encrypted data.
    </p>
  </div>

  <form class="card stack" onsubmit={submit} novalidate>
    <TextField
      label="Master password"
      reveal
      type="password"
      bind:value={password}
      error={passwordError}
      autocomplete="new-password"
      autocapitalize="off"
      autocorrect="off"
      spellcheck={false}
      enterkeyhint="next"
      name="kitty-master-password"
    />
    <StrengthMeter {password} />
    <TextField
      label="Confirm master password"
      reveal
      type="password"
      bind:value={confirm}
      error={confirmError}
      autocomplete="new-password"
      autocapitalize="off"
      autocorrect="off"
      spellcheck={false}
      enterkeyhint="done"
      name="kitty-master-password-confirm"
    />

    <div class="notice notice-warning" role="note">
      <Info size={18} aria-hidden="true" />
      <p>
        <strong>There is no password recovery.</strong> If you forget your master password, your vault cannot be opened — not by you and not by us.
        Choose something long that you can remember and keep it safe.
      </p>
    </div>

    <div class="row">
      <Checkbox.Root class="check" bind:checked={understood} aria-labelledby="understood-label">
        {#snippet children({ checked })}
          {#if checked}<Check size={16} aria-hidden="true" />{/if}
        {/snippet}
      </Checkbox.Root>
      <span id="understood-label">I understand that a forgotten master password cannot be recovered.</span>
    </div>
    {#if submitted && !understood}<p class="field-error" role="alert">Please confirm to continue.</p>{/if}

    {#if failure}<p class="field-error" role="alert">{failure}</p>{/if}

    <Button type="submit" block loading={busy}>
      {#if !busy}<ShieldCheck size={18} aria-hidden="true" />{/if}
      {busy ? 'Creating vault…' : 'Create vault'}
    </Button>
  </form>
</section>

<style>
  .onboarding {
    display: flex;
    flex-direction: column;
    gap: var(--space-5);
    width: min(100%, 460px);
    margin: 0 auto;
    padding: calc(var(--space-5) + var(--safe-top)) var(--space-4) calc(var(--space-5) + var(--safe-bottom));
  }

  .hero {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--space-3);
    text-align: center;
  }

  :global(.check) {
    display: inline-flex;
    flex: none;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border: 2px solid var(--input-border);
    border-radius: 6px;
    background: var(--surface);
    color: var(--on-primary);
  }

  :global(.check[data-state='checked']) {
    background: var(--primary);
    border-color: var(--accent-strong);
  }
</style>
