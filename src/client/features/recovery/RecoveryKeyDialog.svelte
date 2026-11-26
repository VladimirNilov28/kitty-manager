<script lang="ts">
  import Copy from '@lucide/svelte/icons/copy'
  import Download from '@lucide/svelte/icons/download'
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert'
  import Button from '../../components/ui/Button.svelte'
  import Sheet from '../../components/ui/Sheet.svelte'
  import SwitchRow from '../../components/ui/SwitchRow.svelte'
  import TextField from '../../components/ui/TextField.svelte'
  import { saveFile } from '../../services/download'
  import { copyText, notify } from '../../services/notify'
  import { vault } from '../vault/vault.svelte'

  let { open = $bindable() }: { open: boolean } = $props()

  type Step = 'password' | 'show' | 'confirm' | 'done'
  let step = $state<Step>('password')
  let password = $state('')
  let understood = $state(false)
  let recoveryKey = $state('')
  let envelope = $state('')
  let typed = $state('')
  let busy = $state(false)
  let failure = $state('')
  let attempted = $state(false)

  const replacing = $derived(vault.meta?.recoveryEnvelope != null)
  const normalize = (text: string) => text.toUpperCase().replace(/[^A-Z0-9]/g, '')
  const lines = $derived(recoveryKey === '' ? [] : [recoveryKey.split('-').slice(0, 5).join('-'), recoveryKey.split('-').slice(5, 10).join('-'), recoveryKey.split('-').slice(10).join('-')])

  /** Drops every secret held by this dialog. Nothing was stored unless the final step succeeded. */
  function reset() {
    step = 'password'
    password = ''
    understood = false
    recoveryKey = ''
    envelope = ''
    typed = ''
    busy = false
    failure = ''
    attempted = false
  }

  // However the dialog closes (button, Escape, lock), no secret or state survives it.
  $effect(() => {
    if (!open) reset()
  })

  // Locking, logout, account switch or session expiry while the dialog is open: wipe and close.
  $effect(() => {
    if (vault.status !== 'unlocked' && (open || recoveryKey !== '')) {
      reset()
      open = false
    }
  })

  async function generate(event: SubmitEvent) {
    event.preventDefault()
    attempted = true
    failure = ''
    if (busy || password === '' || !understood) return
    busy = true
    const attempt = password
    password = ''
    const result = await vault.prepareRecovery(attempt)
    busy = false
    if (result.ok) {
      recoveryKey = result.recoveryKey
      envelope = result.envelope
      step = 'show'
      return
    }
    if (result.reason === 'wrong_password') failure = 'Incorrect master password.'
    else if (result.reason === 'readonly') failure = 'This vault is read-only, so a recovery key cannot be set up.'
    else if (result.reason === 'locked') open = false
    else failure = 'The recovery key could not be created. Nothing was changed.'
  }

  async function copy() {
    if (await copyText(recoveryKey)) notify.success('Recovery key copied. Paste it somewhere safe, then clear your clipboard.')
    else notify.error('Could not copy. Write the key down instead.')
  }

  function download() {
    saveFile(
      `Kitty Manager recovery key\n\n${recoveryKey}\n\nKeep this file offline and private. Anyone with this key and your encrypted vault data can open your vault.\n`,
      'kitty-recovery-key.txt',
      'text/plain',
    )
  }

  async function save(event: SubmitEvent) {
    event.preventDefault()
    failure = ''
    if (busy) return
    if (normalize(typed) !== normalize(recoveryKey)) {
      failure = 'That does not match the key shown. Check it against your saved copy.'
      return
    }
    busy = true
    const result = await vault.saveRecovery(envelope)
    busy = false
    if (result.ok) {
      recoveryKey = ''
      envelope = ''
      typed = ''
      step = 'done'
      notify.success('Recovery key is set up')
      return
    }
    if (result.reason === 'locked') open = false
    else if (result.reason === 'conflict') failure = 'The recovery setting was changed on another device. Close this and start again; nothing was replaced.'
    else if (result.reason === 'network') failure = 'Cannot reach the server. The recovery key is not active yet; try again.'
    else if (result.reason === 'auth') failure = 'The change could not be authorised. Lock and unlock the vault, then start again.'
    else failure = 'The recovery key could not be saved. It is not active yet.'
  }
</script>

<Sheet bind:open title={replacing ? 'Replace recovery key' : 'Set up recovery key'} locked={busy || step === 'show' || step === 'confirm'} onclose={reset}>
  {#if step === 'password'}
    <div class="notice" role="note">
      <TriangleAlert size={18} aria-hidden="true" />
      <div class="stack tight">
        <p>A recovery key opens your vault if you forget the master password. Keep it somewhere safe <strong>outside Telegram</strong>.</p>
        <p>Anyone who has this key and a copy of your encrypted vault data can open your vault. If you lose both the master password and the recovery key, nobody can recover your data.</p>
        {#if replacing}
          <p>
            The current recovery key stops working with the server’s copy. Copies of the old key and an old downloaded envelope cannot be taken back,
            and changing the recovery key does not change the vault key itself.
          </p>
        {/if}
      </div>
    </div>
    <form class="stack" onsubmit={generate} novalidate>
      <TextField label="Master password" reveal type="password" bind:value={password} error={attempted && password === '' ? 'Enter your master password.' : ''} autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck={false} name="kitty-recovery-password" />
      <SwitchRow label="I understand" description="Recovery needs this key; nobody else can restore it." checked={understood} onchange={(value) => (understood = value)} />
      {#if attempted && !understood}<p class="field-error" role="alert">Confirm that you understand to continue.</p>{/if}
      {#if failure}<p class="field-error" role="alert">{failure}</p>{/if}
      <div class="sheet-actions">
        <Button variant="secondary" onclick={() => (open = false)} disabled={busy}>Cancel</Button>
        <Button type="submit" loading={busy}>{busy ? 'Checking…' : 'Create recovery key'}</Button>
      </div>
    </form>
  {:else if step === 'show'}
    <p>This is your recovery key. It is shown only now and is not stored in the app.</p>
    <div class="key mono" data-testid="recovery-key" aria-label="Recovery key">
      {#each lines as line (line)}<span>{line}</span>{/each}
    </div>
    <div class="row">
      <Button variant="secondary" size="sm" onclick={copy}><Copy size={16} aria-hidden="true" /> Copy</Button>
      <Button variant="secondary" size="sm" onclick={download}><Download size={16} aria-hidden="true" /> Download</Button>
    </div>
    <p class="field-hint">Save it in a password-independent place such as a printed copy or an offline note. Do not send it through Telegram. Nothing is copied automatically; clipboard contents stay until you replace them.</p>
    <div class="sheet-actions">
      <Button variant="secondary" onclick={() => (open = false)}>Cancel setup</Button>
      <Button onclick={() => (step = 'confirm')} data-testid="recovery-saved">I saved it</Button>
    </div>
  {:else if step === 'confirm'}
    <form class="stack" onsubmit={save} novalidate>
      <p>Type the recovery key again from your saved copy. Only then is it activated on the server.</p>
      <TextField label="Recovery key" bind:value={typed} autocomplete="off" autocapitalize="characters" autocorrect="off" spellcheck={false} name="kitty-recovery-confirm" class="mono" />
      {#if failure}<p class="field-error" role="alert">{failure}</p>{/if}
      <div class="sheet-actions">
        <Button variant="secondary" onclick={() => { failure = ''; typed = ''; step = 'show' }} disabled={busy}>Back</Button>
        <Button type="submit" loading={busy} disabled={typed === ''}>{busy ? 'Saving…' : 'Activate recovery key'}</Button>
      </div>
    </form>
  {:else}
    <p data-testid="recovery-done">Your recovery key is active. You can use it on the lock screen if you forget your master password.</p>
    <div class="sheet-actions"><Button onclick={() => (open = false)}>Done</Button></div>
  {/if}
</Sheet>

<style>
  .key {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: var(--space-3);
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    font-size: 0.95rem;
    letter-spacing: 0.03em;
    user-select: all;
    overflow-wrap: anywhere;
  }
  .tight {
    gap: var(--space-2);
  }
</style>
