<script lang="ts">
  import Download from '@lucide/svelte/icons/download'
  import ShieldCheck from '@lucide/svelte/icons/shield-check'
  import Button from '../../components/ui/Button.svelte'
  import Sheet from '../../components/ui/Sheet.svelte'
  import StrengthMeter from '../../components/ui/StrengthMeter.svelte'
  import TextField from '../../components/ui/TextField.svelte'
  import { saveFile } from '../../services/download'
  import { MIN_MASTER_PASSWORD_LENGTH } from '../auth/strength'
  import { vault } from '../vault/vault.svelte'
  import { backupFilename } from './payload'

  let { open = $bindable() }: { open: boolean } = $props()

  type Step = 'form' | 'working' | 'done'
  let step = $state<Step>('form')
  let stage = $state<'encrypting' | 'verifying'>('encrypting')
  let password = $state('')
  let confirm = $state('')
  let submitted = $state(false)
  let failure = $state('')
  let count = $state(0)
  let file: Uint8Array<ArrayBuffer> | null = null

  const passwordError = $derived(submitted && [...password].length < MIN_MASTER_PASSWORD_LENGTH ? `Use at least ${MIN_MASTER_PASSWORD_LENGTH} characters.` : '')
  const confirmError = $derived(submitted && confirm !== password ? 'The passwords do not match.' : '')

  function reset() {
    step = 'form'
    password = ''
    confirm = ''
    submitted = false
    failure = ''
    count = 0
    file = null
  }

  // However the dialog closes (button, Escape, lock), no secret or state survives it.
  $effect(() => {
    if (!open) reset()
  })

  $effect(() => {
    if (vault.status !== 'unlocked' && (open || file !== null)) {
      reset()
      open = false
    }
  })

  async function create(event: SubmitEvent) {
    event.preventDefault()
    submitted = true
    failure = ''
    if (step === 'working' || [...password].length < MIN_MASTER_PASSWORD_LENGTH || confirm !== password) return
    step = 'working'
    const attempt = password
    password = confirm = ''
    const result = await vault.createBackup(attempt, (s) => (stage = s))
    if (result.ok) {
      file = result.file
      count = result.count
      step = 'done'
      return
    }
    step = 'form'
    submitted = false
    if (result.reason === 'locked') open = false
    else if (result.reason === 'incomplete') failure = 'Some records are not loaded or could not be read. Open the vault list, wait for it to finish loading, and try again.'
    else failure = 'The backup could not be created. Nothing was saved.'
  }

  const download = () => file && saveFile(file, backupFilename())
</script>

<Sheet bind:open title="Create encrypted backup" locked={step === 'working'} onclose={reset}>
  {#if step === 'done'}
    <p class="notice notice-success" role="status" data-testid="backup-created">
      <ShieldCheck size={18} aria-hidden="true" />
      Backup created and verified: it was opened again with your password and matches {count} record{count === 1 ? '' : 's'}.
    </p>
    <div class="stack">
      <Button block onclick={download} data-testid="backup-download"><Download size={18} aria-hidden="true" /> Download backup file</Button>
      <p class="field-hint">
        Store the file <strong>and</strong> its password somewhere safe, outside this app and outside Telegram. You can restore it even if Kitty Manager is
        installed on a completely new server. If the download does not start in your Telegram app, open Kitty Manager in a browser or another Telegram
        client to save it.
      </p>
      <div class="sheet-actions"><Button onclick={() => (open = false)}>Done</Button></div>
    </div>
  {:else}
    <p>
      Your backup is encrypted on this device with its own password, separate from your master password. Keep the file and its password somewhere
      safe. You can restore it even if Kitty Manager is installed on a completely new server.
    </p>
    <form class="stack" onsubmit={create} novalidate>
      <TextField label="Backup password" reveal type="password" bind:value={password} error={passwordError} disabled={step === 'working'} autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck={false} name="kitty-backup-password" />
      <StrengthMeter {password} />
      <TextField label="Confirm backup password" reveal type="password" bind:value={confirm} error={confirmError} disabled={step === 'working'} autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck={false} name="kitty-backup-password-confirm" />
      <p class="field-hint">There is no way to recover a forgotten backup password. The file’s size and creation structure are visible; its contents are not.</p>
      {#if failure}<p class="field-error" role="alert">{failure}</p>{/if}
      <div class="sheet-actions">
        <Button variant="secondary" onclick={() => (open = false)} disabled={step === 'working'}>Cancel</Button>
        <Button type="submit" loading={step === 'working'}>{step === 'working' ? (stage === 'encrypting' ? 'Encrypting…' : 'Verifying…') : 'Create backup'}</Button>
      </div>
    </form>
  {/if}
</Sheet>
