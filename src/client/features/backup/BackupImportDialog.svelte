<script lang="ts">
  import FileUp from '@lucide/svelte/icons/file-up'
  import Button from '../../components/ui/Button.svelte'
  import Sheet from '../../components/ui/Sheet.svelte'
  import TextField from '../../components/ui/TextField.svelte'
  import { MAX_BACKUP_FILE_BYTES } from '../../../crypto/backup'
  import { notify } from '../../services/notify'
  import type { RecordData } from '../entries/record'
  import { vault, type SaveFailure } from '../vault/vault.svelte'
  import { MAX_BACKUP_RECORDS, type BackupPayload } from './payload'
  import { planImport, selectForImport, summarize, type ItemStatus, type PlanItem, type SimilarPolicy } from './plan'

  let { open = $bindable() }: { open: boolean } = $props()

  type Step = 'select' | 'opening' | 'preview' | 'importing' | 'done' | 'partial'
  let step = $state<Step>('select')
  let password = $state('')
  let fileName = $state('')
  let failure = $state('')
  let attempted = $state(false)
  let plan = $state.raw<PlanItem[]>([])
  let createdAt = $state('')
  let policy = $state<SimilarPolicy>('keep_both')
  let progress = $state({ done: 0, total: 0 })
  let imported = $state(0)
  let partialReason = $state<SaveFailure | ''>('')
  let fileInput = $state<HTMLInputElement | null>(null)
  // Plaintext records of an opened backup live only in these plain (non-proxied) variables.
  let bytes: Uint8Array | null = null
  let remaining = $state.raw<RecordData[]>([])

  const summary = $derived(summarize(plan))
  const toImport = $derived(selectForImport(plan, policy))
  const STATUS_LABEL: Record<ItemStatus, string> = { new: 'New', identical: 'Already in vault', similar: 'Similar to an existing record', duplicate_in_backup: 'Repeated in this backup' }

  function reset() {
    step = 'select'
    password = ''
    fileName = ''
    failure = ''
    attempted = false
    plan = []
    createdAt = ''
    policy = 'keep_both'
    progress = { done: 0, total: 0 }
    imported = 0
    partialReason = ''
    bytes = null
    remaining = []
    if (fileInput) fileInput.value = ''
  }

  // However the dialog closes (button, Escape, lock), no secret or state survives it.
  $effect(() => {
    if (!open) reset()
  })

  // Lock, logout, account switch or session expiry: drop the decrypted backup and close.
  $effect(() => {
    if (vault.status !== 'unlocked' && (open || plan.length > 0)) {
      reset()
      open = false
    }
  })

  async function pick(event: Event) {
    failure = ''
    bytes = null
    const file = (event.currentTarget as HTMLInputElement).files?.[0]
    fileName = file?.name ?? ''
    if (!file) return
    if (file.size > MAX_BACKUP_FILE_BYTES) {
      failure = 'This file is too large to be a Kitty Manager backup.'
      fileName = ''
      return
    }
    bytes = new Uint8Array(await file.arrayBuffer())
  }

  async function openBackup(event: SubmitEvent) {
    event.preventDefault()
    attempted = true
    failure = ''
    if (step === 'opening') return
    if (!bytes || password === '') return
    step = 'opening'
    const attempt = password
    password = ''
    const result = await vault.openBackupFile(attempt, bytes)
    if (!result.ok) {
      step = 'select'
      if (result.reason === 'locked') open = false
      else if (result.reason === 'wrong_backup_password') failure = 'Incorrect backup password, or the file was modified.'
      else if (result.reason === 'invalid_backup') failure = 'This is not a supported Kitty Manager backup file.'
      else failure = 'The backup could not be opened.'
      return
    }
    showPreview(result.payload)
  }

  function showPreview(payload: BackupPayload) {
    const existing = vault.records.flatMap((r) => (r.data ? [r.data] : []))
    plan = planImport(existing, payload.records)
    createdAt = payload.createdAt
    bytes = null
    step = 'preview'
  }

  const failureText = (reason: SaveFailure): string =>
    reason === 'network' ? 'The connection was lost.' : reason === 'limit' ? 'The vault’s record limit was reached.' : reason === 'readonly' ? 'This vault is read-only.' : reason === 'auth' ? 'A write could not be authorised.' : 'The server refused part of the import.'

  async function run(items: RecordData[]) {
    step = 'importing'
    progress = { done: 0, total: items.length }
    const result = await vault.importRecords(items, (done, total) => (progress = { done, total }))
    if (result.ok) {
      imported += result.imported
      remaining = []
      step = 'done'
      notify.success('Backup restored')
      return
    }
    imported += result.imported
    remaining = result.remaining
    if (result.reason === 'locked') return
    partialReason = result.reason
    step = 'partial'
  }

  const start = () => run(toImport)
  const retry = () => run(remaining)
</script>

<Sheet bind:open title="Restore encrypted backup" locked={step === 'opening' || step === 'importing'} onclose={reset}>
  {#if step === 'select' || step === 'opening'}
    <p>
      Choose a <span class="mono">.kittybackup</span> file and enter its backup password. It is decrypted on this device only; you see a preview before anything is added.
    </p>
    <form class="stack" onsubmit={openBackup} novalidate>
      <div class="field">
        <label class="field-label" for="backup-file">Backup file</label>
        <input id="backup-file" class="input" type="file" accept=".kittybackup,application/octet-stream" onchange={pick} bind:this={fileInput} disabled={step === 'opening'} data-testid="backup-file" />
        {#if attempted && !fileName}<p class="field-error" role="alert">Choose a backup file.</p>{/if}
      </div>
      <TextField label="Backup password" reveal type="password" bind:value={password} error={attempted && password === '' ? 'Enter the backup password.' : ''} disabled={step === 'opening'} autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck={false} name="kitty-restore-password" />
      {#if failure}<p class="field-error" role="alert" data-testid="backup-error">{failure}</p>{/if}
      <div class="sheet-actions">
        <Button variant="secondary" onclick={() => (open = false)} disabled={step === 'opening'}>Cancel</Button>
        <Button type="submit" loading={step === 'opening'}>{#if step !== 'opening'}<FileUp size={18} aria-hidden="true" />{/if} {step === 'opening' ? 'Decrypting…' : 'Open backup'}</Button>
      </div>
    </form>
  {:else if step === 'preview'}
    <div class="stack" data-testid="import-preview">
      <p>
        Backup from <strong>{new Date(createdAt).toLocaleString()}</strong>: {summary.total} record{summary.total === 1 ? '' : 's'}.
      </p>
      <ul class="summary">
        <li><strong>{summary.new}</strong> new</li>
        <li><strong>{summary.similar}</strong> similar to existing records</li>
        <li><strong>{summary.identical + summary.duplicateInBackup}</strong> already present (skipped)</li>
      </ul>
      {#if summary.similar > 0}
        <fieldset class="choices">
          <legend class="field-label">Similar records (same title and username, different content)</legend>
          <label><input type="radio" name="similar" value="keep_both" bind:group={policy} /> Keep both: add the imported copy</label>
          <label><input type="radio" name="similar" value="skip" bind:group={policy} /> Skip them</label>
        </fieldset>
      {/if}
      {#if vault.records.length + toImport.length > MAX_BACKUP_RECORDS}
        <p class="field-error" role="alert">Importing this would exceed the limit of {MAX_BACKUP_RECORDS} records in a vault.</p>
      {/if}
      <p class="field-hint">Nothing existing is overwritten or deleted. Imported records are encrypted with this vault’s own key.</p>
      <ul class="titles" aria-label="Records in this backup">
        {#each plan.slice(0, 200) as item, i (i)}
          <li data-status={item.status}><span>{item.record.title}</span><span class="tag">{STATUS_LABEL[item.status]}</span></li>
        {/each}
        {#if plan.length > 200}<li class="muted">… and {plan.length - 200} more</li>{/if}
      </ul>
      <div class="sheet-actions">
        <Button variant="secondary" onclick={() => (open = false)}>Cancel</Button>
        <Button onclick={start} disabled={toImport.length === 0 || vault.records.length + toImport.length > MAX_BACKUP_RECORDS} data-testid="import-confirm">
          Import {toImport.length} record{toImport.length === 1 ? '' : 's'}
        </Button>
      </div>
    </div>
  {:else if step === 'importing'}
    <div class="stack" role="status" data-testid="import-progress">
      <p>Importing… {progress.done} of {progress.total}</p>
      <progress max={progress.total} value={progress.done} aria-label="Import progress"></progress>
      <p class="field-hint">Keep this screen open. Closing the app will lock the vault and stop the import; records already added stay.</p>
    </div>
  {:else if step === 'done'}
    <div class="stack" data-testid="import-done">
      <p class="notice notice-success" role="status">Restored {imported} record{imported === 1 ? '' : 's'}.</p>
      <div class="sheet-actions"><Button onclick={() => (open = false)}>Done</Button></div>
    </div>
  {:else}
    <div class="stack" data-testid="import-partial">
      <p class="notice notice-warning" role="alert">
        Import stopped after {imported} record{imported === 1 ? '' : 's'}. {partialReason ? failureText(partialReason) : ''} {remaining.length} record{remaining.length === 1 ? ' was' : 's were'} not added.
      </p>
      <p class="field-hint">Records already imported are kept. Retrying adds only the remaining ones and never duplicates what was stored.</p>
      <div class="sheet-actions">
        <Button variant="secondary" onclick={() => (open = false)}>Close</Button>
        <Button onclick={retry}>Retry remaining</Button>
      </div>
    </div>
  {/if}
</Sheet>

<style>
  .summary {
    margin: 0;
    padding-left: 1.2em;
  }
  .choices {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: var(--space-3);
  }
  .titles {
    list-style: none;
    margin: 0;
    padding: 0;
    max-height: 220px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius);
  }
  .titles li {
    display: flex;
    gap: var(--space-3);
    justify-content: space-between;
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border);
    overflow-wrap: anywhere;
  }
  .titles li:last-child {
    border-bottom: 0;
  }
  .tag {
    flex: none;
    color: var(--text-muted);
    font-size: 0.8rem;
  }
  progress {
    width: 100%;
    accent-color: var(--primary);
  }
</style>
