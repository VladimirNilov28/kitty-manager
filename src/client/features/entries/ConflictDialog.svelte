<script lang="ts">
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert'
  import Button from '../../components/ui/Button.svelte'
  import Sheet from '../../components/ui/Sheet.svelte'
  import type { RecordView } from '../vault/vault.svelte'
  import type { RecordData } from './record'

  interface Props {
    open: boolean
    /** 'edit': my unsaved changes collided; 'delete': the record changed while I tried to delete it. */
    kind: 'edit' | 'delete'
    mine: RecordData | null
    /** The server's current version; null when the record was deleted elsewhere. */
    latest: RecordView | null
    busy: boolean
    onkeeplatest: () => void
    onoverwrite: () => void
    onsavenew: () => void
    onforcedelete: () => void
  }

  let { open = $bindable(), kind, mine, latest, busy, onkeeplatest, onoverwrite, onsavenew, onforcedelete }: Props = $props()

  const LABELS = { title: 'Title', username: 'Username', password: 'Password', url: 'Website', notes: 'Notes' } as const
  type Field = keyof typeof LABELS

  const differing = $derived.by(() => {
    if (!mine || !latest?.data) return []
    const theirs = latest.data
    return (Object.keys(LABELS) as Field[]).filter((field) => mine[field] !== theirs[field])
  })

  // Passwords stay masked in the comparison; the user sees THAT it differs, not the value.
  const show = (field: Field, value: string) => (field === 'password' ? (value ? '••••••••' : '—') : value || '—')
</script>

<Sheet
  bind:open
  locked={busy}
  title={latest === null ? 'Record deleted elsewhere' : 'This record changed elsewhere'}
  description={kind === 'delete'
    ? 'Another device modified this record before it could be deleted. Nothing has been deleted yet.'
    : 'Another device saved a newer version. Nothing has been overwritten yet.'}
>
  <div class="notice notice-warning" role="note">
    <TriangleAlert size={18} aria-hidden="true" />
    <p>Choose which version to keep. Your master password and keys are not involved; this is about the record's contents.</p>
  </div>

  {#if latest === null}
    <p>The record no longer exists on the server (it was deleted on another device).</p>
    <div class="sheet-actions">
      <Button variant="secondary" onclick={onkeeplatest} disabled={busy}>Discard my changes</Button>
      {#if kind === 'edit'}<Button onclick={onsavenew} loading={busy}>Save as new record</Button>{/if}
    </div>
  {:else if kind === 'edit'}
    {#if differing.length === 0}
      <p class="muted">The newer version has the same contents as yours.</p>
    {:else}
      <div class="stack diff" data-testid="conflict-diff">
        {#each differing as field (field)}
          <div class="card">
            <span class="field-label">{LABELS[field]}</span>
            <div class="cols">
              <div>
                <span class="field-hint">Yours</span>
                <p class="val">{show(field, mine?.[field] ?? '')}</p>
              </div>
              <div>
                <span class="field-hint">Latest</span>
                <p class="val">{show(field, latest.data?.[field] ?? '')}</p>
              </div>
            </div>
          </div>
        {/each}
      </div>
    {/if}
    <div class="sheet-actions">
      <Button variant="secondary" onclick={onkeeplatest} disabled={busy}>Keep latest</Button>
      <Button variant="danger" onclick={onoverwrite} loading={busy}>Overwrite with mine</Button>
    </div>
  {:else}
    <p>The latest version{latest.data ? ` is titled “${latest.data.title}”` : ' could not be read'}. Deleting now removes that newer version.</p>
    <div class="sheet-actions">
      <Button variant="secondary" onclick={onkeeplatest} disabled={busy}>Keep record</Button>
      <Button variant="danger" onclick={onforcedelete} loading={busy}>Delete anyway</Button>
    </div>
  {/if}
</Sheet>

<style>
  .cols {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: var(--space-3);
    margin-top: var(--space-2);
  }

  .val {
    overflow-wrap: anywhere;
    white-space: pre-wrap;
  }
</style>
