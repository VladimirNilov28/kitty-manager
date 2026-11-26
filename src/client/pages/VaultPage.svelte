<script lang="ts">
  import { tick } from 'svelte'
  import Plus from '@lucide/svelte/icons/plus'
  import Search from '@lucide/svelte/icons/search'
  import ChevronRight from '@lucide/svelte/icons/chevron-right'
  import Info from '@lucide/svelte/icons/info'
  import RefreshCw from '@lucide/svelte/icons/refresh-cw'
  import ServiceAvatar from '../components/shared/ServiceAvatar.svelte'
  import Button from '../components/ui/Button.svelte'
  import ConfirmDialog from '../components/ui/ConfirmDialog.svelte'
  import Skeleton from '../components/ui/Skeleton.svelte'
  import Logo from '../components/layout/Logo.svelte'
  import ConflictDialog from '../features/entries/ConflictDialog.svelte'
  import RecordDetail from '../features/entries/RecordDetail.svelte'
  import RecordEditor from '../features/entries/RecordEditor.svelte'
  import { emptyRecord, type RecordData } from '../features/entries/record'
  import { filterAndSort } from '../features/entries/search'
  import { vault, type RecordView, type SaveFailure } from '../features/vault/vault.svelte'
  import { notify } from '../services/notify'
  import { haptic, useBackButton } from '../services/telegram'

  type View = { kind: 'list' } | { kind: 'detail'; id: string } | { kind: 'edit'; id: string | null }

  let view = $state<View>({ kind: 'list' })
  let query = $state('')
  let saving = $state(false)
  let editorDirty = $state(false)
  let discardOpen = $state(false)
  let deleteOpen = $state(false)
  let deleting = $state(false)

  interface Conflict {
    kind: 'edit' | 'delete'
    id: string
    mine: RecordData | null
    latest: RecordView | null
  }
  // raw: its records are handed to the crypto worker (postMessage cannot clone reactive proxies)
  let conflict = $state.raw<Conflict | null>(null)
  let conflictOpen = $state(false)
  let resolving = $state(false)

  const visible = $derived(filterAndSort(vault.records, query))
  const openId = $derived(view.kind === 'detail' ? view.id : view.kind === 'edit' ? view.id : null)
  const current = $derived(openId ? vault.records.find((r) => r.id === openId) : undefined)

  // If the open record disappears (deleted elsewhere), fall back to the list.
  $effect(() => {
    if (openId && vault.recordsStatus === 'ready' && !current && !saving && !conflictOpen) {
      view = { kind: 'list' }
    }
  })

  // Telegram's native back button mirrors the in-app back navigation.
  $effect(() => {
    if (view.kind === 'list') return
    return useBackButton(goBack)
  })

  async function go(next: View) {
    view = next
    await tick()
    const main = document.getElementById('main')
    main?.scrollTo({ top: 0 })
    if (next.kind === 'list') main?.focus()
  }

  function goBack() {
    if (view.kind === 'edit') requestCancelEdit()
    else void go({ kind: 'list' })
  }

  function requestCancelEdit() {
    if (editorDirty) discardOpen = true
    else void leaveEditor()
  }

  async function leaveEditor() {
    editorDirty = false
    discardOpen = false
    await go(view.kind === 'edit' && view.id ? { kind: 'detail', id: view.id } : { kind: 'list' })
  }

  function failure(reason: SaveFailure) {
    if (reason === 'locked') return
    if (reason === 'network') notify.error('No connection. Your changes are still here; try again.')
    else if (reason === 'limit') notify.error('Vault storage limit reached.')
    else if (reason === 'readonly') notify.error('This vault is read-only: its write key could not be verified.')
    else if (reason === 'auth') notify.error('The change could not be authorised. Lock and unlock the vault, then try again.')
    else notify.error('Could not save. Please try again.')
  }

  async function save(data: RecordData) {
    const editingId = view.kind === 'edit' ? view.id : null
    saving = true
    const result = editingId
      ? await vault.saveEdit(editingId, data, vault.records.find((r) => r.id === editingId)?.revision ?? 0)
      : await vault.saveNew(data)
    saving = false
    if (result.ok) {
      editorDirty = false
      notify.success('Saved')
      await go({ kind: 'detail', id: result.record.id })
    } else if (result.reason === 'conflict' && editingId) {
      conflict = { kind: 'edit', id: editingId, mine: data, latest: result.latest }
      conflictOpen = true
      haptic.notify('warning')
    } else if (result.reason !== 'conflict') {
      failure(result.reason)
    }
  }

  async function confirmDelete() {
    if (!current) return
    deleting = true
    const result = await vault.remove(current.id, current.revision)
    deleting = false
    deleteOpen = false
    if (result.ok) {
      notify.success('Record deleted')
      await go({ kind: 'list' })
    } else if (result.reason === 'conflict') {
      conflict = { kind: 'delete', id: current.id, mine: null, latest: result.latest }
      conflictOpen = true
      haptic.notify('warning')
    } else {
      failure(result.reason)
    }
  }

  async function keepLatest() {
    if (!conflict) return
    vault.adoptLatest(conflict.id, conflict.latest)
    const latest = conflict.latest
    const id = conflict.id
    conflictOpen = false
    conflict = null
    editorDirty = false
    await go(latest ? { kind: 'detail', id } : { kind: 'list' })
  }

  async function overwrite() {
    if (!conflict?.latest || !conflict.mine) return
    resolving = true
    const result = await vault.saveEdit(conflict.id, conflict.mine, conflict.latest.revision)
    resolving = false
    if (result.ok) {
      conflictOpen = false
      conflict = null
      editorDirty = false
      notify.success('Saved')
      await go({ kind: 'detail', id: result.record.id })
    } else if (result.reason === 'conflict') {
      conflict = { ...conflict, latest: result.latest } // changed again meanwhile: show the newest
    } else failure(result.reason)
  }

  async function saveAsNew() {
    if (!conflict?.mine) return
    resolving = true
    const result = await vault.saveNew(conflict.mine)
    resolving = false
    if (result.ok) {
      conflictOpen = false
      conflict = null
      editorDirty = false
      notify.success('Saved as a new record')
      await go({ kind: 'detail', id: result.record.id })
    } else if (result.reason !== 'conflict') failure(result.reason)
  }

  async function forceDelete() {
    if (!conflict?.latest) return
    resolving = true
    const result = await vault.remove(conflict.id, conflict.latest.revision)
    resolving = false
    if (result.ok) {
      conflictOpen = false
      conflict = null
      notify.success('Record deleted')
      await go({ kind: 'list' })
    } else if (result.reason === 'conflict') conflict = { ...conflict, latest: result.latest }
    else failure(result.reason)
  }
</script>

{#if view.kind === 'detail' && current}
  <RecordDetail record={current} onback={() => go({ kind: 'list' })} onedit={() => go({ kind: 'edit', id: current.id })} ondelete={() => (deleteOpen = true)} />
{:else if view.kind === 'edit'}
  {#key view.id ?? 'new'}
    <RecordEditor
      mode={view.id ? 'edit' : 'create'}
      initial={current?.data ?? emptyRecord()}
      {saving}
      ondirty={(dirty) => (editorDirty = dirty)}
      onsubmit={save}
      oncancel={requestCancelEdit}
    />
  {/key}
{:else}
  <section class="list" data-testid="vault-list">
    <div class="row head">
      <h1>Vault</h1>
      <span class="spacer"></span>
      <Button size="sm" onclick={() => go({ kind: 'edit', id: null })} aria-label="Add record">
        <Plus size={18} aria-hidden="true" /> Add
      </Button>
    </div>

    <div class="search">
      <label class="sr-only" for="vault-search">Search your vault</label>
      <Search size={18} aria-hidden="true" class="search-icon" />
      <input
        id="vault-search"
        class="input"
        type="search"
        placeholder="Search records"
        bind:value={query}
        autocomplete="off"
        autocapitalize="off"
        autocorrect="off"
        spellcheck="false"
        enterkeyhint="search"
      />
    </div>

    {#if vault.recordsStatus === 'loading' && vault.records.length === 0}
      <ul class="items" aria-busy="true" aria-label="Loading records" data-testid="records-loading">
        {#each [0, 1, 2, 3, 4] as n (n)}
          <li class="item skeleton-row">
            <Skeleton width="44px" height="44px" />
            <div class="grow"><Skeleton width="55%" height="14px" /><Skeleton width="35%" height="12px" class="gap" /></div>
          </li>
        {/each}
      </ul>
    {:else if vault.recordsStatus === 'error'}
      <div class="notice notice-danger" role="alert">
        <Info size={18} aria-hidden="true" />
        <div class="stack">
          <p>Your records could not be loaded.</p>
          <Button variant="secondary" size="sm" onclick={() => vault.loadRecords()}><RefreshCw size={16} aria-hidden="true" /> Try again</Button>
        </div>
      </div>
    {:else if vault.records.length === 0}
      <div class="empty" data-testid="empty-vault">
        <Logo size={72} />
        <h2>Your vault is empty</h2>
        <p class="muted">Add your first record. Everything is encrypted on this device before it is saved.</p>
        <Button onclick={() => go({ kind: 'edit', id: null })}><Plus size={18} aria-hidden="true" /> Add record</Button>
      </div>
    {:else if visible.length === 0}
      <p class="muted empty" data-testid="no-matches">No records match “{query}”.</p>
    {:else}
      {#if vault.records.some((r) => r.problem)}
        <div class="notice notice-warning" role="alert" data-testid="decrypt-warning">
          <Info size={18} aria-hidden="true" />
          <p>Some records could not be decrypted. They may be corrupted or were changed by something other than Kitty Manager.</p>
        </div>
      {/if}
      <ul class="items" data-testid="records">
        {#each visible as record (record.id)}
          <li>
            <button type="button" class="item" onclick={() => go({ kind: 'detail', id: record.id })} data-testid="record-item">
              {#if record.data}
                <ServiceAvatar title={record.data.title} />
                <span class="text">
                  <span class="title">{record.data.title}</span>
                  <span class="sub muted">{record.data.username || 'No username'}</span>
                </span>
              {:else}
                <ServiceAvatar title="?" />
                <span class="text">
                  <span class="title">Can’t decrypt this record</span>
                  <span class="sub muted">Open for options</span>
                </span>
              {/if}
              <ChevronRight size={18} aria-hidden="true" class="muted" />
            </button>
          </li>
        {/each}
      </ul>
    {/if}
  </section>
{/if}

<ConfirmDialog
  bind:open={discardOpen}
  title="Discard changes?"
  description="Your unsaved changes to this record will be lost."
  confirmLabel="Discard"
  danger
  onconfirm={leaveEditor}
/>

<ConfirmDialog
  bind:open={deleteOpen}
  title="Delete this record?"
  description="It will be permanently removed from your vault. This cannot be undone."
  confirmLabel="Delete"
  danger
  busy={deleting}
  onconfirm={confirmDelete}
/>

{#if conflict}
  <ConflictDialog
    bind:open={conflictOpen}
    kind={conflict.kind}
    mine={conflict.mine}
    latest={conflict.latest}
    busy={resolving}
    onkeeplatest={keepLatest}
    onoverwrite={overwrite}
    onsavenew={saveAsNew}
    onforcedelete={forceDelete}
  />
{/if}

<style>
  .list {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    width: min(100%, 640px);
    margin: 0 auto;
  }

  .search {
    position: relative;
  }

  .search :global(.search-icon) {
    position: absolute;
    left: 14px;
    top: 50%;
    transform: translateY(-50%);
    color: var(--text-muted);
    pointer-events: none;
  }

  .search .input {
    padding-left: 42px;
  }

  .items {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .item {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    width: 100%;
    min-height: 64px;
    padding: var(--space-3) var(--space-4);
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    text-align: left;
  }

  button.item:active {
    background: var(--surface-2);
  }

  .skeleton-row {
    cursor: default;
  }

  .grow {
    flex: 1;
  }

  .grow :global(.gap) {
    margin-top: 8px;
  }

  .text {
    display: flex;
    flex: 1;
    flex-direction: column;
    min-width: 0;
  }

  .title {
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .sub {
    font-size: 0.875rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--space-3);
    padding: var(--space-6) var(--space-4);
    text-align: center;
  }
</style>
