<script lang="ts">
  import { DropdownMenu } from 'bits-ui'
  import ArrowLeft from '@lucide/svelte/icons/arrow-left'
  import Copy from '@lucide/svelte/icons/copy'
  import Ellipsis from '@lucide/svelte/icons/ellipsis'
  import ExternalLink from '@lucide/svelte/icons/external-link'
  import Eye from '@lucide/svelte/icons/eye'
  import EyeOff from '@lucide/svelte/icons/eye-off'
  import Info from '@lucide/svelte/icons/info'
  import Pencil from '@lucide/svelte/icons/pencil'
  import Trash from '@lucide/svelte/icons/trash'
  import IconButton from '../../components/ui/IconButton.svelte'
  import ServiceAvatar from '../../components/shared/ServiceAvatar.svelte'
  import { copyText, notify } from '../../services/notify'
  import { openExternal } from '../../services/telegram'
  import type { RecordView } from '../vault/vault.svelte'
  import { displayHost, isOpenable, normalizeUrl } from './url'

  interface Props {
    record: RecordView
    onback: () => void
    onedit: () => void
    ondelete: () => void
  }

  let { record, onback, onedit, ondelete }: Props = $props()

  let showPassword = $state(false)
  let heading = $state<HTMLElement | null>(null)
  const data = $derived(record.data)
  const host = $derived(data ? displayHost(data.url) : null)

  $effect(() => {
    heading?.focus()
  })

  async function copy(value: string, what: string) {
    if (await copyText(value)) notify.success(`${what} copied`)
    else notify.error('Could not copy to the clipboard')
  }

  function open() {
    if (!data) return
    const checked = normalizeUrl(data.url) // re-validate: stored data is never trusted
    if (checked.ok && checked.url !== '') openExternal(checked.url)
    else notify.error('This address cannot be opened')
  }
</script>

<section class="detail" data-testid="record-detail">
  <div class="row bar">
    <IconButton label="Back to vault" onclick={onback}><ArrowLeft size={20} aria-hidden="true" /></IconButton>
    <span class="spacer"></span>
    <IconButton label="Edit record" onclick={onedit}><Pencil size={18} aria-hidden="true" /></IconButton>
    <DropdownMenu.Root>
      <DropdownMenu.Trigger class="btn btn-ghost btn-icon btn-sm" aria-label="More actions">
        <Ellipsis size={20} aria-hidden="true" />
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content class="menu" align="end" sideOffset={6}>
          <DropdownMenu.Item class="menu-item" onSelect={onedit}><Pencil size={16} aria-hidden="true" /> Edit</DropdownMenu.Item>
          <DropdownMenu.Item class="menu-item danger" onSelect={ondelete}><Trash size={16} aria-hidden="true" /> Delete</DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  </div>

  {#if data}
    <div class="title row">
      <ServiceAvatar title={data.title} size={56} />
      <div>
        <h1 tabindex="-1" bind:this={heading}>{data.title}</h1>
        {#if host}<p class="muted">{host}</p>{/if}
      </div>
    </div>

    <div class="card stack fields">
      <div class="item">
        <span class="field-label">Username</span>
        <div class="row">
          <span class="value" data-testid="detail-username">{data.username || '—'}</span>
          {#if data.username}
            <IconButton label="Copy username" onclick={() => copy(data.username, 'Username')}><Copy size={18} aria-hidden="true" /></IconButton>
          {/if}
        </div>
      </div>

      <div class="item">
        <span class="field-label">Password</span>
        <div class="row">
          <span class="value mono" data-testid="detail-password">{data.password === '' ? '—' : showPassword ? data.password : '••••••••••••'}</span>
          {#if data.password}
            <IconButton label={showPassword ? 'Hide password' : 'Show password'} pressed={showPassword} onclick={() => (showPassword = !showPassword)}>
              {#if showPassword}<EyeOff size={18} aria-hidden="true" />{:else}<Eye size={18} aria-hidden="true" />{/if}
            </IconButton>
            <IconButton label="Copy password" onclick={() => copy(data.password, 'Password')}><Copy size={18} aria-hidden="true" /></IconButton>
          {/if}
        </div>
      </div>

      <div class="item">
        <span class="field-label">Website</span>
        <div class="row">
          <span class="value" data-testid="detail-url">{data.url || '—'}</span>
          {#if data.url && isOpenable(data.url)}
            <IconButton label="Open website" onclick={open}><ExternalLink size={18} aria-hidden="true" /></IconButton>
          {/if}
        </div>
      </div>

      {#if data.notes}
        <div class="item">
          <span class="field-label">Notes</span>
          <p class="notes" data-testid="detail-notes">{data.notes}</p>
        </div>
      {/if}
    </div>

    <p class="field-hint">Updated {new Date(record.updatedAt).toLocaleString()}</p>
  {:else}
    <div class="notice notice-danger" role="alert">
      <Info size={18} aria-hidden="true" />
      <p>
        This record could not be {record.problem === 'invalid_record' ? 'read (unsupported format)' : 'decrypted'}. It may have been
        modified or corrupted. You can delete it; its contents are not shown.
      </p>
    </div>
    <button type="button" class="btn btn-danger" onclick={ondelete}><Trash size={18} aria-hidden="true" /> Delete record</button>
  {/if}
</section>

<style>
  .detail {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    width: min(100%, 640px);
    margin: 0 auto;
  }

  .bar {
    gap: var(--space-1);
  }

  h1 {
    overflow-wrap: anywhere;
    outline: none;
  }

  .fields {
    gap: var(--space-4);
  }

  .item {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .value {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .notes {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
</style>
