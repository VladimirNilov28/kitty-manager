<script lang="ts">
  import type { Snippet } from 'svelte'
  import { AlertDialog } from 'bits-ui'
  import Button from './Button.svelte'

  interface Props {
    open: boolean
    title: string
    description: string
    confirmLabel: string
    cancelLabel?: string
    danger?: boolean
    busy?: boolean
    onconfirm: () => void
    children?: Snippet
  }

  let { open = $bindable(), title, description, confirmLabel, cancelLabel = 'Cancel', danger = false, busy = false, onconfirm, children }: Props = $props()
</script>

<!-- Confirmation dialogs use AlertDialog: it traps focus, focuses Cancel first and does not
     close on outside click, which suits destructive actions. -->
<AlertDialog.Root bind:open>
  <AlertDialog.Portal>
    <AlertDialog.Overlay class="overlay" />
    <AlertDialog.Content class="dialog-center">
      <AlertDialog.Title class="sheet-title">{title}</AlertDialog.Title>
      <AlertDialog.Description class="muted" style="margin-top: 8px">{description}</AlertDialog.Description>
      {#if children}<div class="sheet-body">{@render children()}</div>{/if}
      <div class="sheet-actions" style="margin-top: 20px">
        <AlertDialog.Cancel class="btn btn-secondary" disabled={busy}>{cancelLabel}</AlertDialog.Cancel>
        <Button variant={danger ? 'danger' : 'primary'} loading={busy} onclick={onconfirm}>{confirmLabel}</Button>
      </div>
    </AlertDialog.Content>
  </AlertDialog.Portal>
</AlertDialog.Root>
