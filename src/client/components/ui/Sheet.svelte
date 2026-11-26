<script lang="ts">
  import type { Snippet } from 'svelte'
  import { Dialog } from 'bits-ui'
  import X from '@lucide/svelte/icons/x'

  interface Props {
    open: boolean
    title: string
    description?: string
    children: Snippet
    /** Block Escape / outside click (e.g. while saving or when there are unsaved changes). */
    locked?: boolean
    onclose?: () => void
  }

  let { open = $bindable(), title, description = '', children, locked = false, onclose }: Props = $props()
</script>

<!-- Modal sheet on mobile (bottom), centered dialog on desktop. Focus trap, Escape, scroll lock
     and aria wiring come from Bits UI's Dialog. -->
<Dialog.Root
  bind:open
  onOpenChange={(value) => {
    if (!value) onclose?.()
  }}
>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay" />
    <Dialog.Content
      class="sheet"
      interactOutsideBehavior={locked ? 'ignore' : 'close'}
      escapeKeydownBehavior={locked ? 'ignore' : 'close'}
    >
      <div class="row">
        <Dialog.Title class="sheet-title">{title}</Dialog.Title>
        <span class="spacer"></span>
        <Dialog.Close class="btn btn-ghost btn-icon btn-sm" aria-label="Close" disabled={locked}>
          <X size={18} aria-hidden="true" />
        </Dialog.Close>
      </div>
      {#if description}
        <Dialog.Description class="muted">{description}</Dialog.Description>
      {:else}
        <Dialog.Description class="sr-only">{title}</Dialog.Description>
      {/if}
      <div class="sheet-body">
        {@render children()}
      </div>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
