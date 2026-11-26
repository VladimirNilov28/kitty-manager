<script lang="ts">
  import type { Snippet } from 'svelte'
  import { Tooltip } from 'bits-ui'

  interface Props {
    label: string
    onclick: (event: MouseEvent) => void
    children: Snippet
    pressed?: boolean
    disabled?: boolean
    class?: string
  }

  let { label, onclick, children, pressed, disabled = false, class: klass = '' }: Props = $props()
</script>

<!-- Icon-only button: the accessible name is always present; the tooltip is a hover/focus extra. -->
<Tooltip.Root>
  <Tooltip.Trigger>
    {#snippet child({ props })}
      <button
        {...props}
        type="button"
        class={['btn btn-ghost btn-icon btn-sm', klass]}
        aria-label={label}
        aria-pressed={pressed}
        {disabled}
        {onclick}
      >
        {@render children()}
      </button>
    {/snippet}
  </Tooltip.Trigger>
  <Tooltip.Portal>
    <Tooltip.Content class="tooltip" sideOffset={6}>{label}</Tooltip.Content>
  </Tooltip.Portal>
</Tooltip.Root>
