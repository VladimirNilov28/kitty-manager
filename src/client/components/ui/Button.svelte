<script lang="ts">
  import type { Snippet } from 'svelte'
  import type { HTMLButtonAttributes } from 'svelte/elements'
  import LoaderCircle from '@lucide/svelte/icons/loader-circle'

  interface Props extends HTMLButtonAttributes {
    variant?: 'primary' | 'secondary' | 'ghost' | 'danger'
    size?: 'md' | 'sm'
    block?: boolean
    /** Square icon-only button; give it an aria-label. */
    icon?: boolean
    loading?: boolean
    children?: Snippet
  }

  let {
    variant = 'primary',
    size = 'md',
    block = false,
    icon = false,
    loading = false,
    children,
    class: klass = '',
    disabled,
    type = 'button',
    ...rest
  }: Props = $props()
</script>

<button
  {type}
  class={['btn', `btn-${variant}`, size === 'sm' && 'btn-sm', block && 'btn-block', icon && 'btn-icon', klass]}
  disabled={disabled || loading}
  aria-busy={loading || undefined}
  {...rest}
>
  {#if loading}<LoaderCircle class="spin" size={18} aria-hidden="true" />{/if}
  {@render children?.()}
</button>
