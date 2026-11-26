<script lang="ts">
  import type { Snippet } from 'svelte'
  import LoaderCircle from '@lucide/svelte/icons/loader-circle'
  import Logo from '../layout/Logo.svelte'

  interface Props {
    title: string
    message?: string
    /** Show a spinner (loading states). */
    busy?: boolean
    tone?: 'neutral' | 'danger'
    children?: Snippet
  }

  let { title, message = '', busy = false, tone = 'neutral', children }: Props = $props()
</script>

<section class="status" role={tone === 'danger' ? 'alert' : 'status'} data-testid="status-screen">
  <Logo size={72} />
  <h1>{title}</h1>
  {#if busy}<LoaderCircle class="spin" size={28} aria-hidden="true" />{/if}
  {#if message}<p class={tone === 'danger' ? 'danger' : 'muted'}>{message}</p>{/if}
  {#if children}<div class="actions">{@render children()}</div>{/if}
</section>

<style>
  .status {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--space-4);
    min-height: var(--tg-viewport-height, 100dvh);
    padding: calc(var(--space-5) + var(--safe-top)) var(--space-5) calc(var(--space-5) + var(--safe-bottom));
    text-align: center;
  }

  p {
    max-width: 34ch;
  }

  .danger {
    color: var(--danger);
    font-weight: 500;
  }

  .actions {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    width: min(100%, 320px);
  }
</style>
