<script lang="ts">
  import type { Snippet } from 'svelte'
  import KeyRound from '@lucide/svelte/icons/key-round'
  import Dices from '@lucide/svelte/icons/dices'
  import Settings from '@lucide/svelte/icons/settings'
  import Lock from '@lucide/svelte/icons/lock'
  import Logo from './Logo.svelte'
  import type { Tab } from './tabs'

  interface Props {
    tab: Tab
    onselect: (tab: Tab) => void
    onlock: () => void
    children: Snippet
  }

  let { tab, onselect, onlock, children }: Props = $props()

  const items = [
    { id: 'vault', label: 'Vault', icon: KeyRound },
    { id: 'generator', label: 'Generator', icon: Dices },
    { id: 'settings', label: 'Settings', icon: Settings },
  ] as const
</script>

<div class="shell">
  <header class="topbar">
    <Logo size={32} />
    <span class="brand">Kitty Manager</span>
    <span class="spacer"></span>
    <button type="button" class="btn btn-ghost btn-sm" onclick={onlock} aria-label="Lock vault">
      <Lock size={18} aria-hidden="true" />
      <span class="lock-label">Lock</span>
    </button>
  </header>

  <main id="main" tabindex="-1">
    {@render children()}
  </main>

  <nav class="nav" aria-label="Main">
    {#each items as item (item.id)}
      {@const Icon = item.icon}
      <button
        type="button"
        class="nav-item"
        aria-current={tab === item.id ? 'page' : undefined}
        onclick={() => onselect(item.id)}
      >
        <Icon size={22} aria-hidden="true" />
        <span>{item.label}</span>
      </button>
    {/each}
  </nav>
</div>

<style>
  .shell {
    display: grid;
    grid-template-rows: auto 1fr auto;
    height: var(--tg-viewport-height, 100dvh);
    padding-left: var(--safe-left);
    padding-right: var(--safe-right);
  }

  .topbar {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    padding: calc(var(--space-2) + var(--safe-top)) var(--space-4) var(--space-2);
    background: var(--bg);
    border-bottom: 1px solid var(--border);
  }

  .brand {
    font-weight: 700;
    letter-spacing: 0.01em;
  }

  main {
    overflow-y: auto;
    overscroll-behavior: contain;
    padding: var(--space-4);
    outline: none;
  }

  .nav {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    background: var(--surface);
    border-top: 1px solid var(--border);
    padding-bottom: var(--safe-bottom);
  }

  .nav-item {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 2px;
    min-height: 56px;
    background: none;
    border: 0;
    color: var(--text-muted);
    font-size: 0.75rem;
    font-weight: 600;
  }

  .nav-item[aria-current='page'] {
    color: var(--accent-text);
  }

  .nav-item[aria-current='page'] :global(svg) {
    stroke-width: 2.6;
  }

  @media (min-width: 900px) {
    .shell {
      grid-template-columns: 220px 1fr;
      grid-template-rows: auto 1fr;
    }
    .topbar {
      grid-column: 1 / -1;
    }
    .nav {
      grid-column: 1;
      grid-row: 2;
      grid-template-columns: 1fr;
      align-content: start;
      gap: var(--space-1);
      padding: var(--space-3);
      border-top: 0;
      border-right: 1px solid var(--border);
    }
    .nav-item {
      flex-direction: row;
      justify-content: flex-start;
      gap: var(--space-3);
      min-height: 44px;
      padding: 0 var(--space-3);
      border-radius: var(--radius);
      font-size: 0.95rem;
    }
    .nav-item[aria-current='page'] {
      background: var(--surface-2);
    }
    main {
      grid-column: 2;
      grid-row: 2;
      padding: var(--space-5);
    }
  }
</style>
