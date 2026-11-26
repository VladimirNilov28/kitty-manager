<script lang="ts">
  import Info from '@lucide/svelte/icons/info'
  import LifeBuoy from '@lucide/svelte/icons/life-buoy'
  import Button from '../../components/ui/Button.svelte'
  import { vault } from '../vault/vault.svelte'
  import RecoveryKeyDialog from './RecoveryKeyDialog.svelte'

  let open = $state(false)
  const configured = $derived(vault.meta?.recoveryEnvelope != null)
</script>

<div class="stack tight" data-testid="recovery-settings" data-status={configured ? 'set' : 'off'}>
  <div class="row head">
    <LifeBuoy size={20} aria-hidden="true" />
    <strong>Recovery key</strong>
    <span class="spacer"></span>
    <span class="status" data-testid="recovery-status">{configured ? 'Set up' : 'Not set up'}</span>
  </div>
  <Button variant="secondary" size="sm" onclick={() => (open = true)} disabled={vault.writeState !== 'ready'} data-testid="recovery-setup">
    {configured ? 'Replace recovery key…' : 'Set up recovery key'}
  </Button>
  <p class="field-hint">
    <Info size={14} aria-hidden="true" style="display:inline;vertical-align:-2px" />
    A recovery key is the only way back in if you forget the master password. Keep it outside Telegram. Replacing it cannot erase copies of an old key,
    and it does not change the vault key itself.
  </p>
</div>

<RecoveryKeyDialog bind:open />

<style>
  .head {
    gap: var(--space-2);
  }
  .status {
    font-size: 0.85rem;
    color: var(--text-muted);
  }
  .tight {
    gap: var(--space-2);
  }
</style>
