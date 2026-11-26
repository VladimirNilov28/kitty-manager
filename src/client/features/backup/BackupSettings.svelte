<script lang="ts">
  import FileUp from '@lucide/svelte/icons/file-up'
  import Info from '@lucide/svelte/icons/info'
  import Button from '../../components/ui/Button.svelte'
  import { vault } from '../vault/vault.svelte'
  import BackupExportDialog from './BackupExportDialog.svelte'
  import BackupImportDialog from './BackupImportDialog.svelte'

  let exportOpen = $state(false)
  let importOpen = $state(false)
  const ready = $derived(vault.status === 'unlocked' && vault.recordsStatus === 'ready')
</script>

<div class="stack tight" data-testid="backup-settings">
  <p class="field-hint">
    <Info size={14} aria-hidden="true" style="display:inline;vertical-align:-2px" />
    Your backup is encrypted on this device with a separate backup password. Keep the file and its password somewhere safe. You can restore it even if Kitty Manager is installed on a completely new server.
  </p>
  <div class="row">
    <Button variant="secondary" size="sm" onclick={() => (exportOpen = true)} disabled={!ready} data-testid="backup-create">Create encrypted backup</Button>
    <Button variant="secondary" size="sm" onclick={() => (importOpen = true)} disabled={!ready || vault.writeState !== 'ready'} data-testid="backup-restore"><FileUp size={16} aria-hidden="true" /> Restore backup</Button>
  </div>
</div>

<BackupExportDialog bind:open={exportOpen} />
<BackupImportDialog bind:open={importOpen} />

<style>
  .tight {
    gap: var(--space-2);
  }
</style>
