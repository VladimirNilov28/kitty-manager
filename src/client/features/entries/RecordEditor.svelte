<script lang="ts">
  import { onMount } from 'svelte'
  import ArrowLeft from '@lucide/svelte/icons/arrow-left'
  import Save from '@lucide/svelte/icons/save'
  import Wand from '@lucide/svelte/icons/wand-sparkles'
  import Button from '../../components/ui/Button.svelte'
  import IconButton from '../../components/ui/IconButton.svelte'
  import Sheet from '../../components/ui/Sheet.svelte'
  import TextField from '../../components/ui/TextField.svelte'
  import { setClosingConfirmation } from '../../services/telegram'
  import GeneratorPanel from '../generator/GeneratorPanel.svelte'
  import { RECORD_LIMITS, recordsEqual, validateRecord, type RecordData, type RecordErrors } from './record'
  import { normalizeUrl } from './url'

  interface Props {
    initial: RecordData
    mode: 'create' | 'edit'
    saving: boolean
    /** Reports unsaved changes to the parent, which confirms before discarding. */
    ondirty?: (dirty: boolean) => void
    onsubmit: (data: RecordData) => void
    oncancel: () => void
  }

  let { initial, mode, saving, ondirty, onsubmit, oncancel }: Props = $props()

  // `initial` is read once on purpose: the parent re-creates the editor ({#key}) when it changes.
  // svelte-ignore state_referenced_locally
  let form = $state<RecordData>({ ...initial })
  let errors = $state<RecordErrors>({})
  let generatorOpen = $state(false)
  let titleInput = $state<HTMLInputElement | HTMLTextAreaElement | null>(null)

  const dirty = $derived(!recordsEqual(form, initial))

  $effect(() => {
    ondirty?.(dirty)
    setClosingConfirmation(dirty)
    return () => setClosingConfirmation(false)
  })

  onMount(() => titleInput?.focus())

  function submit(event: SubmitEvent) {
    event.preventDefault()
    if (saving) return
    const next: RecordErrors = validateRecord(form)
    const url = normalizeUrl(form.url)
    if (!url.ok) next.url = url.error
    errors = next
    if (Object.keys(next).length > 0) return
    onsubmit({ ...form, title: form.title.trim(), url: url.ok ? url.url : form.url })
  }

  // Discarding is confirmed by the parent (it also handles Telegram's BackButton).
  const cancel = () => oncancel()

  function useGenerated(password: string) {
    form.password = password
    generatorOpen = false
  }
</script>

<section class="editor" data-testid="record-editor">
  <div class="row">
    <IconButton label="Cancel and go back" onclick={cancel} disabled={saving}><ArrowLeft size={20} aria-hidden="true" /></IconButton>
    <h1>{mode === 'create' ? 'New record' : 'Edit record'}</h1>
  </div>

  <form class="card stack" onsubmit={submit} novalidate>
    <TextField label="Title" bind:value={form.title} bind:inputEl={titleInput} error={errors.title} maxlength={RECORD_LIMITS.title} autocomplete="off" enterkeyhint="next" />
    <TextField
      label="Username"
      bind:value={form.username}
      error={errors.username}
      maxlength={RECORD_LIMITS.username}
      autocomplete="off"
      autocapitalize="off"
      autocorrect="off"
      spellcheck={false}
      enterkeyhint="next"
    />
    <div class="stack tight">
      <TextField
        label="Password"
        reveal
        type="password"
        bind:value={form.password}
        error={errors.password}
        maxlength={RECORD_LIMITS.password}
        autocomplete="new-password"
        autocapitalize="off"
        autocorrect="off"
        spellcheck={false}
        enterkeyhint="next"
      />
      <Button variant="secondary" size="sm" onclick={() => (generatorOpen = true)}>
        <Wand size={16} aria-hidden="true" /> Generate password
      </Button>
    </div>
    <TextField
      label="Website"
      bind:value={form.url}
      error={errors.url}
      hint="Only http:// and https:// addresses. It is never opened automatically."
      maxlength={RECORD_LIMITS.url}
      inputmode="url"
      autocomplete="off"
      autocapitalize="off"
      autocorrect="off"
      spellcheck={false}
      enterkeyhint="next"
    />
    <TextField label="Notes" multiline bind:value={form.notes} error={errors.notes} maxlength={RECORD_LIMITS.notes} rows={4} autocomplete="off" />

    <div class="sheet-actions">
      <Button variant="secondary" onclick={cancel} disabled={saving}>Cancel</Button>
      <Button type="submit" loading={saving}>
        {#if !saving}<Save size={18} aria-hidden="true" />{/if}
        {saving ? 'Encrypting…' : 'Save'}
      </Button>
    </div>
  </form>
</section>

<Sheet bind:open={generatorOpen} title="Generate password" description="Created on this device with a cryptographically secure random generator.">
  <GeneratorPanel onuse={useGenerated} />
</Sheet>

<style>
  .editor {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    width: min(100%, 640px);
    margin: 0 auto;
  }

  .tight {
    gap: var(--space-2);
  }
</style>
